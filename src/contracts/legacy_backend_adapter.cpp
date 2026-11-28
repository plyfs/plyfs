/**
 * @file legacy_backend_adapter.cpp
 *
 * 当前 C++ Backend 到 FA02A portable C contract 的最小过渡层。
 */

#include "legacy_backend_adapter.h"

#include <cerrno>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr uint64_t kFiletimeUnixEpoch100ns = UINT64_C(116444736000000000);
constexpr uint64_t kFiletimeTicksPerSecond = UINT64_C(10000000);

/* 当前 Backend 的 FileStat.attributes 使用 Win32 数值；映射只在过渡适配器内存在。 */
constexpr uint32_t kFileAttributeReadonly = 0x00000001u;
constexpr uint32_t kFileAttributeHidden = 0x00000002u;
constexpr uint32_t kFileAttributeSystem = 0x00000004u;
constexpr uint32_t kFileAttributeArchive = 0x00000020u;
constexpr uint32_t kFileAttributeReparsePoint = 0x00000400u;
constexpr uint32_t kFileAttributeDirectory = 0x00000010u;

fastfs_status_t map_legacy_status(int code) noexcept
{
    if (code == 0) return FASTFS_STATUS_OK;
    if (code == EINVAL) return FASTFS_STATUS_INVALID_ARGUMENT;
    if (code == ENOENT) return FASTFS_STATUS_NOT_FOUND;
    if (code == EEXIST) return FASTFS_STATUS_ALREADY_EXISTS;
    if (code == EACCES || code == EPERM) return FASTFS_STATUS_ACCESS_DENIED;
    if (code == EROFS) return FASTFS_STATUS_READ_ONLY;
    if (code == ENOTSUP || code == EOPNOTSUPP) return FASTFS_STATUS_UNSUPPORTED;
    if (code == ENOMEM) return FASTFS_STATUS_OUT_OF_MEMORY;
    if (code == ECANCELED) return FASTFS_STATUS_CANCELLED;
    return FASTFS_STATUS_IO;
}

void set_legacy_error(fastfs_error *error,
                      int code,
                      const char *operation) noexcept
{
    fastfs_error_set(error,
                     map_legacy_status(code),
                     static_cast<int32_t>(code),
                     operation);
}

void set_invalid_argument(fastfs_error *error, const char *message) noexcept
{
    fastfs_error_set(error,
                     FASTFS_STATUS_INVALID_ARGUMENT,
                     0,
                     message);
}

void set_internal_error(fastfs_error *error, const char *message) noexcept
{
    fastfs_error_set(error,
                     FASTFS_STATUS_INTERNAL,
                     0,
                     message);
}

bool valid_output_info(const fastfs_file_info *info) noexcept
{
    return info != nullptr &&
           fastfs_struct_is_compatible(
               reinterpret_cast<const fastfs_struct_header *>(info),
               static_cast<uint32_t>(sizeof(*info)));
}

bool valid_buffer(const fastfs_buffer *buffer) noexcept
{
    return buffer != nullptr &&
           fastfs_struct_is_compatible(
               reinterpret_cast<const fastfs_struct_header *>(buffer),
               static_cast<uint32_t>(sizeof(*buffer))) &&
           (buffer->capacity == 0 || buffer->data != nullptr);
}

bool utf8_to_wstring(const fastfs_utf8_span &span, std::wstring *out)
{
    if (out == nullptr || !fastfs_utf8_span_is_valid(&span)) return false;
    out->clear();

    uint64_t index = 0;
    while (index < span.size) {
        const uint8_t first = span.data[index++];
        uint32_t code_point = 0;
        uint32_t continuation_count = 0;

        if (first <= 0x7fu) {
            code_point = first;
        } else if (first >= 0xc2u && first <= 0xdfu) {
            code_point = first & 0x1fu;
            continuation_count = 1;
        } else if (first >= 0xe0u && first <= 0xefu) {
            code_point = first & 0x0fu;
            continuation_count = 2;
        } else if (first >= 0xf0u && first <= 0xf4u) {
            code_point = first & 0x07u;
            continuation_count = 3;
        } else {
            return false;
        }

        if (index + continuation_count > span.size) return false;
        for (uint32_t i = 0; i < continuation_count; ++i) {
            const uint8_t byte = span.data[index++];
            if ((byte & 0xc0u) != 0x80u) return false;
            code_point = (code_point << 6) | (byte & 0x3fu);
        }

        if ((continuation_count == 2 && code_point < 0x800u) ||
            (continuation_count == 3 && code_point < 0x10000u) ||
            (code_point >= 0xd800u && code_point <= 0xdfffu) ||
            code_point > 0x10ffffu) {
            return false;
        }

        if (sizeof(wchar_t) == 2 && code_point > 0xffffu) {
            code_point -= 0x10000u;
            out->push_back(static_cast<wchar_t>(0xd800u + (code_point >> 10)));
            out->push_back(static_cast<wchar_t>(0xdc00u + (code_point & 0x3ffu)));
        } else {
            out->push_back(static_cast<wchar_t>(code_point));
        }
    }
    return true;
}

bool wstring_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr) return false;
    out->clear();

    for (size_t i = 0; i < value.size(); ++i) {
        uint32_t code_point = static_cast<uint32_t>(value[i]);
        if (sizeof(wchar_t) == 2 &&
            code_point >= 0xd800u && code_point <= 0xdbffu) {
            if (i + 1 >= value.size()) return false;
            const uint32_t low = static_cast<uint32_t>(value[++i]);
            if (low < 0xdc00u || low > 0xdfffu) return false;
            code_point = 0x10000u +
                         ((code_point - 0xd800u) << 10) +
                         (low - 0xdc00u);
        } else if (code_point >= 0xdc00u && code_point <= 0xdfffu) {
            return false;
        }

        if (code_point <= 0x7fu) {
            out->push_back(static_cast<char>(code_point));
        } else if (code_point <= 0x7ffu) {
            out->push_back(static_cast<char>(0xc0u | (code_point >> 6)));
            out->push_back(static_cast<char>(0x80u | (code_point & 0x3fu)));
        } else if (code_point <= 0xffffu) {
            out->push_back(static_cast<char>(0xe0u | (code_point >> 12)));
            out->push_back(static_cast<char>(0x80u | ((code_point >> 6) & 0x3fu)));
            out->push_back(static_cast<char>(0x80u | (code_point & 0x3fu)));
        } else if (code_point <= 0x10ffffu) {
            out->push_back(static_cast<char>(0xf0u | (code_point >> 18)));
            out->push_back(static_cast<char>(0x80u | ((code_point >> 12) & 0x3fu)));
            out->push_back(static_cast<char>(0x80u | ((code_point >> 6) & 0x3fu)));
            out->push_back(static_cast<char>(0x80u | (code_point & 0x3fu)));
        } else {
            return false;
        }
    }
    return true;
}

void set_timestamp(fastfs_timestamp *out, uint64_t filetime_ticks) noexcept
{
    if (out == nullptr) return;
    out->struct_size = static_cast<uint32_t>(sizeof(*out));
    out->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->unix_seconds = 0;
    out->nanoseconds = 0;
    out->flags = 0;

    if (filetime_ticks == 0 || filetime_ticks < kFiletimeUnixEpoch100ns) {
        out->flags = FASTFS_TIMESTAMP_FLAG_UNKNOWN;
        return;
    }

    const uint64_t unix_ticks = filetime_ticks - kFiletimeUnixEpoch100ns;
    out->unix_seconds = static_cast<int64_t>(unix_ticks / kFiletimeTicksPerSecond);
    out->nanoseconds = static_cast<uint32_t>(
        (unix_ticks % kFiletimeTicksPerSecond) * UINT64_C(100));
}

uint64_t map_file_flags(uint32_t attributes) noexcept
{
    uint64_t flags = 0;
    if ((attributes & kFileAttributeReadonly) != 0) flags |= FASTFS_FILE_FLAG_READONLY;
    if ((attributes & kFileAttributeHidden) != 0) flags |= FASTFS_FILE_FLAG_HIDDEN;
    if ((attributes & kFileAttributeSystem) != 0) flags |= FASTFS_FILE_FLAG_SYSTEM;
    if ((attributes & kFileAttributeArchive) != 0) flags |= FASTFS_FILE_FLAG_ARCHIVE;
    if ((attributes & kFileAttributeReparsePoint) != 0) flags |= FASTFS_FILE_FLAG_REPARSE;
    return flags;
}

uint64_t pointer_to_handle(void *value) noexcept
{
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value));
}

void *handle_to_pointer(fastfs_handle_t value) noexcept
{
    return reinterpret_cast<void *>(static_cast<uintptr_t>(value));
}

} // namespace

namespace fastfs {

LegacyBackendAdapter::LegacyBackendAdapter(std::unique_ptr<Backend> backend)
    : backend_(std::move(backend))
{
    fastfs_backend_api_v1_init(&api_);
    api_.instance = pointer_to_handle(this);
    api_.capabilities = FASTFS_CAP_STAT |
                        FASTFS_CAP_OPEN_READ |
                        FASTFS_CAP_READ |
                        FASTFS_CAP_READDIR |
                        FASTFS_CAP_CLOSE;
    if (backend_ != nullptr && !backend_->is_readonly()) {
        api_.capabilities |= FASTFS_CAP_CREATE | FASTFS_CAP_WRITE;
    }
    api_.stat = &LegacyBackendAdapter::stat;
    api_.open = &LegacyBackendAdapter::open;
    api_.create = &LegacyBackendAdapter::create;
    api_.read = &LegacyBackendAdapter::read;
    api_.write = &LegacyBackendAdapter::write;
    api_.readdir = &LegacyBackendAdapter::readdir;
    api_.close = &LegacyBackendAdapter::close;
    api_.release = &LegacyBackendAdapter::release;
}

LegacyBackendAdapter::~LegacyBackendAdapter() = default;

LegacyBackendAdapter *LegacyBackendAdapter::from_handle(
    fastfs_handle_t instance) noexcept
{
    return static_cast<LegacyBackendAdapter *>(handle_to_pointer(instance));
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::stat(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    fastfs_file_info *out_info,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (self == nullptr || self->backend_ == nullptr ||
            !fastfs_utf8_span_is_valid(&path) || !valid_output_info(out_info)) {
            set_invalid_argument(error, "stat arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }

        std::wstring native_path;
        if (!utf8_to_wstring(path, &native_path)) {
            set_invalid_argument(error, "path is not valid UTF-8");
            return FASTFS_STATUS_INVALID_DATA;
        }

        FileStat value{};
        const int code = self->backend_->stat(native_path, &value);
        if (code != 0) {
            set_legacy_error(error, code, "legacy Backend::stat failed");
            return map_legacy_status(code);
        }

        fastfs_file_info_init(out_info);
        out_info->file_size = value.file_size;
        out_info->allocation_size = value.alloc_size;
        set_timestamp(&out_info->creation_time, value.creation_time);
        set_timestamp(&out_info->last_access_time, value.last_access_time);
        set_timestamp(&out_info->last_write_time, value.last_write_time);
        out_info->file_id = value.index_number;
        out_info->file_flags = map_file_flags(value.attributes);
        out_info->file_type = value.is_directory
            ? FASTFS_FILE_TYPE_DIRECTORY
            : FASTFS_FILE_TYPE_REGULAR;
        out_info->capabilities = FASTFS_CAP_STAT |
                                 FASTFS_CAP_OPEN_READ |
                                 FASTFS_CAP_READ |
                                 FASTFS_CAP_CLOSE;
        if (value.is_directory) out_info->capabilities |= FASTFS_CAP_READDIR;
        if (!self->backend_->is_readonly()) {
            out_info->capabilities |= FASTFS_CAP_CREATE | FASTFS_CAP_WRITE;
        }
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::stat");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::open(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    uint64_t open_flags,
    fastfs_handle_t *out_file,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (out_file != nullptr) *out_file = FASTFS_INVALID_HANDLE;
        if (self == nullptr || self->backend_ == nullptr ||
            !fastfs_utf8_span_is_valid(&path) || out_file == nullptr ||
            (open_flags & ~(FASTFS_OPEN_FLAG_READ |
                            FASTFS_OPEN_FLAG_WRITE |
                            FASTFS_OPEN_FLAG_DIRECTORY)) != 0) {
            set_invalid_argument(error, "open arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }

        std::wstring native_path;
        if (!utf8_to_wstring(path, &native_path)) {
            set_invalid_argument(error, "path is not valid UTF-8");
            return FASTFS_STATUS_INVALID_DATA;
        }

        FileHandle file = nullptr;
        const int code = self->backend_->open(
            native_path,
            &file,
            (open_flags & FASTFS_OPEN_FLAG_WRITE) != 0);
        if (code != 0 || file == nullptr) {
            set_legacy_error(error,
                             code != 0 ? code : EIO,
                             "legacy Backend::open failed");
            return map_legacy_status(code != 0 ? code : EIO);
        }
        *out_file = pointer_to_handle(file);
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::open");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::create(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    uint64_t create_flags,
    fastfs_handle_t *out_file,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (out_file != nullptr) *out_file = FASTFS_INVALID_HANDLE;
        if (self == nullptr || self->backend_ == nullptr ||
            !fastfs_utf8_span_is_valid(&path) || out_file == nullptr ||
            (create_flags & ~FASTFS_CREATE_FLAG_EXCLUSIVE) != 0) {
            set_invalid_argument(error, "create arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }

        std::wstring native_path;
        if (!utf8_to_wstring(path, &native_path)) {
            set_invalid_argument(error, "path is not valid UTF-8");
            return FASTFS_STATUS_INVALID_DATA;
        }

        FileHandle file = nullptr;
        const int code = self->backend_->create(native_path, 0, &file);
        if (code != 0 || file == nullptr) {
            set_legacy_error(error,
                             code != 0 ? code : EIO,
                             "legacy Backend::create failed");
            return map_legacy_status(code != 0 ? code : EIO);
        }
        *out_file = pointer_to_handle(file);
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::create");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::read(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    uint64_t offset,
    fastfs_buffer *buffer,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (self == nullptr || self->backend_ == nullptr ||
            file == FASTFS_INVALID_HANDLE || !valid_buffer(buffer) ||
            buffer->capacity > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
            set_invalid_argument(error, "read arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        buffer->size = 0;
        size_t bytes_read = 0;
        const int code = self->backend_->read(
            handle_to_pointer(file),
            buffer->data,
            static_cast<size_t>(buffer->capacity),
            offset,
            &bytes_read);
        if (code != 0) {
            set_legacy_error(error, code, "legacy Backend::read failed");
            return map_legacy_status(code);
        }
        if (bytes_read > static_cast<size_t>(buffer->capacity)) {
            set_internal_error(error, "legacy Backend::read exceeded buffer");
            return FASTFS_STATUS_INTERNAL;
        }
        buffer->size = static_cast<uint64_t>(bytes_read);
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::read");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::write(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    uint64_t offset,
    const uint8_t *data,
    uint64_t size,
    uint64_t *bytes_written,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (bytes_written != nullptr) *bytes_written = 0;
        if (self == nullptr || self->backend_ == nullptr ||
            file == FASTFS_INVALID_HANDLE || bytes_written == nullptr ||
            (size != 0 && data == nullptr) ||
            size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
            set_invalid_argument(error, "write arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        size_t written = 0;
        const int code = self->backend_->write(
            handle_to_pointer(file),
            data,
            static_cast<size_t>(size),
            offset,
            &written);
        if (code != 0) {
            set_legacy_error(error, code, "legacy Backend::write failed");
            return map_legacy_status(code);
        }
        if (written > static_cast<size_t>(size)) {
            set_internal_error(error, "legacy Backend::write exceeded request");
            return FASTFS_STATUS_INTERNAL;
        }
        *bytes_written = static_cast<uint64_t>(written);
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::write");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::readdir(
    fastfs_handle_t instance,
    fastfs_utf8_span path,
    fastfs_dir_entry_callback callback,
    fastfs_user_data_t callback_data,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (self == nullptr || self->backend_ == nullptr ||
            !fastfs_utf8_span_is_valid(&path) || callback == nullptr) {
            set_invalid_argument(error, "readdir arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }

        std::wstring native_path;
        if (!utf8_to_wstring(path, &native_path)) {
            set_invalid_argument(error, "path is not valid UTF-8");
            return FASTFS_STATUS_INVALID_DATA;
        }

        std::vector<DirEntry> entries;
        const int code = self->backend_->readdir(native_path, &entries);
        if (code != 0) {
            set_legacy_error(error, code, "legacy Backend::readdir failed");
            return map_legacy_status(code);
        }

        for (const DirEntry &entry : entries) {
            std::string utf8_name;
            if (!wstring_to_utf8(entry.name, &utf8_name)) {
                set_internal_error(error, "legacy directory name is not valid Unicode");
                return FASTFS_STATUS_INVALID_DATA;
            }

            fastfs_dir_entry portable_entry{};
            portable_entry.struct_size = static_cast<uint32_t>(sizeof(portable_entry));
            portable_entry.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            fastfs_utf8_span_init(
                &portable_entry.name,
                reinterpret_cast<const uint8_t *>(utf8_name.data()),
                static_cast<uint64_t>(utf8_name.size()));
            fastfs_file_info_init(&portable_entry.info);
            portable_entry.info.file_size = entry.file_size;
            set_timestamp(&portable_entry.info.creation_time, entry.creation_time);
            set_timestamp(&portable_entry.info.last_access_time, entry.last_access_time);
            set_timestamp(&portable_entry.info.last_write_time, entry.last_write_time);
            portable_entry.info.file_flags = map_file_flags(entry.attributes);
            portable_entry.info.file_type =
                (entry.attributes & kFileAttributeDirectory) != 0
                ? FASTFS_FILE_TYPE_DIRECTORY
                : FASTFS_FILE_TYPE_REGULAR;
            portable_entry.info.capabilities = FASTFS_CAP_STAT |
                                               FASTFS_CAP_OPEN_READ |
                                               FASTFS_CAP_READ |
                                               FASTFS_CAP_CLOSE;
            if (portable_entry.info.file_type == FASTFS_FILE_TYPE_DIRECTORY) {
                portable_entry.info.capabilities |= FASTFS_CAP_READDIR;
            }
            if (!self->backend_->is_readonly()) {
                portable_entry.info.capabilities |= FASTFS_CAP_CREATE | FASTFS_CAP_WRITE;
            }

            const fastfs_status_t callback_status = callback(
                callback_data,
                &portable_entry,
                error);
            if (callback_status != FASTFS_STATUS_OK) return callback_status;
        }
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::readdir");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::close(
    fastfs_handle_t instance,
    fastfs_handle_t file,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (self == nullptr || self->backend_ == nullptr ||
            file == FASTFS_INVALID_HANDLE) {
            set_invalid_argument(error, "close arguments are invalid");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        const int code = self->backend_->close(handle_to_pointer(file));
        if (code != 0) {
            set_legacy_error(error, code, "legacy Backend::close failed");
            return map_legacy_status(code);
        }
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::close");
        return FASTFS_STATUS_INTERNAL;
    }
}

fastfs_status_t FASTFS_CONTRACT_CALL LegacyBackendAdapter::release(
    fastfs_handle_t instance,
    fastfs_error *error) noexcept
{
    try {
        LegacyBackendAdapter *self = from_handle(instance);
        if (self == nullptr || self->backend_ == nullptr) {
            set_invalid_argument(error, "backend instance is already released");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        self->backend_.reset();
        fastfs_error_reset(error);
        return FASTFS_STATUS_OK;
    } catch (...) {
        set_internal_error(error, "exception escaped legacy Backend::release");
        return FASTFS_STATUS_INTERNAL;
    }
}

} // namespace fastfs
