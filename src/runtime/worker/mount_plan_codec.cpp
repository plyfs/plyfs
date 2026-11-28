/**
 * @file mount_plan_codec.cpp
 *
 * Mount Worker plan 的 bounded encode/decode/validate 实现。
 * 只依赖 contract header 与 Win32 文件 API；无 Backend/Frontend/plugin
 * 依赖，供 Manager 与 Mount Worker 共同链接（fastfs-mount-plan）。
 */

#include "mount_plan_codec.h"

#include <windows.h>

#include <cwctype>
#include <cstring>
#include <limits>
#include <vector>

namespace fastfs::worker {
namespace {

constexpr uint64_t k_known_runtime_capabilities =
    FASTFS_RUNTIME_CAP_MOUNT_PLAN |
    FASTFS_RUNTIME_CAP_PROCESS_PLAN |
    FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR |
    FASTFS_RUNTIME_CAP_BUDGET_RESERVATION |
    FASTFS_RUNTIME_CAP_SECTION_DESCRIPTOR |
    FASTFS_RUNTIME_CAP_PRESSURE_TRIM |
    FASTFS_RUNTIME_CAP_MOUNTED_BYPASS |
    FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW |
    FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool add_size(size_t left, size_t right, size_t *out)
{
    if (out == nullptr || right > std::numeric_limits<size_t>::max() - left) {
        return false;
    }
    *out = left + right;
    return true;
}

bool write_all(HANDLE handle, const void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) {
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(handle,
                      bytes + offset,
                      requested,
                      &written,
                      nullptr) == FALSE ||
            written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

bool read_all(HANDLE handle, void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) {
        return false;
    }
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(handle,
                     bytes + offset,
                     requested,
                     &received,
                     nullptr) == FALSE ||
            received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

bool is_absolute_windows_path(const std::wstring &path)
{
    if (path.size() >= 3 &&
        std::iswalpha(static_cast<wint_t>(path[0])) != 0 &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        return true;
    }
    return path.size() >= 3 && path[0] == L'\\' && path[1] == L'\\' &&
           path[2] != L'.';
}

bool set_span(fastfs_wire_span *span, size_t offset, size_t size)
{
    if (span == nullptr || offset > UINT64_MAX || size > UINT64_MAX) {
        return false;
    }
    fastfs_wire_span_init(span,
                          static_cast<uint64_t>(offset),
                          static_cast<uint64_t>(size));
    return true;
}

bool runtime_id_bytes_zero(const fastfs_runtime_id &value)
{
    for (uint8_t byte : value.bytes) {
        if (byte != 0) return false;
    }
    return true;
}

bool plan_span_text(const uint8_t *payload,
                    uint64_t payload_size,
                    const fastfs_wire_span &span,
                    std::string *out)
{
    if (out == nullptr || span.size == 0 ||
        span.size > FASTFS_MOUNT_PLAN_MAX_PATH_BYTES ||
        span.offset < sizeof(fastfs_mount_plan_payload)) {
        return false;
    }
    const uint8_t *data = fastfs_wire_span_data(
        payload, payload_size, &span);
    if (data == nullptr) return false;
    for (uint64_t index = 0; index < span.size; ++index) {
        if (data[index] == 0) return false;
    }
    try {
        *out = std::string(reinterpret_cast<const char *>(data),
                           static_cast<size_t>(span.size));
    } catch (...) {
        return false;
    }
    std::wstring ignored;
    return path_is_safe(*out, &ignored);
}

bool write_temp_file(const std::wstring &path,
                     const std::vector<uint8_t> &bytes,
                     DWORD *failure_code)
{
    if (failure_code != nullptr) *failure_code = ERROR_SUCCESS;
    const std::wstring temp = path + L".tmp." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    HANDLE file = CreateFileW(temp.c_str(),
                              GENERIC_WRITE,
                              0,
                              nullptr,
                              CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (failure_code != nullptr) *failure_code = GetLastError();
        return false;
    }
    const bool written = write_all(file, bytes.data(), bytes.size()) &&
                         FlushFileBuffers(file) != FALSE;
    const DWORD write_error = written ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!written) {
        if (failure_code != nullptr) *failure_code = write_error;
        DeleteFileW(temp.c_str());
        return false;
    }
    DWORD publish_error = ERROR_SUCCESS;
    constexpr unsigned k_publish_attempts = 20;
    for (unsigned attempt = 0; attempt != k_publish_attempts; ++attempt) {
        if (MoveFileExW(temp.c_str(),
                        path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
            return true;
        }
        publish_error = GetLastError();
        if (publish_error != ERROR_SHARING_VIOLATION &&
            publish_error != ERROR_ACCESS_DENIED) break;
        /* Antivirus/indexing filters may briefly open a just-flushed temp
         * file. Retry only the exact atomic rename, with a bounded delay. */
        if (attempt + 1 != k_publish_attempts) Sleep(100);
    }
    if (failure_code != nullptr) *failure_code = publish_error;
    DeleteFileW(temp.c_str());
    return false;
}

bool create_plan_bytes(const MountWorkerPlan &plan,
                       std::vector<uint8_t> *out,
                       fastfs_status_t *status,
                       std::string *error)
{
    if (out == nullptr || !validate_mount_worker_plan(plan, status, error)) {
        return false;
    }
    size_t payload_size = sizeof(fastfs_mount_plan_payload);
    if (!add_size(payload_size, plan.source.size(), &payload_size) ||
        !add_size(payload_size, plan.mount_point.size(), &payload_size) ||
        !add_size(payload_size, plan.upper_path.size(), &payload_size) ||
        !add_size(payload_size, plan.shared_object_descriptor.size(),
                  &payload_size) ||
        payload_size > FASTFS_MOUNT_PLAN_MAX_BYTES ||
        payload_size > std::numeric_limits<uint64_t>::max() -
                            sizeof(fastfs_mount_plan_file_header)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount plan is larger than the bounded file limit",
                   status,
                   error);
        return false;
    }

    fastfs_mount_plan_payload payload{};
    payload.struct_size = static_cast<uint32_t>(sizeof(payload));
    payload.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    payload.exposure_mode = plan.exposure_mode;
    payload.reserved = plan.stop_on_control_disconnect
        ? FASTFS_MOUNT_PLAN_STOP_ON_CONTROL_DISCONNECT : 0;
    payload.required_capabilities = plan.required_capabilities;
    payload.supported_capabilities = plan.supported_capabilities;
    payload.view_id = plan.view_id;
    payload.generation_id = plan.generation_id;
    payload.worker_id = plan.worker_id;
    payload.mount_id = plan.mount_id;
    payload.shared_flags = plan.shared_base_section
        ? FASTFS_MOUNT_PLAN_SHARED_BASE_SECTION : 0;
    payload.shared_cache_domain_id = plan.shared_cache_domain_id;
    payload.shared_view_id = plan.shared_view_id;
    payload.shared_generation_id = plan.shared_generation_id;
    payload.shared_pin_request_id = plan.shared_pin_request_id;
    payload.shared_unpin_request_id = plan.shared_unpin_request_id;
    payload.shared_grant_id = plan.shared_grant_id;
    payload.shared_grant_revision = plan.shared_grant_revision;
    payload.directory_identity = plan.directory_identity;
    payload.mount_request.struct_size =
        static_cast<uint32_t>(sizeof(payload.mount_request));
    payload.mount_request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    payload.mount_request.request_key = plan.request_key;
    payload.mount_request.frontend = plan.frontend;
    payload.mount_request.flags = plan.flags;
    payload.mount_request.requested_budget_bytes = plan.requested_budget_bytes;

    size_t offset = sizeof(payload);
    if (!set_span(&payload.mount_request.source, offset, plan.source.size())) {
        return false;
    }
    offset += plan.source.size();
    if (!set_span(&payload.mount_request.mount_point,
                  offset,
                  plan.mount_point.size())) {
        return false;
    }
    offset += plan.mount_point.size();
    if (!plan.upper_path.empty() &&
        !set_span(&payload.mount_request.upper_path,
                  offset,
                  plan.upper_path.size())) {
        return false;
    }
    if (plan.upper_path.empty() &&
        !set_span(&payload.mount_request.upper_path, 0, 0)) {
        return false;
    }
    offset += plan.upper_path.size();
    if (!plan.shared_object_descriptor.empty() &&
        !set_span(&payload.shared_object_descriptor,
                  offset,
                  plan.shared_object_descriptor.size())) {
        return false;
    }
    if (plan.shared_object_descriptor.empty() &&
        !set_span(&payload.shared_object_descriptor, 0, 0)) {
        return false;
    }

    try {
        std::vector<uint8_t> payload_bytes(payload_size, 0);
        std::memcpy(payload_bytes.data(), &payload, sizeof(payload));
        offset = sizeof(payload);
        std::memcpy(payload_bytes.data() + offset,
                    plan.source.data(),
                    plan.source.size());
        offset += plan.source.size();
        std::memcpy(payload_bytes.data() + offset,
                    plan.mount_point.data(),
                    plan.mount_point.size());
        offset += plan.mount_point.size();
        if (!plan.upper_path.empty()) {
            std::memcpy(payload_bytes.data() + offset,
                        plan.upper_path.data(),
                        plan.upper_path.size());
            offset += plan.upper_path.size();
        }
        if (!plan.shared_object_descriptor.empty()) {
            std::memcpy(payload_bytes.data() + offset,
                        plan.shared_object_descriptor.data(),
                        plan.shared_object_descriptor.size());
        }

        fastfs_mount_plan_file_header file_header{};
        file_header.struct_size = static_cast<uint32_t>(sizeof(file_header));
        file_header.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        file_header.magic = FASTFS_MOUNT_PLAN_MAGIC;
        file_header.schema_version = plan.stop_on_control_disconnect
            ? FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY
            : FASTFS_MOUNT_PLAN_SCHEMA_VERSION;
        file_header.payload_size = payload_bytes.size();

        out->assign(sizeof(file_header) + payload_bytes.size(), 0);
        std::memcpy(out->data(), &file_header, sizeof(file_header));
        std::memcpy(out->data() + sizeof(file_header),
                    payload_bytes.data(),
                    payload_bytes.size());
    } catch (...) {
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "mount plan allocation failed",
                   status,
                   error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

} // namespace

bool utf8_to_wide(const std::string &value, std::wstring *out)
{
    if (out == nullptr || value.empty() ||
        value.size() > static_cast<size_t>(INT_MAX)) {
        return false;
    }
    const int input_size = static_cast<int>(value.size());
    const int required = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        value.data(),
        input_size,
        nullptr,
        0);
    if (required <= 0) return false;
    std::wstring converted(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(CP_UTF8,
                            MB_ERR_INVALID_CHARS,
                            value.data(),
                            input_size,
                            converted.data(),
                            required) != required) {
        return false;
    }
    *out = std::move(converted);
    return true;
}

bool path_is_safe(const std::string &value, std::wstring *wide)
{
    if (wide == nullptr || value.empty() ||
        value.size() > FASTFS_MOUNT_PLAN_MAX_PATH_BYTES) {
        return false;
    }
    for (unsigned char byte : value) {
        if (byte == 0) return false;
    }
    if (!utf8_to_wide(value, wide) || !is_absolute_windows_path(*wide)) {
        return false;
    }
    for (wchar_t character : *wide) {
        if (character < 0x20 || character == L'?' || character == L'*') {
            return false;
        }
    }
    if (wide->rfind(L"\\\\.\\", 0) == 0 ||
        wide->rfind(L"\\Device\\", 0) == 0 ||
        wide->rfind(L"\\\\?\\GLOBALROOT", 0) == 0) {
        return false;
    }
    return true;
}

bool encode_mount_worker_plan(const MountWorkerPlan &plan,
                              std::vector<uint8_t> *out,
                              fastfs_status_t *status,
                              std::string *error)
{
    if (out == nullptr) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount plan byte output is null", status, error);
        return false;
    }
    out->clear();
    return create_plan_bytes(plan, out, status, error);
}

bool validate_mount_worker_plan(const MountWorkerPlan &plan,
                                fastfs_status_t *status,
                                std::string *error)
{
    if (!fastfs_runtime_id_is_valid(&plan.mount_id) ||
        fastfs_runtime_id_is_zero(&plan.mount_id) ||
        !fastfs_runtime_id_is_valid(&plan.worker_id) ||
        fastfs_runtime_id_is_zero(&plan.worker_id) ||
        !fastfs_request_key_is_valid(&plan.request_key) ||
        !fastfs_runtime_id_is_valid(&plan.request_key.client_id) ||
        !fastfs_runtime_id_is_valid(&plan.request_key.request_id) ||
        fastfs_runtime_id_is_zero(&plan.request_key.client_id) ||
        fastfs_runtime_id_is_zero(&plan.request_key.request_id) ||
        fastfs_runtime_id_equal(&plan.mount_id,
                                &plan.request_key.client_id) ||
        fastfs_runtime_id_equal(&plan.mount_id,
                                &plan.request_key.request_id) ||
        fastfs_runtime_id_equal(&plan.worker_id, &plan.mount_id) ||
        fastfs_runtime_id_equal(&plan.worker_id,
                                &plan.request_key.client_id) ||
        fastfs_runtime_id_equal(&plan.worker_id,
                                &plan.request_key.request_id) ||
        plan.frontend > FASTFS_FRONTEND_MACOS ||
        plan.exposure_mode < FASTFS_EXPOSURE_NORMAL_MOUNT ||
        plan.exposure_mode > FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW ||
        (plan.required_capabilities & ~k_known_runtime_capabilities) != 0 ||
        (plan.supported_capabilities & ~k_known_runtime_capabilities) != 0 ||
        (plan.flags & ~(FASTFS_MOUNT_FLAG_READ_ONLY |
                        FASTFS_MOUNT_FLAG_COPY_ON_WRITE |
                        FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER |
                        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION |
                        FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK)) != 0 ||
        ((plan.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
         (plan.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0) ||
        (plan.source.empty() && !plan.shared_base_section) ||
        plan.mount_point.empty() ||
        ((plan.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 &&
         plan.upper_path.empty())) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount worker plan fields are invalid",
                   status,
                   error);
        return false;
    }

    if (plan.stop_on_control_disconnect &&
        (plan.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
         plan.flags != FASTFS_MOUNT_FLAG_READ_ONLY || plan.shared_base_section ||
         !plan.upper_path.empty() || plan.required_capabilities != 0 ||
         plan.supported_capabilities != 0 || plan.requested_budget_bytes != 0)) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "temporary disconnect policy requires non-shared readonly Normal Mount",
                   status, error);
        return false;
    }

    const bool shared_feature_advertised =
        (plan.required_capabilities &
         FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) != 0;
    if (plan.shared_base_section) {
        const bool shared_ids_valid =
            fastfs_runtime_id_is_valid(&plan.shared_cache_domain_id) &&
            !fastfs_runtime_id_is_zero(&plan.shared_cache_domain_id) &&
            fastfs_runtime_id_is_valid(&plan.shared_view_id) &&
            !fastfs_runtime_id_is_zero(&plan.shared_view_id) &&
            fastfs_runtime_id_is_valid(&plan.shared_generation_id) &&
            !fastfs_runtime_id_is_zero(&plan.shared_generation_id) &&
            fastfs_runtime_id_is_valid(&plan.shared_pin_request_id) &&
            !fastfs_runtime_id_is_zero(&plan.shared_pin_request_id) &&
            fastfs_runtime_id_is_valid(&plan.shared_unpin_request_id) &&
            !fastfs_runtime_id_is_zero(&plan.shared_unpin_request_id);
        const bool admission_id_zero = runtime_id_bytes_zero(plan.shared_grant_id);
        const bool admission_id_valid =
            fastfs_runtime_id_is_valid(&plan.shared_grant_id) &&
            !admission_id_zero && plan.shared_grant_revision != 0;
        if (!shared_ids_valid || !shared_feature_advertised ||
            (plan.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0 ||
            (plan.supported_capabilities &
             FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) == 0 ||
            plan.frontend != FASTFS_FRONTEND_PROJFS ||
            (plan.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
            (plan.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
            !plan.upper_path.empty() ||
            plan.shared_object_descriptor.empty() ||
            plan.shared_object_descriptor.size() >
                FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES ||
            fastfs_runtime_id_equal(&plan.shared_view_id,
                                    &plan.shared_generation_id) ||
            fastfs_runtime_id_equal(&plan.shared_pin_request_id,
                                    &plan.shared_unpin_request_id) ||
            fastfs_runtime_id_equal(&plan.shared_view_id, &plan.mount_id) ||
            fastfs_runtime_id_equal(&plan.shared_generation_id,
                                    &plan.mount_id) ||
            fastfs_runtime_id_equal(&plan.shared_pin_request_id,
                                    &plan.mount_id) ||
            fastfs_runtime_id_equal(&plan.shared_unpin_request_id,
                                    &plan.mount_id) ||
            fastfs_runtime_id_equal(&plan.shared_view_id, &plan.worker_id) ||
            fastfs_runtime_id_equal(&plan.shared_generation_id,
                                    &plan.worker_id) ||
            fastfs_runtime_id_equal(&plan.shared_pin_request_id,
                                    &plan.worker_id) ||
            fastfs_runtime_id_equal(&plan.shared_unpin_request_id,
                                    &plan.worker_id) ||
            ((!admission_id_zero || plan.shared_grant_revision != 0) &&
             !admission_id_valid) ||
            (admission_id_valid &&
             (fastfs_runtime_id_equal(&plan.shared_grant_id, &plan.mount_id) ||
              fastfs_runtime_id_equal(&plan.shared_grant_id, &plan.worker_id) ||
              fastfs_runtime_id_equal(&plan.shared_grant_id,
                                      &plan.shared_view_id) ||
              fastfs_runtime_id_equal(&plan.shared_grant_id,
                                      &plan.shared_generation_id)))) {
            set_result(FASTFS_STATUS_UNSUPPORTED,
                       "shared lower requires a complete readonly ProjFS section plan",
                       status,
                       error);
            return false;
        }
    } else {
        const bool shared_ids_zero =
            runtime_id_bytes_zero(plan.shared_cache_domain_id) &&
            runtime_id_bytes_zero(plan.shared_view_id) &&
            runtime_id_bytes_zero(plan.shared_generation_id) &&
            runtime_id_bytes_zero(plan.shared_pin_request_id) &&
            runtime_id_bytes_zero(plan.shared_unpin_request_id) &&
            runtime_id_bytes_zero(plan.shared_grant_id) &&
            plan.shared_grant_revision == 0;
        if (shared_feature_advertised ||
            (plan.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0 ||
            !shared_ids_zero ||
            !plan.shared_object_descriptor.empty()) {
            set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                       "inactive shared lower carries live identity or descriptor data",
                       status,
                       error);
            return false;
        }
    }

    const bool view_zero = runtime_id_bytes_zero(plan.view_id);
    const bool generation_zero = runtime_id_bytes_zero(plan.generation_id);
    const bool view_zero_shape_ok =
        !view_zero ||
        (plan.view_id.struct_size == 0 && plan.view_id.abi_version == 0) ||
        fastfs_runtime_id_is_valid(&plan.view_id);
    const bool generation_zero_shape_ok =
        !generation_zero ||
        (plan.generation_id.struct_size == 0 &&
         plan.generation_id.abi_version == 0) ||
        fastfs_runtime_id_is_valid(&plan.generation_id);
    if (view_zero != generation_zero ||
        !view_zero_shape_ok || !generation_zero_shape_ok ||
        (!view_zero && !fastfs_runtime_id_is_valid(&plan.view_id)) ||
        (!generation_zero &&
         !fastfs_runtime_id_is_valid(&plan.generation_id))) {
        set_result((plan.supported_capabilities &
                    FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0
                       ? FASTFS_STATUS_UNSUPPORTED
                       : FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount worker plan view/generation pair is invalid",
                   status,
                   error);
        return false;
    }
    if ((plan.supported_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0 &&
        (view_zero || generation_zero)) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "process capability requires immutable view and generation",
                   status,
                   error);
        return false;
    }

    std::wstring ignored;
    if ((!plan.shared_base_section &&
         !path_is_safe(plan.source, &ignored)) ||
        !path_is_safe(plan.mount_point, &ignored) ||
        (!plan.upper_path.empty() && !path_is_safe(plan.upper_path, &ignored))) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "mount worker plan contains an invalid path",
                   status,
                   error);
        return false;
    }

    /*
     * FA06.11 6.1: a plan either carries no identity at all (explicit
     * absent shape) or carries a valid 128-bit identity. A present but
     * malformed identity is rejected instead of being ignored.
     */
    if (!fastfs_mount_directory_identity_v1_is_absent(
            &plan.directory_identity) &&
        !fastfs_mount_directory_identity_v1_is_valid(
            &plan.directory_identity)) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "mount worker plan carries an invalid directory identity",
                   status,
                   error);
        return false;
    }

    if (plan.exposure_mode == FASTFS_EXPOSURE_MOUNTED_BYPASS &&
        (plan.required_capabilities & FASTFS_RUNTIME_CAP_MOUNTED_BYPASS) == 0) {
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "Mounted Bypass requires its explicit capability",
                   status,
                   error);
        return false;
    }

    /* Direct Process View 可以被 schema 表达，但 FA04-I00 不执行它。 */
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool write_mount_worker_plan(const std::wstring &path,
                             const MountWorkerPlan &plan,
                             fastfs_status_t *status,
                             std::string *error)
{
    if (path.empty()) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "plan path is empty",
                   status,
                   error);
        return false;
    }
    std::vector<uint8_t> bytes;
    if (!create_plan_bytes(plan, &bytes, status, error)) return false;
    DWORD publish_error = ERROR_SUCCESS;
    if (!write_temp_file(path, bytes, &publish_error)) {
        if (bytes.empty() && status != nullptr && *status == FASTFS_STATUS_OK) {
            *status = FASTFS_STATUS_IO;
        }
        const std::string detail = "atomic mount plan publish failed (win32=" +
            std::to_string(static_cast<unsigned long>(publish_error)) + ")";
        set_result(FASTFS_STATUS_IO, detail.c_str(), status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool read_mount_worker_plan(const std::wstring &path,
                            MountWorkerPlan *out,
                            fastfs_status_t *status,
                            std::string *error)
{
    if (out == nullptr || path.empty()) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "plan read arguments are invalid",
                   status,
                   error);
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_result(GetLastError() == ERROR_FILE_NOT_FOUND
                       ? FASTFS_STATUS_NOT_FOUND
                       : FASTFS_STATUS_IO,
                   "cannot open mount plan",
                   status,
                   error);
        return false;
    }
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(file, &size) != FALSE &&
              size.QuadPart >= static_cast<LONGLONG>(
                  sizeof(fastfs_mount_plan_file_header)) &&
              size.QuadPart <= static_cast<LONGLONG>(
                  sizeof(fastfs_mount_plan_file_header) +
                  FASTFS_MOUNT_PLAN_MAX_BYTES);
    std::vector<uint8_t> bytes;
    if (ok) {
        try {
            bytes.assign(static_cast<size_t>(size.QuadPart), 0);
            ok = read_all(file, bytes.data(), bytes.size());
        } catch (...) {
            ok = false;
        }
    }
    CloseHandle(file);
    if (!ok) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "mount plan file is truncated or too large",
                   status,
                   error);
        return false;
    }

    fastfs_mount_plan_file_header file_header{};
    std::memcpy(&file_header, bytes.data(), sizeof(file_header));
    if (file_header.struct_size != sizeof(file_header) ||
        file_header.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        file_header.magic != FASTFS_MOUNT_PLAN_MAGIC ||
        file_header.reserved != 0 ||
        file_header.payload_size != bytes.size() - sizeof(file_header) ||
        file_header.payload_size < sizeof(fastfs_mount_plan_payload) ||
        file_header.payload_size > FASTFS_MOUNT_PLAN_MAX_BYTES) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "mount plan header is not compatible",
                   status,
                   error);
        return false;
    }
    if (file_header.schema_version == FASTFS_MOUNT_PLAN_SCHEMA_VERSION_LEGACY ||
        file_header.schema_version ==
            FASTFS_MOUNT_PLAN_SCHEMA_VERSION_LEGACY_TEMPORARY) {
        /*
         * FA06.11 §6.1：旧 schema 不携带目录 identity。显式拒绝，不能把它
         * 当成没有 identity 也就不需要校验。
         */
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "mount plan schema predates the directory identity contract",
                   status,
                   error);
        return false;
    }
    if (file_header.schema_version != FASTFS_MOUNT_PLAN_SCHEMA_VERSION &&
        file_header.schema_version !=
            FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "mount plan schema version is not supported",
                   status,
                   error);
        return false;
    }

    const uint8_t *payload_bytes = bytes.data() + sizeof(file_header);
    fastfs_mount_plan_payload payload{};
    std::memcpy(&payload, payload_bytes, sizeof(payload));
    if (payload.struct_size != sizeof(payload) ||
        payload.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        payload.reserved != (file_header.schema_version ==
            FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY
                ? FASTFS_MOUNT_PLAN_STOP_ON_CONTROL_DISCONNECT : 0) ||
        !fastfs_runtime_id_is_valid(&payload.mount_id) ||
        fastfs_runtime_id_is_zero(&payload.mount_id) ||
        !fastfs_mount_request_is_valid(&payload.mount_request,
                                       file_header.payload_size)) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "mount plan payload is not compatible",
                   status,
                   error);
        return false;
    }

    MountWorkerPlan parsed;
    parsed.worker_id = payload.worker_id;
    parsed.mount_id = payload.mount_id;
    parsed.request_key = payload.mount_request.request_key;
    parsed.frontend = payload.mount_request.frontend;
    parsed.flags = payload.mount_request.flags;
    parsed.requested_budget_bytes = payload.mount_request.requested_budget_bytes;
    parsed.exposure_mode = payload.exposure_mode;
    parsed.stop_on_control_disconnect = file_header.schema_version ==
        FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY;
    parsed.required_capabilities = payload.required_capabilities;
    parsed.supported_capabilities = payload.supported_capabilities;
    parsed.view_id = payload.view_id;
    parsed.generation_id = payload.generation_id;
    if (payload.shared_reserved != 0 ||
        (payload.shared_flags & ~FASTFS_MOUNT_PLAN_SHARED_BASE_SECTION) != 0) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "mount plan shared flags are not compatible",
                   status,
                   error);
        return false;
    }
    parsed.shared_base_section =
        (payload.shared_flags & FASTFS_MOUNT_PLAN_SHARED_BASE_SECTION) != 0;
    parsed.shared_cache_domain_id = payload.shared_cache_domain_id;
    parsed.shared_view_id = payload.shared_view_id;
    parsed.shared_generation_id = payload.shared_generation_id;
    parsed.shared_pin_request_id = payload.shared_pin_request_id;
    parsed.shared_unpin_request_id = payload.shared_unpin_request_id;
    parsed.shared_grant_id = payload.shared_grant_id;
    parsed.shared_grant_revision = payload.shared_grant_revision;
    parsed.directory_identity = payload.directory_identity;
    const bool source_span_ok = payload.mount_request.source.size == 0
        ? (payload.mount_request.flags &
           FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0
        : plan_span_text(payload_bytes,
                         file_header.payload_size,
                         payload.mount_request.source,
                         &parsed.source);
    if (!source_span_ok ||
        !plan_span_text(payload_bytes,
                        file_header.payload_size,
                        payload.mount_request.mount_point,
                        &parsed.mount_point) ||
        (payload.mount_request.upper_path.size != 0 &&
         !plan_span_text(payload_bytes,
                         file_header.payload_size,
                         payload.mount_request.upper_path,
                         &parsed.upper_path)) ||
        !fastfs_wire_span_is_valid(&payload.shared_object_descriptor,
                                   file_header.payload_size) ||
        (payload.shared_object_descriptor.size != 0 &&
         (payload.shared_object_descriptor.size >
              FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES ||
          payload.shared_object_descriptor.offset < sizeof(payload) ||
          payload.shared_object_descriptor.offset > SIZE_MAX ||
          payload.shared_object_descriptor.size > SIZE_MAX))) {
        if (status != nullptr && *status == FASTFS_STATUS_OK) {
            *status = FASTFS_STATUS_INVALID_DATA;
        }
        return false;
    }
    if (payload.shared_object_descriptor.size != 0) {
        const uint8_t *descriptor = fastfs_wire_span_data(
            payload_bytes, file_header.payload_size,
            &payload.shared_object_descriptor);
        if (descriptor == nullptr) {
            set_result(FASTFS_STATUS_PROTOCOL,
                       "mount plan shared descriptor span is invalid",
                       status,
                       error);
            return false;
        }
        try {
            parsed.shared_object_descriptor.assign(
                descriptor,
                descriptor + static_cast<size_t>(
                    payload.shared_object_descriptor.size));
        } catch (...) {
            set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                       "mount plan shared descriptor allocation failed",
                       status,
                       error);
            return false;
        }
    }
    if (!validate_mount_worker_plan(parsed, status, error)) return false;
    *out = std::move(parsed);
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

const char *worker_state_name(uint32_t state) noexcept
{
    switch (state) {
    case FASTFS_WORKER_STATE_STARTING: return "starting";
    case FASTFS_WORKER_STATE_PLAN_ACCEPTED: return "plan_accepted";
    case FASTFS_WORKER_STATE_REGISTERING: return "registering";
    case FASTFS_WORKER_STATE_REGISTERED: return "registered";
    case FASTFS_WORKER_STATE_READY: return "ready";
    case FASTFS_WORKER_STATE_DRAINING: return "draining";
    case FASTFS_WORKER_STATE_STOPPED: return "stopped";
    case FASTFS_WORKER_STATE_FAILED: return "failed";
    default: return "unknown";
    }
}

} // namespace fastfs::worker
