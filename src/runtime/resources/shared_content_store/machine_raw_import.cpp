#include "runtime/resources/shared_content_store/machine_raw_import.h"

#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <memory>

namespace fastfs::shared_content_store {
namespace {

void set_error(std::string *error, const char *message) {
    if (error) *error = message;
}

bool same_source(const BY_HANDLE_FILE_INFORMATION &a,
                 const BY_HANDLE_FILE_INFORMATION &b) {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh &&
           a.nFileIndexLow == b.nFileIndexLow &&
           a.nFileSizeHigh == b.nFileSizeHigh &&
           a.nFileSizeLow == b.nFileSizeLow &&
           a.ftLastWriteTime.dwHighDateTime == b.ftLastWriteTime.dwHighDateTime &&
           a.ftLastWriteTime.dwLowDateTime == b.ftLastWriteTime.dwLowDateTime &&
           (b.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                   FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

bool valid_caller_token(HANDLE token) {
    if (token == nullptr || token == INVALID_HANDLE_VALUE) return false;
    TOKEN_TYPE type{};
    SECURITY_IMPERSONATION_LEVEL level{};
    DWORD length = 0;
    return GetTokenInformation(token, TokenType, &type, sizeof(type), &length) &&
           length == sizeof(type) && type == TokenImpersonation &&
           GetTokenInformation(token, TokenImpersonationLevel, &level,
                               sizeof(level), &length) &&
           length == sizeof(level) && level >= SecurityImpersonation;
}

} // namespace

fastfs_status_t import_raw_file_as_caller(
    Store &machine_store,
    HANDLE caller_impersonation_token,
    const std::wstring &source_path,
    ObjectDescriptor *output,
    std::string *error,
    BuildKey *build_key_output)
{
    if (output == nullptr || source_path.size() < 3 ||
        source_path.size() > 32767 ||
        source_path.find(L'\0') != std::wstring::npos ||
        !((source_path[0] >= L'A' && source_path[0] <= L'Z') ||
          (source_path[0] >= L'a' && source_path[0] <= L'z')) ||
        source_path[1] != L':' ||
        (source_path[2] != L'\\' && source_path[2] != L'/')) {
        set_error(error, "machine import needs a local absolute source path");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    *output = ObjectDescriptor{};
    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        set_error(error, "machine import cannot replace an existing thread identity");
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        !valid_caller_token(caller_impersonation_token) ||
        !ImpersonateLoggedOnUser(caller_impersonation_token)) {
        set_error(error, "machine import requires a valid caller impersonation token");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    // 仅这个 CreateFile 使用调用者身份；绝不以 Service Token 打开其私有源。
    HANDLE source = CreateFileW(source_path.c_str(), GENERIC_READ,
                                FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT |
                                    FILE_FLAG_SEQUENTIAL_SCAN,
                                nullptr);
    if (!RevertToSelf()) {
        if (source != INVALID_HANDLE_VALUE) CloseHandle(source);
        // 身份无法恢复时继续使用 Service 线程会跨请求泄露权限，立即停机。
        std::terminate();
    }
    if (source == INVALID_HANDLE_VALUE) {
        // 对源文件不存在与权限不足不给不同的公开结果。
        set_error(error, "caller cannot open its own source file");
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    BY_HANDLE_FILE_INFORMATION before{};
    if (GetFileType(source) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(source, &before) ||
        (before.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                    FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        before.nNumberOfLinks == 0) {
        CloseHandle(source);
        set_error(error, "caller source is not a regular non-reparse file");
        return FASTFS_STATUS_INVALID_DATA;
    }
    const uint64_t size = (uint64_t(before.nFileSizeHigh) << 32) |
                          before.nFileSizeLow;
    BuildKey key;
    key.cache_domain_id = machine_store.cache_domain_id();
    key.object_domain = ObjectDomain::RawFile;
    key.producer = "fastfs.machine.raw.import/v1";
    key.reader_compat_version = 1;
    // BuildKey 只协调本次构建；不用用户路径/SID，也不让同长度异内容互相等待。
    key.source_identity.resize(16);
    if (BCryptGenRandom(nullptr, key.source_identity.data(),
                        static_cast<ULONG>(key.source_identity.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        CloseHandle(source);
        set_error(error, "cannot generate machine import build identity");
        return FASTFS_STATUS_INTERNAL;
    }
    key.logical_selector = "raw-image";
    key.options_digest.fill(0xA5);
    key.logical_size = size;

    std::unique_ptr<Publisher> publisher;
    const fastfs_status_t started = machine_store.begin_publish(
        key, &publisher, error);
    if (started != FASTFS_STATUS_OK) {
        CloseHandle(source);
        return started;
    }
    std::array<uint8_t, 1024 * 1024> buffer{};
    uint64_t remaining = size;
    while (remaining > 0) {
        const DWORD requested = static_cast<DWORD>(
            std::min<uint64_t>(remaining, buffer.size()));
        DWORD received = 0;
        if (!ReadFile(source, buffer.data(), requested, &received, nullptr) ||
            received == 0) {
            CloseHandle(source);
            set_error(error, "caller source changed or cannot be read");
            return FASTFS_STATUS_IO;
        }
        const fastfs_status_t written = publisher->write(
            buffer.data(), received, error);
        if (written != FASTFS_STATUS_OK) {
            CloseHandle(source);
            return written;
        }
        remaining -= received;
    }
    DWORD extra = 0;
    uint8_t trailing = 0;
    BY_HANDLE_FILE_INFORMATION after{};
    const bool stable = ReadFile(source, &trailing, 1, &extra, nullptr) &&
        extra == 0 && GetFileInformationByHandle(source, &after) &&
        same_source(before, after);
    if (!stable) {
        CloseHandle(source);
        set_error(error, "caller source changed during machine import");
        return FASTFS_STATUS_INVALID_DATA;
    }
    ObjectDescriptor descriptor;
    const fastfs_status_t published = publisher->finish(&descriptor, error);
    BY_HANDLE_FILE_INFORMATION at_finish{};
    const bool still_stable = GetFileInformationByHandle(source, &at_finish) &&
        same_source(before, at_finish);
    CloseHandle(source);
    if (published != FASTFS_STATUS_OK) return published;
    if (!still_stable) {
        set_error(error, "caller source changed before import acknowledgement");
        return FASTFS_STATUS_INVALID_DATA;
    }
    *output = std::move(descriptor);
    if (build_key_output != nullptr) *build_key_output = std::move(key);
    return FASTFS_STATUS_OK;
}

} // namespace fastfs::shared_content_store
