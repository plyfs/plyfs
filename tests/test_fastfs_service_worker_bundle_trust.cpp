/** FA10 SHARE-42：Service-owned Worker executable bundle ACL 与 pin 门禁。 */

#include "runtime/service/service_worker_bundle_trust.h"

#include <aclapi.h>
#include <shlobj.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {
int g_checks = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_checks; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s (error=%lu)\n", label, \
                    static_cast<unsigned long>(GetLastError())); \
    } \
} while (0)

class ScopedHandle final {
public:
    explicit ScopedHandle(HANDLE handle = nullptr) : handle_(handle) {}
    ~ScopedHandle()
    {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
    }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    HANDLE get() const noexcept { return handle_; }
    void reset(HANDLE handle = nullptr) noexcept
    {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
        handle_ = handle;
    }

private:
    HANDLE handle_ = nullptr;
};

bool current_user_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    HANDLE raw_token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token) == FALSE)
        return false;
    ScopedHandle token(raw_token);
    DWORD needed = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    std::vector<uint8_t> storage;
    try {
        storage.resize(needed);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (GetTokenInformation(token.get(), TokenUser, storage.data(), needed,
                            &needed) == FALSE) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(storage.data());
    const DWORD size = GetLengthSid(user->User.Sid);
    const auto *sid = static_cast<const uint8_t *>(user->User.Sid);
    out->assign(sid, sid + size);
    return true;
}

bool well_known_sid(WELL_KNOWN_SID_TYPE type,
                    std::vector<uint8_t> *out)
{
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    if (CreateWellKnownSid(type, nullptr, sid.data(), &size) == FALSE)
        return false;
    out->assign(sid.begin(), sid.begin() + size);
    return true;
}

void set_entry(EXPLICIT_ACCESSW *entry,
               DWORD access,
               PSID sid,
               TRUSTEE_TYPE type)
{
    entry->grfAccessPermissions = access;
    entry->grfAccessMode = GRANT_ACCESS;
    entry->grfInheritance = NO_INHERITANCE;
    entry->Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry->Trustee.TrusteeType = type;
    entry->Trustee.ptstrName = static_cast<LPWSTR>(sid);
}

bool set_acl(const std::wstring &path,
             const std::vector<uint8_t> &user_sid,
             bool untrusted_write,
             bool is_directory)
{
    std::vector<uint8_t> system_sid;
    std::vector<uint8_t> admins_sid;
    std::vector<uint8_t> auth_users_sid;
    if (!well_known_sid(WinLocalSystemSid, &system_sid) ||
        !well_known_sid(WinBuiltinAdministratorsSid, &admins_sid) ||
        !well_known_sid(WinAuthenticatedUserSid, &auth_users_sid)) return false;

    std::array<EXPLICIT_ACCESSW, 4> entries{};
    set_entry(&entries[0], FILE_ALL_ACCESS, system_sid.data(), TRUSTEE_IS_USER);
    set_entry(&entries[1], FILE_ALL_ACCESS, admins_sid.data(), TRUSTEE_IS_GROUP);
    set_entry(&entries[2], FILE_ALL_ACCESS,
              const_cast<uint8_t *>(user_sid.data()), TRUSTEE_IS_USER);
    ULONG count = 3;
    if (untrusted_write) {
        set_entry(&entries[count++], is_directory
                                         ? (FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY)
                                         : GENERIC_WRITE,
                  auth_users_sid.data(), TRUSTEE_IS_GROUP);
    }

    PACL dacl = nullptr;
    const DWORD acl_result = SetEntriesInAclW(count, entries.data(), nullptr,
                                               &dacl);
    if (acl_result != ERROR_SUCCESS || dacl == nullptr) {
        SetLastError(acl_result == ERROR_SUCCESS ? ERROR_INVALID_ACL
                                                  : acl_result);
        return false;
    }
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
            PROTECTED_DACL_SECURITY_INFORMATION,
        const_cast<uint8_t *>(user_sid.data()), nullptr, dacl, nullptr);
    LocalFree(dacl);
    if (result != ERROR_SUCCESS) {
        SetLastError(result);
        return false;
    }
    return true;
}

bool create_file(const std::wstring &path,
                 const std::vector<uint8_t> &user_sid)
{
    ScopedHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    return set_acl(path, user_sid, false, false);
}

bool create_fixture(const std::vector<uint8_t> &user_sid,
                    std::wstring *root_out)
{
    PWSTR local_app_data = nullptr;
    if (SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr,
                             &local_app_data) != S_OK ||
        local_app_data == nullptr) return false;
    std::wstring root(local_app_data);
    CoTaskMemFree(local_app_data);
    root += L"\\fa10-share42-bundle-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
    if (CreateDirectoryW(root.c_str(), nullptr) == FALSE) return false;
    if (!set_acl(root, user_sid, false, true)) return false;

    const std::wstring plugins = root + L"\\plugins";
    if (CreateDirectoryW(plugins.c_str(), nullptr) == FALSE ||
        !set_acl(plugins, user_sid, false, true)) return false;
    if (!create_file(root + L"\\plyfs-service.exe", user_sid) ||
        !create_file(root + L"\\plyfs-worker.exe", user_sid) ||
        !create_file(root + L"\\runtime.dll", user_sid) ||
        !create_file(plugins + L"\\plugins.manifest", user_sid) ||
        !create_file(plugins + L"\\projfs-frontend.dll", user_sid)) return false;
    *root_out = std::move(root);
    return true;
}

bool verify_fixture(const std::wstring &root,
                    const std::vector<uint8_t> &user_sid,
                    fastfs::service::TrustedWorkerBundle *bundle,
                    DWORD *error)
{
    return fastfs::service::verify_service_worker_bundle_for_test(
        root + L"\\plyfs-service.exe", root + L"\\plyfs-worker.exe",
        user_sid, bundle, error);
}

bool exercise_bundle_acl_and_handle_pin()
{
    using fastfs::service::TrustedWorkerBundle;
    std::vector<uint8_t> user_sid;
    CHECK("读取隔离测试用户 SID", current_user_sid(&user_sid));
    if (user_sid.empty()) return false;

    std::wstring root;
    CHECK("创建受控 Worker bundle fixture", create_fixture(user_sid, &root));
    if (root.empty()) return false;
    std::wprintf(L"bundle fixture: %ls\n", root.c_str());

    DWORD error = ERROR_SUCCESS;
    TrustedWorkerBundle bundle;
    CHECK("受信 owner/ACL 的 service/worker/plugins bundle 通过",
          verify_fixture(root, user_sid, &bundle, &error));
    CHECK("bundle 返回持有句柄且标记有效",
          bundle.valid() && bundle.retained_handle_count() >= 6);
    CHECK("bundle 路径固定为 sibling Worker",
          bundle.service_image_path() == root + L"\\plyfs-service.exe" &&
          bundle.worker_image_path() == root + L"\\plyfs-worker.exe");

    TrustedWorkerBundle production_rejected;
    SetLastError(ERROR_SUCCESS);
    CHECK("正式 Service verifier 不信任测试用户 owner",
          !fastfs::service::verify_service_worker_bundle(
              root + L"\\plyfs-service.exe",
              root + L"\\plyfs-worker.exe",
              &production_rejected, &error) &&
              error == ERROR_ACCESS_DENIED);

    const std::wstring worker_path = root + L"\\plyfs-worker.exe";
    SetLastError(ERROR_SUCCESS);
    ScopedHandle denied_write(CreateFileW(
        worker_path.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    CHECK("活跃 bundle 租约拒绝并发写 Worker 镜像",
          denied_write.get() == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_SHARING_VIOLATION);

    bundle = TrustedWorkerBundle{};
    ScopedHandle allowed_after_release(CreateFileW(
        worker_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    CHECK("释放 bundle 后镜像 handle lease 随之释放",
          allowed_after_release.get() != INVALID_HANDLE_VALUE);
    allowed_after_release.reset();

    CHECK("给 Authenticated Users 增加 Worker 写 ACE",
          set_acl(worker_path, user_sid, true, false));
    TrustedWorkerBundle rejected_file;
    SetLastError(ERROR_SUCCESS);
    CHECK("不受信任文件写 ACE 被 fail-closed 拒绝",
          !verify_fixture(root, user_sid, &rejected_file, &error) &&
              error == ERROR_ACCESS_DENIED);

    CHECK("恢复 Worker 文件 ACL 并给 bundle root 增加建文件 ACE",
          set_acl(worker_path, user_sid, false, false) &&
              set_acl(root, user_sid, true, true));
    TrustedWorkerBundle rejected_directory;
    SetLastError(ERROR_SUCCESS);
    CHECK("不受信任目录建文件 ACE 被 fail-closed 拒绝",
          !verify_fixture(root, user_sid, &rejected_directory, &error) &&
              error == ERROR_ACCESS_DENIED);

    TrustedWorkerBundle rejected_path;
    CHECK("拒绝 UNC/service path 与固定安装布局不符",
          !fastfs::service::verify_service_worker_bundle_for_test(
              L"\\\\server\\share\\plyfs-service.exe",
              L"\\\\server\\share\\plyfs-worker.exe", user_sid,
              &rejected_path, &error));
    return true;
}

} // namespace

int run_production_bundle_probe(const char *bundle_root_arg)
{
    if (bundle_root_arg == nullptr || bundle_root_arg[0] == '\0') {
        std::fprintf(stderr, "FAIL: bundle root is empty\n");
        return 2;
    }

    const int required = MultiByteToWideChar(
        CP_ACP, MB_ERR_INVALID_CHARS, bundle_root_arg, -1, nullptr, 0);
    if (required <= 1) {
        std::fprintf(stderr, "FAIL: bundle root is not valid in the active code page\n");
        return 2;
    }
    std::vector<wchar_t> wide_root(static_cast<size_t>(required));
    if (MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, bundle_root_arg, -1,
                            wide_root.data(), required) != required) {
        std::fprintf(stderr, "FAIL: convert bundle root to UTF-16\n");
        return 2;
    }

    std::wstring root(wide_root.data());
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    if (root.empty()) {
        std::fprintf(stderr, "FAIL: bundle root resolves to an empty path\n");
        return 2;
    }

    fastfs::service::TrustedWorkerBundle bundle;
    DWORD error = ERROR_SUCCESS;
    if (!fastfs::service::verify_service_worker_bundle(
            root + L"\\plyfs-service.exe",
            root + L"\\plyfs-worker.exe", &bundle, &error)) {
        std::fwprintf(stderr,
                      L"FAIL: production bundle verifier rejected %ls (error=%lu)\n",
                      root.c_str(), static_cast<unsigned long>(error));
        return 1;
    }
    if (!bundle.valid()) {
        std::fwprintf(stderr,
                      L"FAIL: production verifier returned an invalid bundle for %ls\n",
                      root.c_str());
        return 1;
    }

    std::wprintf(L"PASS: production bundle verifier accepted %ls; retained_handles=%zu\n",
                 root.c_str(), bundle.retained_handle_count());
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && std::strcmp(argv[1], "--production-probe") == 0)
        return run_production_bundle_probe(argv[2]);
    if (argc != 1) {
        std::fprintf(stderr,
                     "usage: test_fastfs_service_worker_bundle_trust "
                     "[--production-probe <bundle-root>]\n");
        return 2;
    }

    exercise_bundle_acl_and_handle_pin();
    std::printf("==== Service Worker Bundle Trust: %d/%d passed ====\n",
                g_checks - g_failures, g_checks);
    return g_failures == 0 ? 0 : 1;
}
