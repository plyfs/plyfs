/**
 * FA06.11 §6.1：identity 选择规则的可执行门禁。
 *
 * 覆盖三条规则：租约优先（准入期事实）、无租约才现采、目录不可用则显式 absent。
 * 只在唯一临时目录与隔离自动根下运行：不连接 SCM/固定 pipe、不挂载、不删除现场。
 */
#include "runtime/manager/manager_mount_identity_selection.h"
#include "runtime/manager/manager_instance.h"
#include "runtime/contracts/mount_directory_identity.h"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace fm = fastfs::manager;

namespace {

unsigned passed = 0;
unsigned failed = 0;

void check(const char *label, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
    ok ? ++passed : ++failed;
}

fastfs_runtime_id make_id(uint8_t seed)
{
    fastfs_runtime_id value{};
    fastfs_runtime_id_init(&value);
    value.bytes[0] = seed;
    value.bytes[1] = static_cast<uint8_t>(seed + 1);
    return value;
}

fastfs_request_key make_key(uint8_t seed)
{
    fastfs_request_key value{};
    value.struct_size = static_cast<uint32_t>(sizeof(value));
    value.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value.client_id = make_id(seed);
    value.request_id = make_id(static_cast<uint8_t>(seed + 40));
    return value;
}

/* 只在测试进程内改写环境变量；退出时恢复。 */
class Environment final {
public:
    Environment(const wchar_t *variable, const wchar_t *value) : name_(variable)
    {
        wchar_t buffer[32768]{};
        SetLastError(ERROR_SUCCESS);
        const DWORD size = GetEnvironmentVariableW(variable, buffer, 32768);
        present_ = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old_.assign(buffer, size);
        SetEnvironmentVariableW(variable, value);
    }
    ~Environment()
    {
        SetEnvironmentVariableW(name_.c_str(), present_ ? old_.c_str() : nullptr);
    }

private:
    std::wstring name_;
    std::wstring old_;
    bool present_ = false;
};

/* 锚点目录必须是"私有控制目录"：owner 是当前用户，DACL 只给 user/SYSTEM/BA。 */
bool create_private_directory(const std::wstring &path,
                              const fm::UserSessionIdentity &identity)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const std::wstring sddl =
        L"O:" + identity.user_sid_text + L"D:P(A;OICI;GA;;;" + identity.user_sid_text +
        L")(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(descriptor);
    return created;
}

/* 规范化后的大小写不敏感前缀比较：用于确认预留目录落在自动根下。 */
bool path_below(const std::wstring &root, const std::wstring &path)
{
    if (root.empty() || path.size() <= root.size()) return false;
    return CompareStringOrdinal(root.data(), static_cast<int>(root.size()),
                               path.data(), static_cast<int>(root.size()),
                               TRUE) == CSTR_EQUAL &&
           path[root.size()] == L'\\';
}

bool capture(const std::wstring &path, fastfs_mount_directory_identity_v1 *out)
{
    std::string error;
    return fastfs::contracts::capture_mount_directory_identity(path, out, &error);
}

} // namespace

int main()
{
    fm::UserSessionIdentity identity{};
    if (!fm::capture_current_user_session(&identity) || !identity.is_valid()) {
        std::printf("FAIL 捕获当前用户会话\n");
        return 1;
    }

    wchar_t temp_buffer[MAX_PATH]{};
    const DWORD temp_length = GetTempPathW(MAX_PATH, temp_buffer);
    if (temp_length == 0 || temp_length >= MAX_PATH) {
        std::printf("FAIL 解析临时目录\n");
        return 1;
    }
    const std::wstring root =
        std::wstring(temp_buffer, temp_length) + L"fastfs-identity-sel-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const std::wstring source = root + L"\\source";
    const std::wstring other = root + L"\\other";
    if (!create_private_directory(root, identity) ||
        !CreateDirectoryW(source.c_str(), nullptr) ||
        !CreateDirectoryW(other.c_str(), nullptr)) {
        std::printf("FAIL 建立唯一临时目录\n");
        return 1;
    }

    /* 隔离自动根：FASTFS_MANAGER_RUNTIME_ROOT 指向唯一临时目录。 */
    Environment environment(L"FASTFS_MANAGER_RUNTIME_ROOT", root.c_str());
    fm::ManagerMountRootPaths paths{};
    std::string error;
    const auto root_status = fm::resolve_manager_mount_root(&paths, &error);
    check("隔离自动根可解析", root_status == FASTFS_STATUS_OK && paths.isolated);

    const fastfs_mount_id mount = make_id(0x21);
    const fastfs_request_key key = make_key(0x31);
    fm::MountPointLeaseRegistry registry(identity);
    fm::MountPointLeaseSnapshot lease{};
    bool replayed = false;
    const auto reserve_status = registry.reserve_automatic(
        paths, mount, key, {source}, &lease, &replayed, &error);
    check("自动根预留 carrier leaf 成功", reserve_status == FASTFS_STATUS_OK);
    check("预留不是重放", !replayed);
    check("预留捕获了准入期 identity",
          lease.directory.volume_serial != 0 &&
              std::any_of(lease.directory.file_id.begin(),
                          lease.directory.file_id.end(),
                          [](uint8_t byte) { return byte != 0; }));
    if (reserve_status != FASTFS_STATUS_OK) {
        std::printf("     reserve error: %s\n", error.c_str());
        return 1;
    }

    /* 规则 1：租约命中 → 用准入期 identity（即使传入的路径指向别的目录）。 */
    {
        fastfs_mount_directory_identity_v1 selected{};
        std::string select_error;
        const auto status = fm::select_mount_directory_identity(
            &registry, mount, key, other, &selected, &select_error);
        fastfs_mount_directory_identity_v1 fresh_other{};
        const bool fresh_ok = capture(other, &fresh_other);
        check("租约命中时返回准入期 identity",
              status == FASTFS_STATUS_OK &&
                  fastfs_mount_directory_identity_v1_is_valid(&selected) &&
                  selected.volume_serial == lease.directory.volume_serial &&
                  std::memcmp(selected.file_id, lease.directory.file_id.data(),
                              sizeof(selected.file_id)) == 0);
        check("租约 identity 优先于现采值",
              fresh_ok && !fastfs_mount_directory_identity_v1_equal(&selected,
                                                                    &fresh_other));
    }

    /* 规则 1 的键契约：request key 不匹配 → 不算租约命中。 */
    {
        fastfs_mount_directory_identity_v1 selected{};
        std::string select_error;
        const auto status = fm::select_mount_directory_identity(
            &registry, mount, make_key(0x99), other, &selected, &select_error);
        fastfs_mount_directory_identity_v1 fresh_other{};
        check("request key 不匹配时不借用租约 identity",
              status == FASTFS_STATUS_OK &&
                  capture(other, &fresh_other) &&
                  fastfs_mount_directory_identity_v1_equal(&selected, &fresh_other));
    }

    /* 规则 2：无租约 → 现采当前目录。 */
    {
        fastfs_mount_directory_identity_v1 selected{};
        std::string select_error;
        const auto status = fm::select_mount_directory_identity(
            nullptr, mount, key, other, &selected, &select_error);
        fastfs_mount_directory_identity_v1 fresh_other{};
        check("无租约时现采当前目录",
              status == FASTFS_STATUS_OK &&
                  capture(other, &fresh_other) &&
                  fastfs_mount_directory_identity_v1_equal(&selected, &fresh_other));
    }

    /* 规则 3：目录不可用 → 显式 absent，不猜。 */
    {
        fastfs_mount_directory_identity_v1 selected{};
        std::string select_error;
        const auto status = fm::select_mount_directory_identity(
            nullptr, mount, key, root + L"\\not-there", &selected, &select_error);
        check("目录不存在时返回显式 absent",
              status == FASTFS_STATUS_OK &&
                  fastfs_mount_directory_identity_v1_is_absent(&selected));
        check("absent 情形给出可诊断原因", !select_error.empty());
    }

    /* 预留幂等：同一 (mount, key) 重复预留 → replayed + 同一目录。 */
    {
        fm::MountPointLeaseSnapshot again{};
        bool again_replayed = false;
        std::string again_error;
        const auto status = registry.reserve_automatic(
            paths, mount, key, {source}, &again, &again_replayed, &again_error);
        check("重复预留是重放且目录不变",
              status == FASTFS_STATUS_OK && again_replayed &&
                  again.directory.volume_serial == lease.directory.volume_serial &&
                  std::memcmp(again.directory.file_id.data(),
                              lease.directory.file_id.data(),
                              sizeof(again.directory.file_id)) == 0);
    }

    /* 预留路径必须落在自动根下，且是 carrier 目录。 */
    {
        check("预留目录位于隔离自动根下",
              path_below(paths.mount_root, lease.path));
        check("预留目录确实存在",
              GetFileAttributesW(lease.path.c_str()) != INVALID_FILE_ATTRIBUTES);
    }

    std::printf("==== FA06.11 identity selection: %u/%u PASS ====\n", passed,
                passed + failed);
    return failed ? 1 : 0;
}
