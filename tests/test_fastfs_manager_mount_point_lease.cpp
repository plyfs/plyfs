/** FA06.03：唯一 build-tree 目录专项；不挂载、不连接 pipe/SCM、不删除现场。 */
#include "runtime/manager/manager_mount_point_lease.h"
#include <aclapi.h>
#include <sddl.h>
#include <algorithm>
#include <cstdio>
#include <thread>

namespace fm = fastfs::manager;
namespace {
unsigned total = 0, failures = 0;
void check(const char *name, bool ok)
{
    ++total; if (!ok) ++failures;
    std::printf("%s: %s (win32=%lu)\n", ok ? "PASS" : "FAIL", name, GetLastError());
    std::fflush(stdout);
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id value; fastfs_runtime_id_init(&value); value.bytes[0] = seed; return value;
}
fastfs_request_key key(uint8_t seed)
{
    fastfs_request_key value{}; value.struct_size = sizeof(value);
    value.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    value.client_id = id(seed); value.request_id = id(seed + 1); return value;
}
std::wstring hex(const fastfs_runtime_id &value)
{
    const wchar_t *digits = L"0123456789abcdef"; std::wstring result;
    for (auto byte : value.bytes) { result += digits[byte >> 4]; result += digits[byte & 15]; }
    return result;
}
struct Environment final {
    std::wstring name, old; bool present;
    Environment(const wchar_t *variable, const wchar_t *value) : name(variable)
    {
        wchar_t buffer[32768]{}; SetLastError(ERROR_SUCCESS);
        const DWORD size = GetEnvironmentVariableW(variable, buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(variable, value);
    }
    ~Environment() { SetEnvironmentVariableW(name.c_str(), present ? old.c_str() : nullptr); }
};
bool fixture_directory(const std::wstring &path, const fm::UserSessionIdentity &identity)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    const auto sddl = L"O:" + identity.user_sid_text + L"D:P(A;OICI;GA;;;" +
        identity.user_sid_text + L")(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd, FALSE};
    const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(sd); return created;
}
fm::ManagerMountRootPaths paths(const std::wstring &runtime)
{
    return {runtime, runtime + L"\\mounts-v1", true};
}
bool exists(const std::wstring &path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }
bool can_write(const std::wstring &path)
{
    // 只申请目录数据写权限，不实际写内容。
    HANDLE directory = CreateFileW(path.c_str(), FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
        FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    CloseHandle(directory); return true;
}
bool can_open_rights(const std::wstring &path, DWORD access)
{
    HANDLE handle = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    CloseHandle(handle); return true;
}
std::wstring dacl(const std::wstring &path)
{
    PSECURITY_DESCRIPTOR sd = nullptr; LPWSTR text = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) return {};
    std::wstring result;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        DACL_SECURITY_INFORMATION, &text, nullptr)) { result = text; LocalFree(text); }
    LocalFree(sd); return result;
}
bool owner_is(const std::wstring &path, PSID expected)
{
    PSECURITY_DESCRIPTOR sd = nullptr; PSID owner = nullptr;
    const DWORD code = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd);
    const bool ok = code == ERROR_SUCCESS && owner && EqualSid(owner, expected);
    if (sd) LocalFree(sd); return ok;
}
bool retained_file(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const char value[] = "FA06 synthetic retained sentinel"; DWORD count = 0;
    const bool ok = WriteFile(file, value, sizeof(value) - 1, &count, nullptr) && count == sizeof(value) - 1;
    CloseHandle(file); return ok;
}
}

int main()
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t image[32768]{}; GetModuleFileNameW(nullptr, image, 32768);
    std::wstring module(image); module.resize(module.find_last_of(L"\\/"));
    const auto root = module + L"\\test-work\\fa06-mount-lease-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const auto runtime = root + L"\\runtime", source = root + L"\\source", cache = root + L"\\cache";
    const bool prepared = fixture_directory(root, identity) && fixture_directory(runtime, identity) &&
        fixture_directory(source, identity) && fixture_directory(cache, identity);
    check("只创建本轮 build-tree 当前用户 owner 的 fixture", prepared);
    if (!prepared) return 1;
    uint8_t administrators[SECURITY_MAX_SID_SIZE]{}; DWORD size = sizeof(administrators); BOOL admin = FALSE;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &size);
    CheckTokenMembership(nullptr, administrators, &admin);
    std::printf("ENABLED_ADMIN=%s\n", admin ? "true" : "false");
    fm::ManagerMountRootPaths resolved;
    std::string error;
    {
        Environment env(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime.c_str());
        check("显式测试根只读解析为 mounts-v1，不创建目录",
            fm::resolve_manager_mount_root(&resolved, &error) == FASTFS_STATUS_OK &&
            resolved.anchor == runtime && resolved.mount_root == runtime + L"\\mounts-v1" &&
            resolved.isolated && !exists(resolved.mount_root));
    }
    for (const auto *bad : {L"", L"relative", L"D:\\", L"D:\\bad\\..\\root", L"\\\\server\\share",
                           L"\\\\?\\D:\\bad", L"D:\\NUL\\root", L"D:\\bad*\\root"}) {
        Environment env(L"FASTFS_MANAGER_RUNTIME_ROOT", bad);
        check("空/相对/volume/device/dotdot/通配/DOS 测试根不回退",
            fm::resolve_manager_mount_root(&resolved, &error) == FASTFS_STATUS_INVALID_ARGUMENT && resolved.mount_root.empty());
    }
    {
        Environment env(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
        const auto fake = root + L"\\fake-localappdata";
        Environment spoof(L"LOCALAPPDATA", fake.c_str());
        check("Known Folder 生产解析忽略 LOCALAPPDATA 文本且不写入假目录",
            fm::resolve_manager_mount_root(&resolved, &error) == FASTFS_STATUS_OK && !resolved.isolated &&
            resolved.anchor != fake && resolved.mount_root == resolved.anchor + L"\\PlyFS\\mounts\\v1" && !exists(fake));
    }
    auto selected = paths(runtime);
    Environment active_runtime(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime.c_str());
    const std::vector<std::wstring> excluded{source, cache};
    fm::MountPointLeaseSnapshot first, value;
    bool replayed = false;
    const auto first_mount = id(0x11);
    const auto first_key = key(0x21);
    {
        fm::MountPointLeaseRegistry registry(identity, 2);
        check("零 mount ID 拒绝且不创建根", registry.reserve_automatic(selected, id(0), first_key,
            excluded, &value, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(selected.mount_root));
        auto forged = selected; forged.mount_root += L"-foreign";
        check("派生根被篡改拒绝且不创建目录", registry.reserve_automatic(forged, first_mount, first_key,
            excluded, &value, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(forged.mount_root));
        const auto wrong_runtime = root + L"\\not-configured";
        check("调用方不能伪造另一隔离配置根", registry.reserve_automatic(paths(wrong_runtime), first_mount, first_key,
            excluded, &value, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED && !exists(wrong_runtime));
        check("source/upper/cache 递归关系在创建前拒绝", registry.reserve_automatic(selected,
            first_mount, first_key, {runtime}, &value, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(selected.mount_root));
        check("不确定排除路径在创建前拒绝", registry.reserve_automatic(selected, first_mount,
            first_key, {L"relative"}, &value, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(selected.mount_root));
        check("安全根与精确 readonly leaf 可创建并绑定 file identity", registry.reserve_automatic(selected,
            first_mount, first_key, excluded, &first, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
            first.path == selected.mount_root + L"\\" + hex(first_mount) &&
            std::any_of(first.directory.file_id.begin(), first.directory.file_id.end(), [](uint8_t b) { return b != 0; }));
        if (first.path != selected.mount_root + L"\\" + hex(first_mount)) {
            std::printf("LEASE_SAFETY_STOP=%s\n", error.c_str()); return 1;
        }
        check("Medium 数据写拒绝，High 仅按 Administrators 既有权限允许", can_write(first.path) == (admin != FALSE));
        for (DWORD access : {FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES})
            check("分别验证数据写权限，避免复合访问拒绝伪阳性", can_open_rights(first.path, access) == (admin != FALSE));
        if (!admin) {
            const auto denied_path = first.path + L"\\ordinary-write-denied.txt";
            HANDLE file = CreateFileW(denied_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            const DWORD code = GetLastError();
            if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            check("真实 Medium CREATE_NEW 数据文件拒绝且无残留", file == INVALID_HANDLE_VALUE && code == ERROR_ACCESS_DENIED && !exists(denied_path));
        }
        check("持有 identity 租约可重新打开并核对", registry.revalidate(first_mount, first_key, &error) == FASTFS_STATUS_OK);
        check("同 key/mount/path 内存回放不创建第二 leaf", registry.reserve_automatic(selected,
            first_mount, first_key, excluded, &value, &replayed, &error) == FASTFS_STATUS_OK && replayed && value.directory == first.directory);
        check("回放也拒绝变更后的递归排除域", registry.reserve_automatic(selected,
            first_mount, first_key, {runtime}, &value, &replayed, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !replayed);
        check("同 mount 不同 key 不接管", registry.reserve_automatic(selected, first_mount, key(0x31),
            excluded, &value, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
        check("同 key 不同 mount 不生成新 leaf", registry.reserve_automatic(selected, id(0x12), first_key,
            excluded, &value, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS && !exists(selected.mount_root + L"\\" + hex(id(0x12))));
        auto alias = first.path; alias[0] = L'd';
        check("显式绑定与自动分配共用 directory identity 冲突域", registry.bind_existing(alias, id(0x13), key(0x41),
            &value, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS);
        check("lease pin 阻止精确 fixture leaf 的 rename", !MoveFileExW(first.path.c_str(), (first.path + L"-blocked").c_str(), 0) &&
            !exists(first.path + L"-blocked") && exists(first.path));
        check("活动租约不允许 registry 淘汰", registry.forget_released(first_mount, first_key) == FASTFS_STATUS_BUSY);
        using S = fm::MountPointLeaseState;
        check("Reserved 不能跳过 Starting/Ready", registry.transition(first_mount, first_key, S::Ready, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
        check("Reserved→Starting→Ready", registry.transition(first_mount, first_key, S::Starting, &error) == FASTFS_STATUS_OK &&
            registry.transition(first_mount, first_key, S::Ready, &error) == FASTFS_STATUS_OK);
        check("READY 下无论证明如何都不能直接释放", registry.release_retained(first_mount, first_key,
            {true,true,true,true,true}, &error) == FASTFS_STATUS_BUSY);
        check("Ready→Draining→ReleasePending", registry.transition(first_mount, first_key, S::Draining, &error) == FASTFS_STATUS_OK &&
            registry.transition(first_mount, first_key, S::ReleasePending, &error) == FASTFS_STATUS_OK);
        for (unsigned missing = 0; missing < 5; ++missing) {
            fm::MountPointReleaseProof proof{true,true,true,true,true};
            switch (missing) {
            case 0: proof.frontend_stopped = false; break;
            case 1: proof.worker_exited = false; break;
            case 2: proof.owner_joined = false; break;
            case 3: proof.claim_released = false; break;
            default: proof.directory_retained = false;
            }
            check("任一释放事实缺失继续 ReleasePending/占用", registry.release_retained(first_mount, first_key,
                proof, &error) == FASTFS_STATUS_BUSY && registry.snapshot(first_mount, first_key, &value) == FASTFS_STATUS_OK &&
                value.state == S::ReleasePending);
        }
        check("完整停止证明可标记 Released，只保留不删除目录", registry.release_retained(first_mount, first_key,
            {true,true,true,true,true}, &error) == FASTFS_STATUS_OK && exists(first.path) &&
            registry.snapshot(first_mount, first_key, &value) == FASTFS_STATUS_OK && value.state == S::Released);
        check("Released 不再作为活动 identity 证明", registry.revalidate(first_mount, first_key, &error) == FASTFS_STATUS_BUSY);
        check("只允许淘汰 Released 记录，目录仍保留", registry.forget_released(first_mount, first_key) == FASTFS_STATUS_OK && exists(first.path));
        check("无内存账本时预占 leaf 不冒充 exact replay", registry.reserve_automatic(selected,
            first_mount, first_key, excluded, &value, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS && !replayed);
    }
    // 移动仅本轮返回的精确空 leaf；无覆盖，无删除，源/目标皆在唯一 fixture 内。
    const auto retained = first.path + L"-retained-old";
    check("关闭所有租约后只移动精确 fixture leaf 并保留旧现场", exists(first.path) && !exists(retained) &&
        MoveFileExW(first.path.c_str(), retained.c_str(), 0) && exists(retained));
    {
        fm::MountPointLeaseRegistry registry(identity);
        check("旧 leaf 移出后可创建全新目录 identity", registry.reserve_automatic(selected, first_mount,
            first_key, excluded, &value, &replayed, &error) == FASTFS_STATUS_OK && !(value.directory == first.directory));
        fm::MountPointLeaseRegistry recovery(identity);
        check("恢复拒绝同路径但不同 file identity 的替换目录", recovery.restore(first, &value, &replayed, &error) == FASTFS_STATUS_BUSY);
        fm::MountPointLeaseSnapshot current;
        registry.snapshot(first_mount, first_key, &current);
        current.state = fm::MountPointLeaseState::Ready;
        check("保存 identity 相同可重建内存租约，不伪称 Host 已恢复", recovery.restore(current,
            &value, &replayed, &error) == FASTFS_STATUS_OK && !replayed && value.state == fm::MountPointLeaseState::Ready);
        current.directory.file_id[0] ^= 1;
        check("篡改恢复 identity 拒绝并清空输出", recovery.restore(current, &value, &replayed, &error) == FASTFS_STATUS_BUSY && value.path.empty());
        current.directory.file_id[0] ^= 1;
        current.directory.volume_serial ^= 1;
        check("同 file ID 不同 volume 不被恢复", recovery.restore(current, &value, &replayed, &error) == FASTFS_STATUS_BUSY);
        current.directory.volume_serial ^= 1;
        current.state = static_cast<fm::MountPointLeaseState>(999);
        check("未知恢复状态拒绝", recovery.restore(current, &value, &replayed, &error) == FASTFS_STATUS_BUSY);
        check("容量满时不创建另一个 leaf", fm::MountPointLeaseRegistry(identity, 0).reserve_automatic(selected,
            id(0x14), key(0x51), excluded, &value, &replayed, &error) != FASTFS_STATUS_OK && !exists(selected.mount_root + L"\\" + hex(id(0x14))));
    }
    const auto occupied = selected.mount_root + L"\\" + hex(id(0x15));
    check("只创建本轮预占 fixture 与内容 sentinel", fixture_directory(occupied, identity) && retained_file(occupied + L"\\sentinel.txt"));
    {
        fm::MountPointLeaseRegistry registry(identity);
        const auto before = dacl(occupied);
        check("未知/非空预占 leaf 不改 ACL、不清空、不接管", registry.reserve_automatic(selected, id(0x15), key(0x61),
            excluded, &value, &replayed, &error) == FASTFS_STATUS_ALREADY_EXISTS && exists(occupied + L"\\sentinel.txt") && !before.empty() && dacl(occupied) == before);
        check("显式已有可写目录不转换成 readonly", registry.bind_existing(occupied, id(0x16), key(0x71),
            &value, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED && can_write(occupied));
    }
    const auto parallel_runtime = root + L"\\parallel-runtime";
    check("并发 fixture 根显式当前 SID", fixture_directory(parallel_runtime, identity));
    {
        Environment parallel_env(L"FASTFS_MANAGER_RUNTIME_ROOT", parallel_runtime.c_str());
        fm::MountPointLeaseRegistry registry(identity, 1);
        fastfs_status_t outcomes[2]{}; fm::MountPointLeaseSnapshot values[2]; bool replays[2]{};
        std::thread a([&] { outcomes[0] = registry.reserve_automatic(paths(parallel_runtime), id(0x17), key(0x81),
            excluded, &values[0], &replays[0], nullptr); });
        std::thread b([&] { outcomes[1] = registry.reserve_automatic(paths(parallel_runtime), id(0x17), key(0x81),
            excluded, &values[1], &replays[1], nullptr); });
        a.join(); b.join();
        check("并发同 key 串行创建一次并回放相同 identity", outcomes[0] == FASTFS_STATUS_OK &&
            outcomes[1] == FASTFS_STATUS_OK && replays[0] != replays[1] && values[0].directory == values[1].directory);
        check("容量满在创建前拒绝", registry.reserve_automatic(paths(parallel_runtime), id(0x18), key(0x91),
            excluded, &value, &replayed, &error) == FASTFS_STATUS_BUSY && !exists(paths(parallel_runtime).mount_root + L"\\" + hex(id(0x18))));
        check("失败支路 Reserved→Failed→ReleasePending", registry.transition(id(0x17), key(0x81), fm::MountPointLeaseState::Failed,
            &error) == FASTFS_STATUS_OK && registry.transition(id(0x17), key(0x81), fm::MountPointLeaseState::ReleasePending, &error) == FASTFS_STATUS_OK);
    }
    auto foreign = identity; foreign.user_sid.back() ^= 1;
    check("其他 SID 不得分配目录", fm::MountPointLeaseRegistry(foreign).reserve_automatic(selected, id(0x19), key(0xa1),
        excluded, &value, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED && !exists(selected.mount_root + L"\\" + hex(id(0x19))));
    if (admin) {
        const auto wrong_owner = root + L"\\wrong-owner-runtime";
        check("只构造本轮错误 owner fixture", fixture_directory(wrong_owner, identity) &&
            SetNamedSecurityInfoW(const_cast<LPWSTR>(wrong_owner.c_str()), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION, administrators, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
        Environment owner_env(L"FASTFS_MANAGER_RUNTIME_ROOT", wrong_owner.c_str());
        fm::MountPointLeaseRegistry registry(identity);
        check("错误 owner 根拒绝且不顺带修复、不创建 leaf", registry.reserve_automatic(paths(wrong_owner), id(0x1c), key(0xd1),
            excluded, &value, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED &&
            owner_is(wrong_owner, administrators) && !exists(paths(wrong_owner).mount_root));
    }
    const auto linked = root + L"\\linked-runtime";
    if (CreateSymbolicLinkW(linked.c_str(), runtime.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY | 2)) {
        Environment linked_env(L"FASTFS_MANAGER_RUNTIME_ROOT", linked.c_str());
        fm::MountPointLeaseRegistry registry(identity);
        check("reparse runtime 根拒绝，不跟随创建外部 leaf", registry.reserve_automatic(paths(linked), id(0x1a), key(0xb1),
            excluded, &value, &replayed, &error) != FASTFS_STATUS_OK && !exists(selected.mount_root + L"\\" + hex(id(0x1a))));
    } else {
        check("只有 privilege-not-held 可跳过 reparse 构造", GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
        std::puts("SKIP: reparse 向量需 High 或 Developer Mode");
    }
    HANDLE primary = nullptr, token = nullptr;
    const bool impersonated = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary) &&
        DuplicateToken(primary, SecurityImpersonation, &token) && SetThreadToken(nullptr, token);
    check("本进程 token 可构造短时 fixture impersonation", impersonated);
    if (impersonated) {
        fm::MountPointLeaseRegistry registry(identity);
        check("impersonation 时默认根与租约拒绝，不混淆当前进程用户", fm::resolve_manager_mount_root(&resolved,
            &error) == FASTFS_STATUS_ACCESS_DENIED && resolved.mount_root.empty() &&
            registry.reserve_automatic(selected, id(0x1b), key(0xc1), excluded, &value, &replayed, &error) == FASTFS_STATUS_ACCESS_DENIED);
        check("fixture token 及时 RevertToSelf", RevertToSelf() != FALSE);
    }
    if (token) CloseHandle(token);
    if (primary) CloseHandle(primary);
    std::printf("FA06.03 mount root/lease: %u PASS / %u FAIL / %u total\n", total - failures, failures, total);
    return failures ? 1 : 0;
}
