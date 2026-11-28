/** FA06.02：唯一 build-tree 控制索引只读专项，不连接 Service/Worker，不清理失败现场。 */
#include "runtime/manager/manager_mount_control_index.h"
#include "runtime/worker/mount_plan_codec.h"
#include <aclapi.h>
#include <cstdio>

namespace fm = fastfs::manager;
namespace fw = fastfs::worker;
namespace {
unsigned total = 0, failures = 0;
void check(const char *name, bool ok)
{
    ++total; if (!ok) ++failures;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id result; fastfs_runtime_id_init(&result); result.bytes[0] = seed; return result;
}
fastfs_request_key key(uint8_t seed)
{
    fastfs_request_key result{};
    result.struct_size = sizeof(result); result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.client_id = id(seed); result.request_id = id(seed + 1); return result;
}
std::wstring wide_hex(const fastfs_runtime_id &value)
{
    const auto text = fm::caller_mount_operation_id_hex(value); return {text.begin(), text.end()};
}
bool directory(const std::wstring &path, const fm::UserSessionIdentity &identity)
{
    SECURITY_ATTRIBUTES attributes{}; PSECURITY_DESCRIPTOR descriptor = nullptr; DWORD error = 0;
    if (!fm::build_user_security_attributes(identity, &attributes, &descriptor, &error)) return false;
    const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(descriptor);
    return created && SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION, const_cast<uint8_t *>(identity.user_sid.data()),
        nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}
fm::ManagerRuntimePaths fixture(const std::wstring &root, const fm::UserSessionIdentity &identity)
{
    fm::ManagerRuntimePaths paths{root, root + L"\\sessions", root + L"\\manager.json"};
    check("唯一 fixture 根和 sessions owner 显式为当前用户", directory(root, identity) &&
          directory(paths.sessions_root, identity));
    return paths;
}
bool plan(const fm::ManagerRuntimePaths &paths, const fastfs_mount_id &mount,
          const fastfs_request_key &request)
{
    fw::MountWorkerPlan value;
    value.mount_id = mount; value.worker_id = id(0xa0); value.request_key = request;
    value.frontend = FASTFS_FRONTEND_PROJFS;
    value.source = "C:/fa06-synthetic-source"; value.mount_point = "C:/fa06-synthetic-mount";
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    return fw::write_mount_worker_plan(paths.sessions_root + L"\\.plan-v1-" + wide_hex(mount) +
        L".fplan", value, &status, nullptr);
}
bool owner_is(const std::wstring &path, PSID expected)
{
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    PSID owner = nullptr; PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD code = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner, nullptr, nullptr, nullptr, &descriptor);
    const bool ok = code == ERROR_SUCCESS && owner && EqualSid(owner, expected);
    if (descriptor) LocalFree(descriptor); CloseHandle(file); return ok;
}
}
int main()
{
    wchar_t image[32768]{}; GetModuleFileNameW(nullptr, image, 32768);
    std::wstring module(image); module.resize(module.find_last_of(L"\\/"));
    const auto root = module + L"\\test-work\\fa06-control-index-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    auto paths = fixture(root, identity);
    std::vector<fm::CallerMountControl> controls;
    check("缺失 outbox 只读返回空且不创建目录", fm::scan_manager_mount_controls(paths,
        identity, &controls, nullptr) && controls.empty() &&
        GetFileAttributesW((root + L"\\caller-mount-outbox").c_str()) == INVALID_FILE_ATTRIBUTES);
    const auto temporary_key = key(2);
    check("临时 readonly plan 提供控制 key 而非 Worker 状态", plan(paths, id(1), temporary_key) &&
        fm::scan_manager_mount_controls(paths, identity, &controls, nullptr) && controls.size() == 1 &&
        fastfs_request_key_equal(&controls[0].request_key, &temporary_key));
    check("非法容量在读取前拒绝且清空输出", !fm::scan_manager_mount_controls(paths, identity,
        &controls, nullptr, 0) && controls.empty());
    check("控制索引超容量不返回部分成功", plan(paths, id(3), key(4)) &&
        !fm::scan_manager_mount_controls(paths, identity, &controls, nullptr, 1) && controls.empty());
    auto wrong_paths = paths; wrong_paths.sessions_root += L"-foreign";
    check("派生路径不匹配时拒绝", !fm::scan_manager_mount_controls(wrong_paths, identity,
        &controls, nullptr) && controls.empty());
    auto foreign = identity; foreign.user_sid.back() ^= 1;
    check("其他 SID 不能扫描当前用户控制索引", !fm::scan_manager_mount_controls(paths,
        foreign, &controls, nullptr) && controls.empty());

    auto persistent = fixture(root + L"-persistent", identity);
    fm::CallerMountOutboxEntry entry; std::string error;
    check("合成 caller outbox 可持久化但不发送 Service", fm::prepare_caller_persistent_mount_outbox(
        persistent, identity, id(0x50), id(0x60), "C:/fa06-synthetic-source",
        "C:/fa06-synthetic-mount", 0, &entry, &error) == fm::CallerMountOutboxPrepareStatus::Created);
    check("持久控制索引仅保留 mount/key", fm::scan_manager_mount_controls(persistent, identity,
        &controls, &error) && controls.size() == 1 &&
        fastfs_runtime_id_equal(&controls[0].mount_id, &entry.persistent_mount_id));
    check("plan/outbox 精确相同 mount/key 去重", plan(persistent, entry.persistent_mount_id,
        entry.request_key) && fm::scan_manager_mount_controls(persistent, identity, &controls,
        &error) && controls.size() == 1);
    check("outbox 非法容量也清空既有结果", !fm::scan_caller_mount_controls(persistent,
        identity, &controls, &error, 0) && controls.empty());
    check("相同 mount 的冲突 key fail closed", plan(persistent, entry.persistent_mount_id,
        key(0x70)) && !fm::scan_manager_mount_controls(persistent, identity, &controls,
        &error) && controls.empty());
    fm::CallerMountOutboxEntry second;
    check("outbox 超容量拒绝完整请求，不返回部分控制 key",
        fm::prepare_caller_persistent_mount_outbox(persistent, identity, id(0x80), id(0x90),
            "C:/fa06-synthetic-source", "C:/fa06-synthetic-mount-second", 0, &second,
            &error) == fm::CallerMountOutboxPrepareStatus::Created &&
        !fm::scan_caller_mount_controls(persistent, identity, &controls, &error, 1) && controls.empty());

    auto corrupt = fixture(root + L"-corrupt", identity);
    const auto bad = corrupt.sessions_root + L"\\.plan-v1-" + wide_hex(id(6)) + L".fplan";
    HANDLE file = CreateFileW(bad.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0; const bool bad_written = file != INVALID_HANDLE_VALUE &&
        WriteFile(file, "bad", 3, &written, nullptr) && written == 3;
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    check("损坏 plan 不成为控制身份", bad_written && !fm::scan_manager_mount_controls(corrupt,
        identity, &controls, nullptr) && controls.empty());
    auto alias = fixture(root + L"-alias", identity);
    const auto link = alias.sessions_root + L"\\.plan-v1-" + wide_hex(id(7)) + L".fplan";
    if (CreateSymbolicLinkW(link.c_str(), bad.c_str(), 2)) {
        check("reparse plan 不跟随目标", !fm::scan_manager_mount_controls(alias, identity,
            &controls, nullptr) && controls.empty());
    } else {
        check("仅 privilege-not-held 可以跳过 symlink 向量", GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
        std::printf("SKIP: symlink 向量需 High token 或 Developer Mode\n");
    }
    uint8_t admin[SECURITY_MAX_SID_SIZE]{}; DWORD size = sizeof(admin); BOOL enabled = FALSE;
    if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &size) &&
        CheckTokenMembership(nullptr, admin, &enabled) && enabled) {
        const auto box = persistent.root + L"\\caller-mount-outbox";
        check("只修改本 fixture owner 以构造负向向量", SetNamedSecurityInfoW(
            const_cast<LPWSTR>(box.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            admin, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
        check("LIST 读取错误 owner 拒绝且不修复", !fm::scan_caller_mount_controls(persistent,
            identity, &controls, &error) && controls.empty() && owner_is(box, admin));
        fm::CallerMountOutboxEntry loaded;
        check("STATUS outbox 读取也不顺带修复 owner", !fm::load_caller_mount_outbox(persistent,
            identity, entry.operation_id, &loaded, &error) && owner_is(box, admin));
    } else std::printf("SKIP: owner 篡改只在本 fixture 的 High token 验证\n");
    std::printf("FA06.02 control index: %u PASS / %u FAIL / %u total\n", total - failures, failures, total);
    return failures ? 1 : 0;
}
