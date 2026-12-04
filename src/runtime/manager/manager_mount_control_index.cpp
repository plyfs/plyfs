#include "manager_mount_control_index.h"
#include "../worker/mount_plan_codec.h"
#include "../worker/service_owned_frontend_policy.h"

#include <aclapi.h>
#include <algorithm>

namespace fastfs::manager {
namespace {
struct Handle final {
    HANDLE value;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    bool valid() const { return value != INVALID_HANDLE_VALUE; }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
};
struct FindHandle final {
    HANDLE value;
    explicit FindHandle(HANDLE h) : value(h) {}
    ~FindHandle() { if (value != INVALID_HANDLE_VALUE) FindClose(value); }
    FindHandle(const FindHandle &) = delete;
    FindHandle &operator=(const FindHandle &) = delete;
};
bool regular(HANDLE file, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory &&
        (directory || info.nNumberOfLinks == 1);
}
bool owner_matches(HANDLE file, const UserSessionIdentity &identity, bool allow_admin)
{
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD code = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner, nullptr, nullptr, nullptr, &descriptor);
    uint8_t administrators[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(administrators);
    const bool matched = code == ERROR_SUCCESS && owner && IsValidSid(owner) &&
        (EqualSid(owner, const_cast<uint8_t *>(identity.user_sid.data())) ||
         (allow_admin && CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
             administrators, &size) && EqualSid(owner, administrators)));
    if (descriptor) LocalFree(descriptor);
    return matched;
}
void fail(std::string *error) { if (error) *error = "Manager 控制索引不安全、损坏、冲突或超容量"; }
}

bool scan_manager_mount_controls(
    const ManagerRuntimePaths &paths, const UserSessionIdentity &identity,
    std::vector<CallerMountControl> *out, std::string *error, size_t limit)
{
    if (!out) return false;
    out->clear();
    if (!identity.is_valid() || !paths.is_valid() || limit == 0 ||
        limit > FASTFS_MANAGER_MAX_MOUNTS || paths.sessions_root != paths.root + L"\\sessions" ||
        paths.manager_state_path != paths.root + L"\\manager.json") { fail(error); return false; }
    const DWORD flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    // 保留不允许 DELETE 的根/子目录句柄，读取期间不能把已校验路径换成另一目录。
    Handle root(CreateFileW(paths.root.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, flags, nullptr));
    Handle sessions(CreateFileW(paths.sessions_root.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, flags, nullptr));
    if (!root.valid() || !sessions.valid() || !regular(root.value, true) ||
        !regular(sessions.value, true) || !owner_matches(root.value, identity, false) ||
        !owner_matches(sessions.value, identity, true)) { fail(error); return false; }
    std::vector<CallerMountControl> controls;
    if (!scan_caller_mount_controls(paths, identity, &controls, error, limit)) return false;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((paths.sessions_root + L"\\.plan-v1-*.fplan").c_str(), &data);
    FindHandle enumeration(find);
    if (find == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) { *out = std::move(controls); return true; }
        fail(error); return false;
    }
    bool ok = true;
    size_t inspected = 0;
    do {
        const std::wstring name(data.cFileName);
        fastfs_mount_id mount{};
        std::string text;
        if (name.size() != 47 || ++inspected > limit ||
            (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            ok = false; break;
        }
        for (size_t index = 9; index < 41; ++index) {
            if (name[index] > 0x7f) { ok = false; break; }
            text.push_back(static_cast<char>(name[index]));
        }
        if (!ok || !parse_caller_mount_operation_id(text, &mount, error)) { ok = false; break; }
        const auto path = paths.sessions_root + L"\\" + name;
        Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        fastfs::worker::MountWorkerPlan plan;
        fastfs_status_t status = FASTFS_STATUS_INTERNAL;
        if (!file.valid() || !regular(file.value, false) ||
            !owner_matches(file.value, identity, true) ||
            !fastfs::worker::read_mount_worker_plan(path, &plan, &status, error) ||
            !fastfs_runtime_id_equal(&mount, &plan.mount_id)) { ok = false; break; }
        if (!fastfs::worker::service_owned_frontend_request_allowed(plan.frontend) ||
            plan.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
            !(plan.flags & FASTFS_MOUNT_FLAG_READ_ONLY) ||
            (plan.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION)) continue;
        const auto previous = std::find_if(controls.begin(), controls.end(),
            [&mount](const auto &item) { return fastfs_runtime_id_equal(&mount, &item.mount_id); });
        if (previous != controls.end()) {
            if (!fastfs_request_key_equal(&previous->request_key, &plan.request_key)) {
                ok = false; break;
            }
        } else {
            if (controls.size() >= limit) { ok = false; break; }
            controls.push_back({mount, plan.request_key});
        }
    } while (FindNextFileW(find, &data));
    const DWORD code = GetLastError();
    if (!ok || code != ERROR_NO_MORE_FILES) { fail(error); return false; }
    *out = std::move(controls);
    return true;
}
}
