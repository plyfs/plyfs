#include "manager_host.h"

#include "manager_session_claim.h"
#include "manager_mount_control_index.h"
#include "manager_mount_point_lease.h"
#include "manager_mount_identity_selection.h"
#include "manager_mount_terminal_decision.h"
#include "manager_open_mount_codec.h"
#include "manager_carrier_broker.h"
#include "manager_carrier_leaf_lease.h"
#include "worker_reconnect_server.h"
#include "../worker/mount_plan_codec.h"
#include "../contracts/mount_directory_identity.h"
#include "../security/dokany_crash_guard.h"
#include "../security/trusted_driver_dll.h"
#include "../security/volume_mount_reparse.h"
#include "../worker/service_owned_frontend_policy.h"
#include "../service/persistent_mount_catalog.h"
#include "../service/bound_mount_definition_codec.h"
#include "../service/carrier_user_facts_protocol.h"
#include "../service/source_owner_composition.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <winioctl.h>
#include <algorithm>
#include <chrono>
#include <cwctype>
#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <utility>
#include <vector>

namespace fastfs::manager {
namespace {

constexpr DWORD k_pipe_open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
constexpr DWORD k_pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                              PIPE_REJECT_REMOTE_CLIENTS;
constexpr ULONGLONG k_manager_run_timeout_ms = 5ULL * 60ULL * 1000ULL;
constexpr fastfs_runtime_capabilities_t k_bound_temporary_capabilities =
    FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1 |
    FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
    FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
    FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;
constexpr uint32_t k_bound_temporary_required_roles =
    static_cast<uint32_t>(fastfs::service::CoveredPathRole::SourceReadExistingFile) |
    static_cast<uint32_t>(fastfs::service::CoveredPathRole::MountControl) |
    static_cast<uint32_t>(fastfs::service::CoveredPathRole::CarrierBindingAudit);

uint32_t map_service_operation_state_to_mount_state(uint32_t operation_state,
                                                    bool *valid_out = nullptr) noexcept
{
    if (valid_out != nullptr) *valid_out = true;
    switch (operation_state) {
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED:
        return FASTFS_MOUNT_STATE_FAILED;
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED:
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS:
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING:
        return FASTFS_MOUNT_STATE_STARTING;
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY:
        return FASTFS_MOUNT_STATE_READY;
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING:
        return FASTFS_MOUNT_STATE_DRAINING;
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED:
    case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED:
        return FASTFS_MOUNT_STATE_STOPPED;
    default:
        if (valid_out != nullptr) *valid_out = false;
        return FASTFS_MOUNT_STATE_FAILED;
    }
}

void convert_bound_terminal_reply(
    const fastfs_service_bound_mount_operation_terminal_reply &src,
    fastfs_service_persistent_mount_operation_terminal_reply *dst) noexcept
{
    if (dst == nullptr) return;
    fastfs_service_persistent_mount_operation_terminal_reply_init(dst);
    dst->status = src.status;
    dst->terminal_state = src.terminal_state;
    dst->operation_phase = src.operation_phase;
    dst->worker_observation = src.worker_observation;
    dst->owner_disposition = src.owner_disposition;
    dst->owner_released = src.owner_released;
    dst->claim_released = src.claim_released;
    dst->record_service_epoch = src.record_service_epoch;
    dst->current_service_epoch = src.current_service_epoch;
    dst->registration_epoch = src.registration_epoch;
    dst->owner_fence_service_epoch = src.owner_fence_service_epoch;
    dst->record_revision = src.record_revision;
}

bool stop_requested(HANDLE stop_event)
{
    return stop_event != nullptr &&
           WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0;
}

bool dacl_allows_local_service(const std::wstring &path, DWORD required_mask)
{
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD sec_err = GetNamedSecurityInfoW(
        path.c_str(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        &dacl,
        nullptr,
        &sd);
    if (sec_err != ERROR_SUCCESS) {
        if (sd != nullptr) LocalFree(sd);
        return false;
    }
    if (dacl == nullptr) {
        LocalFree(sd);
        return true;
    }

    BYTE local_service_sid[SECURITY_MAX_SID_SIZE]{};
    BYTE world_sid[SECURITY_MAX_SID_SIZE]{};
    BYTE auth_users_sid[SECURITY_MAX_SID_SIZE]{};
    BYTE builtin_users_sid[SECURITY_MAX_SID_SIZE]{};
    DWORD cb1 = sizeof(local_service_sid);
    DWORD cb2 = sizeof(world_sid);
    DWORD cb3 = sizeof(auth_users_sid);
    DWORD cb4 = sizeof(builtin_users_sid);
    const bool sids_ok =
        CreateWellKnownSid(WinLocalServiceSid, nullptr, local_service_sid, &cb1) != FALSE &&
        CreateWellKnownSid(WinWorldSid, nullptr, world_sid, &cb2) != FALSE &&
        CreateWellKnownSid(WinAuthenticatedUserSid, nullptr, auth_users_sid, &cb3) != FALSE &&
        CreateWellKnownSid(WinBuiltinUsersSid, nullptr, builtin_users_sid, &cb4) != FALSE;
    if (!sids_ok) {
        LocalFree(sd);
        return false;
    }
    const auto matches_local_service_group = [&](PSID sid) -> bool {
        return sid != nullptr &&
               (EqualSid(sid, local_service_sid) != FALSE ||
                EqualSid(sid, world_sid) != FALSE ||
                EqualSid(sid, auth_users_sid) != FALSE ||
                EqualSid(sid, builtin_users_sid) != FALSE);
    };

    ACL_SIZE_INFORMATION acl_info{};
    if (GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) == FALSE) {
        LocalFree(sd);
        return false;
    }
    static constexpr GENERIC_MAPPING k_file_generic_mapping{
        FILE_GENERIC_READ,
        FILE_GENERIC_WRITE,
        FILE_GENERIC_EXECUTE,
        FILE_ALL_ACCESS
    };
    DWORD granted_mask = 0;
    for (DWORD i = 0; i < acl_info.AceCount; ++i) {
        LPVOID ace_ptr = nullptr;
        if (GetAce(dacl, i, &ace_ptr) == FALSE || ace_ptr == nullptr) continue;
        const auto *header = static_cast<const ACE_HEADER *>(ace_ptr);
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
            const auto *ace = static_cast<const ACCESS_DENIED_ACE *>(ace_ptr);
            DWORD mask = ace->Mask;
            GENERIC_MAPPING mapping = k_file_generic_mapping;
            MapGenericMask(&mask, &mapping);
            if (matches_local_service_group(const_cast<DWORD *>(&ace->SidStart)) &&
                (mask & required_mask) != 0) {
                LocalFree(sd);
                return false;
            }
        } else if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(ace_ptr);
            if (matches_local_service_group(const_cast<DWORD *>(&ace->SidStart))) {
                DWORD mask = ace->Mask;
                GENERIC_MAPPING mapping = k_file_generic_mapping;
                MapGenericMask(&mask, &mapping);
                granted_mask |= mask;
            }
        }
    }
    LocalFree(sd);
    return (granted_mask & required_mask) == required_mask;
}

/*
 * 当且仅当 source_path 是当前用户可读、非 reparse 的真实本地文件或目录，但
 * NT AUTHORITY\LocalService 缺乏读取/元数据权限（如 C:\Users\<user>\Desktop|Downloads|Documents）
 * 时返回 true。若 LocalService 本身已有权限，则保持严格 fail-closed，不绕过 Service 拒绝。
 */
bool source_requires_user_session_worker(const std::wstring &source_path)
{
    if (source_path.empty()) return false;
    HANDLE handle = CreateFileW(
        source_path.c_str(),
        FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;

    const DWORD file_type = GetFileType(handle);
    BY_HANDLE_FILE_INFORMATION info{};
    const bool info_ok = file_type == FILE_TYPE_DISK &&
                         GetFileInformationByHandle(handle, &info) != FALSE &&
                         (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    const bool is_dir = info_ok && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    CloseHandle(handle);
    if (!info_ok) return false;

    if (!is_dir) {
        HANDLE read_handle = CreateFileW(
            source_path.c_str(),
            FILE_READ_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (read_handle == INVALID_HANDLE_VALUE) return false;
        CloseHandle(read_handle);
    }

    const DWORD target_mask = is_dir
        ? (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL)
        : (FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL);
    if (!dacl_allows_local_service(source_path, target_mask)) {
        return true;
    }

    std::wstring current = source_path;
    while (current.size() > 3) {
        const size_t slash = current.find_last_of(L"\\/");
        if (slash == std::wstring::npos || slash < 2) break;
        if (slash == 2 && current[1] == L':') {
            current.resize(3);
            if (!dacl_allows_local_service(current, FILE_READ_ATTRIBUTES | READ_CONTROL)) {
                return true;
            }
            break;
        }
        current.resize(slash);
        if (!dacl_allows_local_service(current, FILE_READ_ATTRIBUTES | READ_CONTROL)) {
            return true;
        }
    }
    return false;
}

uint32_t map_mount_state_to_operation_state(uint32_t mount_state) noexcept
{
    switch (mount_state) {
    case FASTFS_MOUNT_STATE_CREATED:
    case FASTFS_MOUNT_STATE_STARTING:
        return FASTFS_MANAGER_OPERATION_IN_PROGRESS;
    case FASTFS_MOUNT_STATE_READY:
        return FASTFS_MANAGER_OPERATION_READY;
    case FASTFS_MOUNT_STATE_DRAINING:
        return FASTFS_MANAGER_OPERATION_REMOVING;
    case FASTFS_MOUNT_STATE_STOPPED:
        return FASTFS_MANAGER_OPERATION_REMOVED;
    default:
        return FASTFS_MANAGER_OPERATION_FAILED;
    }
}

uint32_t map_mount_state_to_terminal_state(uint32_t mount_state) noexcept
{
    switch (mount_state) {
    case FASTFS_MOUNT_STATE_CREATED:
    case FASTFS_MOUNT_STATE_STARTING:
        return FASTFS_OPERATION_TERMINAL_PENDING;
    case FASTFS_MOUNT_STATE_READY:
        return FASTFS_OPERATION_TERMINAL_READY;
    case FASTFS_MOUNT_STATE_DRAINING:
        return FASTFS_OPERATION_TERMINAL_REMOVING;
    case FASTFS_MOUNT_STATE_STOPPED:
        return FASTFS_OPERATION_TERMINAL_REMOVED;
    default:
        return FASTFS_OPERATION_TERMINAL_FAILED;
    }
}

std::wstring to_extended_path_local(const std::wstring &path)
{
    if (path.empty()) return path;
    if (path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0) {
        return path;
    }
    std::wstring norm = path;
    for (wchar_t &ch : norm) {
        if (ch == L'/') ch = L'\\';
    }
    if (norm.rfind(L"\\\\", 0) == 0) {
        return L"\\\\?\\UNC\\" + norm.substr(2);
    }
    if (norm.size() >= 3 && norm[1] == L':' && norm[2] == L'\\') {
        return L"\\\\?\\" + norm;
    }
    return norm;
}

bool is_safe_regular_directory(const std::wstring &path)
{
    const std::wstring ext = to_extended_path_local(path);
    const DWORD attrs = GetFileAttributesW(ext.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool is_projfs_reparse_tag_local(ULONG tag) noexcept
{
    return tag == fastfs::security::kProjfsReparseTag ||
           tag == fastfs::security::kProjfsTombstoneTag;
}

struct ReparseDeleteHeaderLocal final {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
};

bool query_object_attr_tag_local(const std::wstring &ext_path,
                                 DWORD *attrs_out,
                                 ULONG *tag_out)
{
    if (attrs_out != nullptr) *attrs_out = 0;
    if (tag_out != nullptr) *tag_out = 0;
    HANDLE h = CreateFileW(
        ext_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO info{};
    const BOOL ok = GetFileInformationByHandleEx(
        h, FileAttributeTagInfo, &info, sizeof(info));
    CloseHandle(h);
    if (ok == FALSE) return false;
    if (attrs_out != nullptr) *attrs_out = info.FileAttributes;
    if (tag_out != nullptr) {
        *tag_out = ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            ? info.ReparseTag : 0u;
    }
    return true;
}

bool is_safe_reparse_for_cleanup_handle(HANDLE h, bool expect_dir, bool allow_dokan_root = false)
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (GetFileInformationByHandleEx(
            h, FileAttributeTagInfo, &info, sizeof(info)) == FALSE) {
        return false;
    }
    const bool is_dir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (is_dir != expect_dir) return false;
    if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        !is_projfs_reparse_tag_local(info.ReparseTag)) {
        if (expect_dir && allow_dokan_root &&
            fastfs::security::is_dokan_volume_mount_point_handle(h)) {
            return true;
        }
        return false;
    }
    return true;
}

/*
 * 解锁已退役 carrier leaf 及其子项的受保护只读 DACL (0x001e00a9)：
 * - 绝不跟随任何非 ProjFS 重解析点（symlink/junction），仅在叶子目录显式允许 Dokan 卷挂载点本体；
 * - 若 require_exclusive_probe=true，先以无共享模式探测 FILE_LIST_DIRECTORY | READ_CONTROL，
 *   一旦仍有活跃 Worker/Manager/Explorer 句柄占用即刻放弃，绝不改动活跃挂载 ACL；
 * - 通过有效空 ACL + UNPROTECTED_DACL_SECURITY_INFORMATION 解除 SE_DACL_PROTECTED，
 *   恢复父目录 mounts 的 (OI)(CI) 继承权限（SY/BA/PlyFS/当前用户 Full Control）。
 */
bool unlock_retired_carrier_acl_no_follow(const std::wstring &ext_path,
                                          bool expect_dir,
                                          bool require_exclusive_probe,
                                          bool force_unlock,
                                          bool *did_unlock_out = nullptr,
                                          bool allow_dokan_root = false)
{
    if (did_unlock_out != nullptr) *did_unlock_out = false;
    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
                        (expect_dir ? FILE_FLAG_BACKUP_SEMANTICS : 0u);
    if (require_exclusive_probe) {
        HANDLE probe = CreateFileW(
            ext_path.c_str(),
            (expect_dir ? FILE_LIST_DIRECTORY : FILE_READ_DATA) | READ_CONTROL,
            0,
            nullptr,
            OPEN_EXISTING,
            flags,
            nullptr);
        if (probe == INVALID_HANDLE_VALUE) {
            return false;
        }
        const bool safe = is_safe_reparse_for_cleanup_handle(probe, expect_dir, allow_dokan_root);
        CloseHandle(probe);
        if (!safe) return false;
    }

    HANDLE h = CreateFileW(
        ext_path.c_str(),
        WRITE_DAC | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        flags,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (!is_safe_reparse_for_cleanup_handle(h, expect_dir, allow_dokan_root)) {
        CloseHandle(h);
        return false;
    }

    bool need_unlock = force_unlock;
    if (!need_unlock) {
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS &&
            sd != nullptr) {
            SECURITY_DESCRIPTOR_CONTROL control = 0;
            DWORD revision = 0;
            if (GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
                (control & SE_DACL_PROTECTED) != 0) {
                need_unlock = true;
            }
            LocalFree(sd);
        } else {
            need_unlock = true;
        }
    }

    bool ok = true;
    if (need_unlock) {
        ACL empty_dacl{};
        if (InitializeAcl(&empty_dacl, sizeof(empty_dacl), ACL_REVISION) == FALSE) {
            ok = false;
        } else {
            const DWORD rc = SetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                nullptr,
                nullptr,
                &empty_dacl,
                nullptr);
            ok = (rc == ERROR_SUCCESS);
            if (ok && did_unlock_out != nullptr) *did_unlock_out = true;
        }
    }
    CloseHandle(h);
    return ok;
}

bool clear_projfs_reparse_tag_local(const std::wstring &ext_path,
                                    ULONG tag,
                                    bool expect_dir,
                                    bool allow_acl_unlock)
{
    if (!is_projfs_reparse_tag_local(tag)) return false;
    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
                        (expect_dir ? FILE_FLAG_BACKUP_SEMANTICS : 0u);
    auto try_delete = [&]() -> DWORD {
        HANDLE h = CreateFileW(
            ext_path.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            flags,
            nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return GetLastError();
        }
        if (!is_safe_reparse_for_cleanup_handle(h, expect_dir)) {
            CloseHandle(h);
            return ERROR_ACCESS_DENIED;
        }
        ReparseDeleteHeaderLocal req{tag, 0, 0};
        DWORD dummy = 0;
        const BOOL ok = DeviceIoControl(
            h, FSCTL_DELETE_REPARSE_POINT, &req, sizeof(req), nullptr, 0, &dummy, nullptr);
        const DWORD err = ok != FALSE ? ERROR_SUCCESS : GetLastError();
        CloseHandle(h);
        return err;
    };

    DWORD err = try_delete();
    if (err == ERROR_ACCESS_DENIED && allow_acl_unlock) {
        if (unlock_retired_carrier_acl_no_follow(ext_path, expect_dir, false, true)) {
            err = try_delete();
        }
    }
    return err == ERROR_SUCCESS ||
           err == ERROR_NOT_A_REPARSE_POINT ||
           err == ERROR_FILE_NOT_FOUND ||
           err == ERROR_PATH_NOT_FOUND;
}

bool remove_file_for_cleanup_local(const std::wstring &ext_file,
                                   DWORD attrs,
                                   ULONG reparse_tag,
                                   bool allow_acl_unlock)
{
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        !is_projfs_reparse_tag_local(reparse_tag)) {
        return false;
    }
    const DWORD clear_mask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN;
    if ((attrs & clear_mask) != 0) {
        if (SetFileAttributesW(ext_file.c_str(), attrs & ~clear_mask) == FALSE &&
            GetLastError() == ERROR_ACCESS_DENIED && allow_acl_unlock) {
            (void)unlock_retired_carrier_acl_no_follow(ext_file, false, false, true);
            (void)SetFileAttributesW(ext_file.c_str(), attrs & ~clear_mask);
        }
    }
    if (DeleteFileW(ext_file.c_str()) != FALSE) return true;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
    if (err == ERROR_ACCESS_DENIED && allow_acl_unlock) {
        if (unlock_retired_carrier_acl_no_follow(ext_file, false, false, true)) {
            if ((attrs & clear_mask) != 0) {
                (void)SetFileAttributesW(ext_file.c_str(), attrs & ~clear_mask);
            }
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                is_projfs_reparse_tag_local(reparse_tag)) {
                (void)clear_projfs_reparse_tag_local(ext_file, reparse_tag, false, false);
            }
            if (DeleteFileW(ext_file.c_str()) != FALSE) return true;
            err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        }
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        is_projfs_reparse_tag_local(reparse_tag)) {
        (void)clear_projfs_reparse_tag_local(ext_file, reparse_tag, false, allow_acl_unlock);
        if (DeleteFileW(ext_file.c_str()) != FALSE) return true;
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
    }
    return false;
}

bool remove_plyfs_temp_dir_recursive(const std::wstring &dir_path,
                                     int depth,
                                     bool allow_acl_unlock,
                                     bool require_exclusive_probe,
                                     bool parent_acl_unlocked = false)
{
    if (depth > 96 || dir_path.empty()) return false;
    const std::wstring ext_dir = to_extended_path_local(dir_path);
    DWORD attrs = 0;
    ULONG tag = 0;
    if (!query_object_attr_tag_local(ext_dir, &attrs, &tag)) {
        const DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        !is_projfs_reparse_tag_local(tag)) {
        // 仅在根叶子（depth == 0）允许清理已悬空的 Dokan 卷挂载点本体；
        // 绝不递归进入挂载点，绝不触碰普通用户目录联接（\??\C:\...）。
        if (depth != 0 || tag != IO_REPARSE_TAG_MOUNT_POINT) {
            return false;
        }
        HANDLE rh = CreateFileW(
            ext_dir.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (rh == INVALID_HANDLE_VALUE) return false;
        const bool is_dokan_mp =
            fastfs::security::is_dokan_volume_mount_point_handle(rh);
        CloseHandle(rh);
        if (!is_dokan_mp) return false;

        if (require_exclusive_probe) {
            // 若普通打开成功，说明仍有活跃 Dokan 卷在提供服务，立即放弃。
            HANDLE live = CreateFileW(
                ext_dir.c_str(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                nullptr);
            if (live != INVALID_HANDLE_VALUE) {
                CloseHandle(live);
                return false;
            }
            if (!allow_acl_unlock) {
                HANDLE probe = CreateFileW(
                    ext_dir.c_str(),
                    FILE_LIST_DIRECTORY | READ_CONTROL,
                    0,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
                if (probe == INVALID_HANDLE_VALUE) return false;
                const bool safe = is_safe_reparse_for_cleanup_handle(probe, true, true);
                CloseHandle(probe);
                if (!safe) return false;
            } else if (!unlock_retired_carrier_acl_no_follow(
                           ext_dir, true, true, false, nullptr, true)) {
                return false;
            }
        } else if (allow_acl_unlock) {
            (void)unlock_retired_carrier_acl_no_follow(
                ext_dir, true, false, parent_acl_unlocked, nullptr, true);
        }

        if (RemoveDirectoryW(ext_dir.c_str()) != FALSE) return true;
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        if (err == ERROR_ACCESS_DENIED && allow_acl_unlock) {
            if (unlock_retired_carrier_acl_no_follow(ext_dir, true, false, true, nullptr, true)) {
                if (RemoveDirectoryW(ext_dir.c_str()) != FALSE) return true;
                err = GetLastError();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
            }
        }
        return false;
    }

    bool unlocked_here = false;
    if (depth == 0 && require_exclusive_probe) {
        if (!allow_acl_unlock) {
            HANDLE probe = CreateFileW(
                ext_dir.c_str(),
                FILE_LIST_DIRECTORY | READ_CONTROL,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (probe == INVALID_HANDLE_VALUE) return false;
            const bool safe = is_safe_reparse_for_cleanup_handle(probe, true);
            CloseHandle(probe);
            if (!safe) return false;
        } else if (!unlock_retired_carrier_acl_no_follow(
                       ext_dir, true, true, false, &unlocked_here)) {
            return false;
        }
    } else if (allow_acl_unlock) {
        // 自顶向下逐层解除 SE_DACL_PROTECTED 或刷新继承 DACL，确保每层子目录在
        // 清理其子文件前已从父目录继承到 Full Control 权限。
        (void)unlock_retired_carrier_acl_no_follow(
            ext_dir, true, false, parent_acl_unlocked, &unlocked_here);
    }
    const bool propagate_unlock = parent_acl_unlocked || unlocked_here;

    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        is_projfs_reparse_tag_local(tag)) {
        (void)clear_projfs_reparse_tag_local(ext_dir, tag, true, allow_acl_unlock);
    }

    bool all_children_ok = true;
    WIN32_FIND_DATAW fd{};
    const std::wstring pattern = ext_dir + L"\\*";
    HANDLE find = FindFirstFileExW(
        pattern.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }
            const std::wstring child = ext_dir + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                    !is_projfs_reparse_tag_local(fd.dwReserved0)) {
                    all_children_ok = false;
                    continue;
                }
                if (!remove_plyfs_temp_dir_recursive(
                        child, depth + 1, allow_acl_unlock, false, propagate_unlock)) {
                    all_children_ok = false;
                }
            } else {
                const ULONG child_tag =
                    ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                        ? fd.dwReserved0 : 0u;
                if (!remove_file_for_cleanup_local(
                        child, fd.dwFileAttributes, child_tag, allow_acl_unlock)) {
                    all_children_ok = false;
                }
            }
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }

    DWORD after_attrs = 0;
    ULONG after_tag = 0;
    if (!query_object_attr_tag_local(ext_dir, &after_attrs, &after_tag)) {
        const DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
    }
    if ((after_attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        if (SetFileAttributesW(ext_dir.c_str(), after_attrs & ~FILE_ATTRIBUTE_READONLY) == FALSE &&
            GetLastError() == ERROR_ACCESS_DENIED && allow_acl_unlock) {
            (void)unlock_retired_carrier_acl_no_follow(ext_dir, true, false, true);
            (void)SetFileAttributesW(ext_dir.c_str(), after_attrs & ~FILE_ATTRIBUTE_READONLY);
        }
    }
    if ((after_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        is_projfs_reparse_tag_local(after_tag)) {
        (void)clear_projfs_reparse_tag_local(ext_dir, after_tag, true, allow_acl_unlock);
    }
    if (RemoveDirectoryW(ext_dir.c_str()) != FALSE) return all_children_ok;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
    if (err == ERROR_ACCESS_DENIED && allow_acl_unlock) {
        if (unlock_retired_carrier_acl_no_follow(ext_dir, true, false, true)) {
            if ((after_attrs & FILE_ATTRIBUTE_READONLY) != 0) {
                (void)SetFileAttributesW(ext_dir.c_str(), after_attrs & ~FILE_ATTRIBUTE_READONLY);
            }
            if ((after_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                is_projfs_reparse_tag_local(after_tag)) {
                (void)clear_projfs_reparse_tag_local(ext_dir, after_tag, true, false);
            }
            if (RemoveDirectoryW(ext_dir.c_str()) != FALSE) return all_children_ok;
            err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        }
    }
    return false;
}

bool remove_plyfs_temp_mount_dir(const std::wstring &expected_parent,
                                 const std::wstring &target_dir,
                                 bool allow_acl_unlock = true,
                                 bool require_exclusive_probe = false)
{
    if (expected_parent.empty() || target_dir.empty()) return false;
    if (!is_safe_regular_directory(expected_parent)) return false;
    std::wstring prefix = expected_parent;
    while (!prefix.empty() && (prefix.back() == L'\\' || prefix.back() == L'/')) {
        prefix.pop_back();
    }
    if (prefix.empty()) return false;
    prefix.push_back(L'\\');
    if (target_dir.size() <= prefix.size()) return false;
    if (_wcsnicmp(target_dir.c_str(), prefix.c_str(), prefix.size()) != 0) return false;
    const std::wstring leaf = target_dir.substr(prefix.size());
    if (leaf.empty() || leaf == L"." || leaf == L".." ||
        leaf.find(L'\\') != std::wstring::npos ||
        leaf.find(L'/') != std::wstring::npos) {
        return false;
    }
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (remove_plyfs_temp_dir_recursive(
                target_dir, 0, allow_acl_unlock, require_exclusive_probe)) {
            return true;
        }
        const std::wstring ext = to_extended_path_local(target_dir);
        if (GetFileAttributesW(ext.c_str()) == INVALID_FILE_ATTRIBUTES) {
            const DWORD err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        }
        if (require_exclusive_probe) {
            // 独占探测模式遇到占用直接放弃，避免阻塞启动或误碰活跃挂载。
            return false;
        }
        if (attempt + 1 < 3) Sleep(80);
    }
    return false;
}

bool is_strict_32hex_mount_id_local(const std::wstring &name) noexcept
{
    if (name.size() != 32) return false;
    for (wchar_t ch : name) {
        const bool is_digit = (ch >= L'0' && ch <= L'9');
        const bool is_lower_hex = (ch >= L'a' && ch <= L'f');
        if (!is_digit && !is_lower_hex) return false;
    }
    return true;
}

bool resolve_program_data_root_local(std::wstring *out)
{
    if (out == nullptr) return false;
    out->clear();
    PWSTR known = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &known)) &&
        known != nullptr && known[0] != L'\0') {
        *out = known;
        CoTaskMemFree(known);
        return true;
    }
    if (known != nullptr) CoTaskMemFree(known);
    wchar_t buf[32768]{};
    const DWORD len = GetEnvironmentVariableW(L"ProgramData", buf, 32768);
    if (len > 0 && len < 32768) {
        out->assign(buf, len);
        return true;
    }
    return false;
}

std::wstring sanitize_readable_mount_stem(const std::wstring &source_path)
{
    std::wstring s = source_path;
    const size_t hash_pos = s.find(L'#');
    if (hash_pos != std::wstring::npos) s.resize(hash_pos);
    while (!s.empty() && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    const size_t slash = s.find_last_of(L"\\/");
    std::wstring name = (slash == std::wstring::npos) ? s : s.substr(slash + 1);
    const size_t dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos && dot > 0) {
        name.resize(dot);
    }
    std::wstring out;
    out.reserve(std::min<size_t>(name.size(), 32));
    for (wchar_t ch : name) {
        if (out.size() >= 32) break;
        if (ch < 32 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' ||
            ch == L'/' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*') {
            out.push_back(L'_');
        } else {
            out.push_back(ch);
        }
    }
    while (!out.empty() && (out.back() == L' ' || out.back() == L'.')) out.pop_back();
    while (!out.empty() && (out.front() == L' ' || out.front() == L'.')) out.erase(out.begin());
    if (out.empty()) return L"mount";
    std::wstring upper = out;
    for (wchar_t &ch : upper) ch = static_cast<wchar_t>(std::towupper(ch));
    if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL" ||
        (upper.size() == 4 && (upper.compare(0, 3, L"COM") == 0 || upper.compare(0, 3, L"LPT") == 0) &&
         upper[3] >= L'1' && upper[3] <= L'9')) {
        return L"mount";
    }
    return out;
}

using CanonicalSourceIdentity = ManagerHost::CanonicalSourceIdentity;

CanonicalSourceIdentity capture_canonical_source_identity(const std::wstring &raw_source)
{
    CanonicalSourceIdentity id{};
    if (raw_source.empty() || raw_source.find(L"://") != std::wstring::npos) return id;
    std::wstring path = raw_source;
    std::wstring fragment;
    const size_t hash_pos = path.find(L'#');
    if (hash_pos != std::wstring::npos) {
        fragment = path.substr(hash_pos + 1);
        path.resize(hash_pos);
    }
    HANDLE h = CreateFileW(
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return id;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileType(h) == FILE_TYPE_DISK &&
                    GetFileInformationByHandle(h, &info) != FALSE;
    CloseHandle(h);
    if (!ok) return id;
    id.valid = true;
    id.volume_serial = info.dwVolumeSerialNumber;
    id.file_index_high = info.nFileIndexHigh;
    id.file_index_low = info.nFileIndexLow;
    id.file_size_high = info.nFileSizeHigh;
    id.file_size_low = info.nFileSizeLow;
    id.mtime_high = info.ftLastWriteTime.dwHighDateTime;
    id.mtime_low = info.ftLastWriteTime.dwLowDateTime;
    id.fragment = std::move(fragment);
    return id;
}

bool canonical_source_identity_equal(const CanonicalSourceIdentity &a,
                                     const CanonicalSourceIdentity &b) noexcept
{
    return a.valid && b.valid &&
           a.volume_serial == b.volume_serial &&
           a.file_index_high == b.file_index_high &&
           a.file_index_low == b.file_index_low &&
           a.file_size_high == b.file_size_high &&
           a.file_size_low == b.file_size_low &&
           a.mtime_high == b.mtime_high &&
           a.mtime_low == b.mtime_low &&
           a.fragment == b.fragment;
}

bool path_inaccessible_to_local_service(const std::wstring &target_path)
{
    if (target_path.empty()) return false;
    std::wstring current = target_path;
    while (!current.empty() && (current.back() == L'\\' || current.back() == L'/')) {
        if (current.size() <= 3 && current.size() >= 2 && current[1] == L':') break;
        current.pop_back();
    }
    // 找到已存在的目录或最近已存在的父目录
    while (!current.empty()) {
        const DWORD attrs = GetFileAttributesW(current.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                // 目标目录本身可能是已就绪的 WinFsp/ProjFS 挂载点（reparse point），
                // 不能直接返回 false 误判为 LocalService 可访问；继续向上检查父目录 ACL。
                const size_t slash = current.find_last_of(L"\\/");
                if (slash == std::wstring::npos || slash < 2) break;
                if (slash == 2 && current[1] == L':') {
                    current.resize(3);
                    if (!dacl_allows_local_service(
                            current, FILE_READ_ATTRIBUTES | READ_CONTROL)) {
                        return true;
                    }
                    break;
                }
                current.resize(slash);
                continue;
            }
            if (!dacl_allows_local_service(
                    current, FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
                             FILE_READ_ATTRIBUTES | READ_CONTROL)) {
                return true;
            }
            break;
        }
        const size_t slash = current.find_last_of(L"\\/");
        if (slash == std::wstring::npos || slash < 2) break;
        if (slash == 2 && current[1] == L':') {
            current.resize(3);
            break;
        }
        current.resize(slash);
    }
    while (current.size() > 3) {
        const size_t slash = current.find_last_of(L"\\/");
        if (slash == std::wstring::npos || slash < 2) break;
        if (slash == 2 && current[1] == L':') {
            current.resize(3);
            if (!dacl_allows_local_service(current, FILE_READ_ATTRIBUTES | READ_CONTROL)) {
                return true;
            }
            break;
        }
        current.resize(slash);
        if (!dacl_allows_local_service(current, FILE_READ_ATTRIBUTES | READ_CONTROL)) {
            return true;
        }
    }
    return false;
}

std::string sanitize_tsv_field(const std::string &in)
{
    std::string out;
    out.reserve(in.size());
    for (char ch : in) {
        if (ch == '\t' || ch == '\r' || ch == '\n') out.push_back(' ');
        else out.push_back(ch);
    }
    return out;
}

std::string bytes_to_hex_utf8(const uint8_t *bytes, size_t count)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(kHex[(bytes[i] >> 4) & 0xFu]);
        out.push_back(kHex[bytes[i] & 0xFu]);
    }
    return out;
}

std::string mount_id_hex_utf8(const fastfs_mount_id &id)
{
    return bytes_to_hex_utf8(id.bytes, sizeof(id.bytes));
}

std::string request_key_hex_utf8(const fastfs_request_key &key)
{
    return bytes_to_hex_utf8(key.client_id.bytes, sizeof(key.client_id.bytes)) + ":" +
           bytes_to_hex_utf8(key.request_id.bytes, sizeof(key.request_id.bytes));
}

bool hex_to_bytes(const std::string &hex, uint8_t *out, size_t count)
{
    if (hex.size() != count * 2) return false;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < count; ++i) {
        const int hi = val(hex[i * 2]);
        const int lo = val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool parse_mount_id_hex_utf8(const std::string &hex, fastfs_mount_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return hex_to_bytes(hex, out->bytes, sizeof(out->bytes)) &&
           fastfs_runtime_id_is_valid(out) && !fastfs_runtime_id_is_zero(out);
}

bool parse_request_key_hex_utf8(const std::string &text, fastfs_request_key *out)
{
    if (out == nullptr) return false;
    const size_t colon = text.find(':');
    if (colon == std::string::npos) return false;
    std::memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    return hex_to_bytes(text.substr(0, colon), out->client_id.bytes, sizeof(out->client_id.bytes)) &&
           hex_to_bytes(text.substr(colon + 1), out->request_id.bytes, sizeof(out->request_id.bytes)) &&
           fastfs_request_key_is_valid(out);
}

bool write_text_file_atomic(const std::wstring &path, const std::string &content)
{
    const std::wstring tmp = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) +
                             L"." + std::to_wstring(GetCurrentThreadId());
    HANDLE h = CreateFileW(
        tmp.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = content.empty() ||
                    (WriteFile(h, content.data(), static_cast<DWORD>(content.size()),
                               &written, nullptr) != FALSE &&
                     written == content.size());
    CloseHandle(h);
    if (!ok) {
        (void)DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        (void)DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

bool read_text_file_utf8(const std::wstring &path, std::string *out)
{
    if (out == nullptr) return false;
    out->clear();
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 4 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    std::string buf(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD got = 0;
    const BOOL ok = buf.empty() ||
                    (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) != FALSE &&
                     got == buf.size());
    CloseHandle(h);
    if (!ok) return false;
    *out = std::move(buf);
    return true;
}

std::vector<std::string> split_tsv_line(const std::string &line)
{
    std::vector<std::string> cols;
    size_t start = 0;
    for (;;) {
        const size_t tab = line.find('\t', start);
        if (tab == std::string::npos) {
            cols.push_back(line.substr(start));
            break;
        }
        cols.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
    return cols;
}

bool create_user_session_mount_dir(
    const std::wstring &runtime_root,
    const std::wstring &id_hex,
    const std::wstring &excluded_source,
    std::wstring *out_path,
    fastfs_mount_directory_identity_v1 *out_identity)
{
    if (out_path == nullptr || out_identity == nullptr ||
        runtime_root.empty() || id_hex.empty()) {
        return false;
    }
    out_path->clear();
    fastfs_mount_directory_identity_v1_init(out_identity);
    if (!is_safe_regular_directory(runtime_root)) return false;

    const std::wstring user_mounts_root = runtime_root + L"\\user-mounts";
    if (!CreateDirectoryW(user_mounts_root.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    if (!is_safe_regular_directory(user_mounts_root)) return false;
    if (!excluded_source.empty() &&
        !manager_mount_root_excludes(user_mounts_root, {excluded_source}, nullptr)) {
        return false;
    }

    const std::wstring stem = sanitize_readable_mount_stem(excluded_source);
    const std::wstring short_id = id_hex.size() >= 8 ? id_hex.substr(0, 8) : id_hex;
    std::wstring leaf_path = user_mounts_root + L"\\" + stem + L"-" + short_id;
    if (!CreateDirectoryW(leaf_path.c_str(), nullptr)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
        leaf_path = user_mounts_root + L"\\" + stem + L"-" + id_hex;
        if (!CreateDirectoryW(leaf_path.c_str(), nullptr)) {
            return false;
        }
    }
    HANDLE dir_handle = CreateFileW(
        leaf_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (dir_handle == INVALID_HANDLE_VALUE) {
        (void)RemoveDirectoryW(leaf_path.c_str());
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileInformationByHandle(dir_handle, &info) != FALSE &&
                    (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                    (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                    fastfs::contracts::capture_mount_directory_identity_from_handle(
                        dir_handle, out_identity, nullptr);
    CloseHandle(dir_handle);
    if (!ok) {
        (void)RemoveDirectoryW(leaf_path.c_str());
        fastfs_mount_directory_identity_v1_init(out_identity);
        return false;
    }
    *out_path = leaf_path;
    return true;
}

bool capture_manager_pipe_caller_token(HANDLE pipe, HANDLE *out)
{
    if (out == nullptr) return false;
    *out = nullptr;
    HANDLE prior = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior)) {
        CloseHandle(prior);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        ImpersonateNamedPipeClient(pipe) == FALSE) return false;

    HANDLE thread_token = nullptr;
    bool captured = OpenThreadToken(
        GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE, TRUE,
        &thread_token) != FALSE;
    if (captured) {
        SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
        DWORD returned = 0;
        captured = GetTokenInformation(
                       thread_token, TokenImpersonationLevel, &level,
                       sizeof(level), &returned) != FALSE &&
                   returned == sizeof(level) &&
                   level >= SecurityImpersonation;
        if (captured) {
            captured = DuplicateTokenEx(
                thread_token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                SecurityImpersonation, TokenImpersonation, out) != FALSE;
        }
        CloseHandle(thread_token);
    }
    if (RevertToSelf() == FALSE) {
        if (*out != nullptr) CloseHandle(*out);
        std::terminate();
    }
    if (!captured) {
        if (*out != nullptr) CloseHandle(*out);
        *out = nullptr;
    }
    return captured;
}

std::string sid_ascii(const std::wstring &sid)
{
    std::string result;
    result.reserve(sid.size());
    for (const wchar_t value : sid) {
        if ((value < L'0' || value > L'9') &&
            value != L'S' && value != L'-') return {};
        result.push_back(static_cast<char>(value));
    }
    return result;
}

void wait_retry(HANDLE stop_event, DWORD milliseconds)
{
    if (stop_event == nullptr) {
        Sleep(milliseconds);
    } else {
        WaitForSingleObject(stop_event, milliseconds);
    }
}

void remember_error(std::atomic<DWORD> *target)
{
    if (target != nullptr) target->store(GetLastError());
}

bool wait_overlapped(HANDLE pipe,
                     HANDLE stop_event,
                     OVERLAPPED *overlapped,
                     DWORD *transferred)
{
    HANDLE events[2] = {stop_event, overlapped->hEvent};
    const DWORD count = stop_event == nullptr ? 1 : 2;
    const DWORD result = WaitForMultipleObjects(
        count,
        stop_event == nullptr ? events + 1 : events,
        FALSE,
        INFINITE);
    if (stop_event != nullptr && result == WAIT_OBJECT_0) {
        CancelIoEx(pipe, overlapped);
        WaitForSingleObject(overlapped->hEvent, INFINITE);
        return false;
    }
    if (result != (stop_event == nullptr ? WAIT_OBJECT_0 : WAIT_OBJECT_0 + 1)) {
        return false;
    }
    return GetOverlappedResult(pipe, overlapped, transferred, TRUE) != FALSE;
}

bool connect_overlapped(HANDLE pipe, HANDLE stop_event)
{
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL connected = ConnectNamedPipe(pipe, &overlapped);
    if (connected != FALSE) {
        CloseHandle(event);
        return true;
    }
    const DWORD detail = GetLastError();
    if (detail == ERROR_PIPE_CONNECTED) {
        CloseHandle(event);
        return true;
    }
    if (detail != ERROR_IO_PENDING) {
        CloseHandle(event);
        return false;
    }
    DWORD transferred = 0;
    const bool result = wait_overlapped(
        pipe, stop_event, &overlapped, &transferred);
    CloseHandle(event);
    return result;
}

uint32_t observation_for(
    fastfs::worker::WorkerSessionDisposition disposition)
{
    using fastfs::worker::WorkerSessionDisposition;
    switch (disposition) {
    case WorkerSessionDisposition::Running:
        return FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING;
    case WorkerSessionDisposition::Dead:
        return FASTFS_MANAGER_MOUNT_OBSERVATION_DEAD;
    case WorkerSessionDisposition::Terminal:
        return FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL;
    case WorkerSessionDisposition::Orphaned:
        return FASTFS_MANAGER_MOUNT_OBSERVATION_ORPHANED;
    default:
        return FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED;
    }
}

void to_wire_record(const ManagerMountRecord &source,
                    fastfs_manager_mount_record *out)
{
    if (out == nullptr) return;
    fastfs_manager_mount_record_init(out);
    out->mount_state = source.mount_state;
    out->observation = observation_for(source.inspection.disposition);
    out->mount_id_valid = source.mount_id_valid ? 1u : 0u;
    if (source.mount_id_valid) out->mount_id = source.mount_id;
    const auto &snapshot = source.inspection.snapshot;
    if (snapshot.is_valid()) {
        out->worker_id_valid = 1;
        out->worker_id = snapshot.worker_id;
        out->worker_state = snapshot.state;
        out->worker_phase = snapshot.phase;
        out->worker_status = snapshot.status;
        out->registration_valid = snapshot.registration_valid ? 1u : 0u;
        out->process_id = snapshot.process_id;
        out->process_creation_time = snapshot.process_creation_time;
        out->view_id_valid = snapshot.view_id_valid ? 1u : 0u;
        out->generation_id_valid = snapshot.generation_id_valid ? 1u : 0u;
        if (snapshot.view_id_valid) out->view_id = snapshot.view_id;
        if (snapshot.generation_id_valid)
            out->generation_id = snapshot.generation_id;
    }
}

bool validate_mount_utf8_span(const std::vector<uint8_t> &payload,
                              const fastfs_wire_span &span,
                              bool required,
                              uint64_t max_bytes = UINT64_C(32768))
{
    if (required && span.size == 0) return false;
    if (span.size == 0) return true;
    if (span.size > max_bytes ||
        span.size > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    const uint8_t *bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &span);
    if (bytes == nullptr) return false;
    for (uint64_t index = 0; index != span.size; ++index) {
        if (bytes[index] == 0) return false;
    }
    const int byte_count = static_cast<int>(span.size);
    const int wide_count = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        reinterpret_cast<LPCCH>(bytes),
        byte_count,
        nullptr,
        0);
    if (wide_count <= 0) return false;
    std::vector<wchar_t> wide(static_cast<size_t>(wide_count));
    return MultiByteToWideChar(
               CP_UTF8,
               MB_ERR_INVALID_CHARS,
               reinterpret_cast<LPCCH>(bytes),
               byte_count,
               wide.data(),
               wide_count) == wide_count;
}

/*
 * FA06.09：payload span → 宽字符文本（纯转换，不做规范化）。
 * 失败时调用方跳过路径域判定，不能把未知文本当成匹配。
 */
bool mount_text_from_span(const std::vector<uint8_t> &payload,
                          const fastfs_wire_span &span,
                          std::wstring *out)
{
    if (out == nullptr) return false;
    out->clear();
    if (span.size == 0 || span.size > static_cast<uint64_t>(32768) ||
        span.size > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    const uint8_t *bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &span);
    if (bytes == nullptr) return false;
    const int byte_count = static_cast<int>(span.size);
    const int wide_count = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        reinterpret_cast<LPCCH>(bytes),
        byte_count,
        nullptr,
        0);
    if (wide_count <= 0) return false;
    std::wstring text(static_cast<size_t>(wide_count), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8,
            MB_ERR_INVALID_CHARS,
            reinterpret_cast<LPCCH>(bytes),
            byte_count,
            text.data(),
            wide_count) != wide_count) {
        return false;
    }
    *out = std::move(text);
    return true;
}

/* FA06.09：与租约 registry 一致的规范路径比较语义（大小写不敏感 ordinal）。 */
bool manager_mount_paths_equal(const std::wstring &a, const std::wstring &b)
{
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
               static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}



/* FA06.15：宽字符路径 → UTF-8（发布腿要把预留出的 leaf 文本写进 definition 与回复）。 */
bool utf8_text(const std::wstring &input, std::string *out)
{
    if (out == nullptr) return false;
    out->clear();
    if (input.empty()) return true;
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return false;
    std::string text(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
            static_cast<int>(input.size()), text.data(), size, nullptr, nullptr) != size) {
        return false;
    }
    *out = std::move(text);
    return true;
}

bool build_persistent_mount_definition(
    const fastfs_manager_mount_request &request,
    const std::vector<uint8_t> &payload,
    fastfs::service::PersistentMountDefinition *out,
    fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_INVALID_ARGUMENT;
    if (out == nullptr ||
        (request.lifetime_mode != FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
         request.lifetime_mode != FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY)) {
        return false;
    }

    /*
     * Service-owned persistence currently has one deliberately narrow public
     * subset.  Do not silently discard a caller's capability, COW, upper,
     * budget, or shared-base request while translating it to a durable
     * definition.
     */
    if ((request.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
        (request.flags & (FASTFS_MOUNT_FLAG_COPY_ON_WRITE |
                          FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION)) != 0 ||
        request.upper_path.size != 0 ||
        request.requested_budget_bytes != 0 ||
        request.required_capabilities != 0 ||
        request.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        !fastfs::worker::service_owned_frontend_request_allowed(
            request.frontend)) {
        if (status != nullptr) *status = FASTFS_STATUS_UNSUPPORTED;
        return false;
    }

    const auto copy_span = [&payload](
        const fastfs_wire_span &span,
        bool required,
        std::string *destination) {
        if (destination == nullptr || (required && span.size == 0)) return false;
        if (span.size == 0) {
            destination->clear();
            return true;
        }
        const uint8_t *bytes = fastfs_wire_span_data(
            payload.data(), payload.size(), &span);
        if (bytes == nullptr) return false;
        try {
            destination->assign(
                reinterpret_cast<const char *>(bytes),
                static_cast<size_t>(span.size));
        } catch (...) {
            return false;
        }
        return true;
    };

    fastfs::service::PersistentMountDefinition definition;
    definition.mount_id = request.persistent_mount_id;
    definition.revision = 1;
    definition.frontend = request.frontend;
    definition.exposure_mode = request.exposure_mode;
    definition.flags = request.flags;
    definition.requested_budget_bytes = request.requested_budget_bytes;
    definition.required_capabilities = request.required_capabilities;
    definition.maximum_recovery_attempts =
        fastfs::service::kPersistentMountCatalogDefaultAttempts;
    if (request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY) {
        definition.lifetime = fastfs::service::MountLifetime::Temporary;
        definition.maximum_recovery_attempts = 1;
        if (!fastfs::service::temporary_mount_id(request.request_key,
                                                &definition.mount_id))
            return false;
    }
    if (!copy_span(request.source, true, &definition.source) ||
        !copy_span(request.mount_point, true, &definition.mount_point) ||
        !copy_span(request.upper_path, false, &definition.upper_path) ||
        !fastfs::service::validate_persistent_mount_definition(definition)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        return false;
    }
    /*
     * FA06.11 6.1: the Manager only reports the captured mount point
     * identity. When the mount point does not exist yet (the provider
     * creates it atomically) no identity is guessed: the request keeps the
     * explicit absent shape and the Service refuses to verify later.
     */
    {
        std::wstring wide_mount;
        if (fastfs::worker::utf8_to_wide(definition.mount_point, &wide_mount)) {
            fastfs_mount_directory_identity_v1 captured{};
            std::string identity_error;
            if (fastfs::contracts::capture_mount_directory_identity(
                    wide_mount, &captured, &identity_error)) {
                definition.directory_identity = captured;
            }
        }
    }
    *out = std::move(definition);
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool random_runtime_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(
               nullptr,
               out->bytes,
               static_cast<ULONG>(sizeof(out->bytes)),
               BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

std::wstring runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr,
        buffer,
        static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

HANDLE create_mount_control_pipe(const std::wstring &name,
                                 const UserSessionIdentity &identity,
                                 DWORD *last_error)
{
    if (last_error != nullptr) *last_error = ERROR_INVALID_PARAMETER;
    if (name.rfind(L"\\\\.\\pipe\\fastfs-mount-", 0) != 0 ||
        name.size() >= 256 || !identity.is_valid()) return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD security_error = ERROR_SUCCESS;
    if (!build_user_security_attributes(identity,
                                        &attributes,
                                        &descriptor,
                                        &security_error)) {
        if (last_error != nullptr) *last_error = security_error;
        return INVALID_HANDLE_VALUE;
    }
    HANDLE pipe = CreateNamedPipeW(
        name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1,
        static_cast<DWORD>(FASTFS_IPC_MAX_PAYLOAD_DEFAULT),
        static_cast<DWORD>(FASTFS_IPC_MAX_PAYLOAD_DEFAULT),
        0,
        &attributes);
    LocalFree(descriptor);
    if (pipe == INVALID_HANDLE_VALUE && last_error != nullptr) {
        *last_error = GetLastError();
    }
    return pipe;
}

bool launch_mount_worker(const std::wstring &worker_path,
                         const std::wstring &plan_path,
                         const std::wstring &control_pipe_name,
                         const std::wstring &service_pipe_name,
                         PROCESS_INFORMATION *out,
                         DWORD *last_error)
{
    if (out == nullptr || worker_path.empty() || service_pipe_name.empty())
        return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command =
        L"\"" + worker_path + L"\" --plan \"" + plan_path +
        L"\" --control-pipe \"" + control_pipe_name +
        L"\" --service-pipe \"" + service_pipe_name +
        L"\" --timeout-ms 15000";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    /* Worker 的应用目录可为隔离 runtime（提供 dwarfs.dll）；构建/产品目录
     * 仍作为 current directory，承载 vfsbridge.dll 等共享运行时依赖。 */
    const std::wstring working_directory = module_directory();
    /* P0-5：显式 lpApplicationName，禁止命令行解析歧义决定映像身份。 */
    const BOOL created = CreateProcessW(
        worker_path.c_str(),
        command_line.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup,
        out);
    if (created == FALSE && last_error != nullptr) *last_error = GetLastError();
    return created != FALSE;
}

bool accept_mount_control(HANDLE pipe,
                          HANDLE process,
                          HANDLE stop_event,
                          DWORD timeout_ms,
                          DWORD expected_client_pid)
{
    if (pipe == INVALID_HANDLE_VALUE || process == nullptr) return false;
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL connected = ConnectNamedPipe(pipe, &overlapped);
    if (connected != FALSE) {
        CloseHandle(event);
        return true;
    }
    const DWORD connect_error = GetLastError();
    if (connect_error == ERROR_PIPE_CONNECTED) {
        CloseHandle(event);
        return true;
    }
    if (connect_error != ERROR_IO_PENDING) {
        CloseHandle(event);
        return false;
    }
    HANDLE waits[] = {stop_event, event, process};
    const DWORD result = WaitForMultipleObjects(
        stop_event == nullptr ? 2 : 3,
        stop_event == nullptr ? waits + 1 : waits,
        FALSE,
        timeout_ms);
    bool ok = result == (stop_event == nullptr ? WAIT_OBJECT_0 : WAIT_OBJECT_0 + 1);
    if (ok) {
        DWORD transferred = 0;
        ok = GetOverlappedResult(pipe, &overlapped, &transferred, FALSE) != FALSE;
    } else {
        CancelIoEx(pipe, &overlapped);
        WaitForSingleObject(event, INFINITE);
    }
    CloseHandle(event);
    /* FA05-I02B-6B P0-4：private pipe 必须绑定到被启动的真实 Worker；
     * 非目标进程抢连一律 fail-closed。 */
    if (!ok) return false;
    ULONG client_pid = 0;
    if (GetNamedPipeClientProcessId(pipe, &client_pid) == FALSE ||
        client_pid == 0 || client_pid != expected_client_pid) {
        return false;
    }
    return true;
}

/*
 * FA05-I02B-6B P0-5：捕获 Worker EXE 的最终路径与 volume/file ID 身份，
 * 用于启动前 reparse-safe 门禁和启动后进程映像核对。
 */
bool capture_worker_exe_identity(const std::wstring &worker_path,
                                 std::wstring *final_path,
                                 DWORD *volume_serial,
                                 DWORD *file_index_high,
                                 DWORD *file_index_low,
                                 DWORD *last_error)
{
    if (final_path == nullptr || volume_serial == nullptr ||
        file_index_high == nullptr || file_index_low == nullptr) {
        return false;
    }
    HANDLE file = CreateFileW(worker_path.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_DELETE,
                              nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (last_error != nullptr) *last_error = GetLastError();
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(file, &info) != FALSE;
    if (ok) {
        wchar_t buffer[32768] = {};
        const DWORD length = GetFinalPathNameByHandleW(
            file,
            buffer,
            static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])),
            FILE_NAME_NORMALIZED);
        if (length > 0 &&
            length < sizeof(buffer) / sizeof(buffer[0])) {
            std::wstring final_name(buffer, length);
            /* 与 QueryFullProcessImageNameW 的驱动器路径形式对齐。 */
            const wchar_t dos_prefix[] = L"\\\\?\\";
            if (final_name.rfind(dos_prefix, 0) == 0) {
                final_name.erase(0, 4);
            }
            *final_path = std::move(final_name);
        } else {
            ok = false;
        }
    }
    CloseHandle(file);
    if (!ok) {
        if (last_error != nullptr && *last_error == ERROR_SUCCESS) {
            *last_error = GetLastError();
        }
        return false;
    }
    *volume_serial = info.dwVolumeSerialNumber;
    *file_index_high = info.nFileIndexHigh;
    *file_index_low = info.nFileIndexLow;
    return true;
}

/* 启动后核对实际进程映像与启动前捕获的最终路径一致（不区分大小写）。 */
bool verify_process_image(HANDLE process, const std::wstring &expected_path)
{
    if (process == nullptr || expected_path.empty()) return false;
    wchar_t buffer[32768] = {};
    DWORD length = static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0]));
    if (QueryFullProcessImageNameW(process, 0, buffer, &length) == FALSE) {
        return false;
    }
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) {
        return false;
    }
    const std::wstring actual(buffer, length);
    if (actual.size() != expected_path.size()) return false;
    for (size_t index = 0; index < actual.size(); ++index) {
        const wchar_t left = std::towlower(actual[index]);
        const wchar_t right = std::towlower(expected_path[index]);
        if (left != right) return false;
    }
    return true;
}

uint64_t process_creation_time_from_handle(HANDLE process)
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel{};
    FILETIME user{};
    if (process == nullptr ||
        GetProcessTimes(process,
                        &creation,
                        &exit_time,
                        &kernel,
                        &user) == FALSE) {
        return 0;
    }
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

fastfs_status_t worker_exit_status(HANDLE process)
{
    DWORD code = static_cast<DWORD>(FASTFS_STATUS_IO);
    if (process != nullptr && GetExitCodeProcess(process, &code) != FALSE &&
        code <= static_cast<DWORD>(FASTFS_STATUS_PROTOCOL)) {
        return static_cast<fastfs_status_t>(code);
    }
    return FASTFS_STATUS_IO;
}

bool build_manager_mount_payload_from_plan(
    const fastfs::worker::MountWorkerPlan &plan,
    std::vector<uint8_t> *out)
{
    if (out == nullptr || !fastfs_request_key_is_valid(&plan.request_key) ||
        plan.source.empty() || plan.mount_point.empty() ||
        plan.source.size() > FASTFS_MANAGER_MAX_PAYLOAD ||
        plan.mount_point.size() > FASTFS_MANAGER_MAX_PAYLOAD ||
        plan.upper_path.size() > FASTFS_MANAGER_MAX_PAYLOAD) {
        return false;
    }
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    request.request_key = plan.request_key;
    request.frontend = plan.frontend;
    request.exposure_mode = plan.exposure_mode;
    request.flags = plan.flags;
    request.requested_budget_bytes = plan.requested_budget_bytes;
    request.required_capabilities = plan.required_capabilities;

    size_t total = sizeof(request);
    const auto append_span = [&](const std::string &value,
                                 fastfs_wire_span *span) {
        if (span == nullptr || value.size() > UINT64_MAX - total ||
            total + value.size() > FASTFS_MANAGER_MAX_PAYLOAD) {
            return false;
        }
        fastfs_wire_span_init(span,
                              static_cast<uint64_t>(total),
                              static_cast<uint64_t>(value.size()));
        total += value.size();
        return true;
    };
    if (!append_span(plan.source, &request.source) ||
        !append_span(plan.mount_point, &request.mount_point)) {
        return false;
    }
    if (plan.upper_path.empty()) {
        fastfs_wire_span_init(&request.upper_path, 0, 0);
    } else if (!append_span(plan.upper_path, &request.upper_path)) {
        return false;
    }
    try {
        out->assign(total, 0);
    } catch (...) {
        return false;
    }
    std::memcpy(out->data(), &request, sizeof(request));
    size_t offset = sizeof(request);
    std::memcpy(out->data() + offset, plan.source.data(), plan.source.size());
    offset += plan.source.size();
    std::memcpy(out->data() + offset,
                plan.mount_point.data(),
                plan.mount_point.size());
    offset += plan.mount_point.size();
    if (!plan.upper_path.empty()) {
        std::memcpy(out->data() + offset,
                    plan.upper_path.data(),
                    plan.upper_path.size());
    }
    return fastfs_manager_mount_request_is_valid(
        reinterpret_cast<const fastfs_manager_mount_request *>(out->data()),
        out->size()) != 0;
}

} // namespace

struct ManagerHost::MountRuntime final {
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    fastfs_request_key request_key{};
    std::vector<uint8_t> request_payload;
    std::wstring plan_path;
    std::wstring control_pipe_name;
    HANDLE control_pipe = INVALID_HANDLE_VALUE;
    HANDLE worker_stop_event = nullptr;
    HANDLE reconnect_stop_event = nullptr;
    HANDLE ready_event = nullptr;
    HANDLE terminal_event = nullptr;
    std::shared_ptr<WorkerControlOwner> control_owner;
    fastfs_runtime_capabilities_t worker_supported_capabilities = 0;
    fastfs_runtime_capabilities_t required_capabilities = 0;
    ManagerRunLedger run_ledger;
    PROCESS_INFORMATION process{};
    /* FA05-I02B-6B P0-4/P0-5：启动时捕获的 Worker 身份事实。 */
    DWORD worker_process_id = 0;
    uint64_t worker_creation_time = 0;
    std::wstring worker_exe_final_path;
    DWORD worker_exe_volume_serial = 0;
    DWORD worker_exe_file_index_high = 0;
    DWORD worker_exe_file_index_low = 0;
    std::mutex state_mutex;
    fastfs_worker_status last_status{};
    /* 仅保存已由 worker.json 与 immutable .vgs 共同证明的 reference；
     * legacy/capability=0 Worker 保持全零。Manager 不生成或改写 ID。 */
    fastfs_worker_descriptor_ref descriptor{};
    fastfs_status_t terminal_status = FASTFS_STATUS_INTERNAL;
    bool ready = false;
    bool terminal = false;
    bool stopping = false;
    bool bootstrap_failed = false;
    std::wstring user_mount_dir;
    bool temporary_session = false;
    bool user_persistent = false;
    ManagerHost::CanonicalSourceIdentity source_identity;
    ManagerHost::MountStopReason stop_reason =
        ManagerHost::MountStopReason::None;
    ManagerHost::MountStopPhase stop_phase =
        ManagerHost::MountStopPhase::None;
    ManagerHost::MountStopOutcome stop_outcome =
        ManagerHost::MountStopOutcome::Failed;
    bool unmount_accepted = false;
    uint64_t terminal_sequence = 0;
    uint32_t run_in_flight = 0;
    bool reconnect_in_flight = false;
    std::condition_variable run_cv;
    std::condition_variable stop_cv;
    /* 仅作为回收完成标志；停止提交由 stop_phase 表示。 */
    std::mutex reclaim_mutex;
    std::atomic<bool> reclaimed{false};
    fastfs_manager_mount_reply reply{};
    ManagerSessionClaim claim;
    std::thread monitor;
};

struct ManagerHost::MountStopResult final {
    MountStopOutcome outcome = MountStopOutcome::Failed;
    fastfs_status_t status = FASTFS_STATUS_IO;
    bool process_exited = false;
};

ManagerHost::ManagerHost(const std::wstring &service_pipe_name,
                        fastfs_runtime_capabilities_t capabilities,
                        const std::wstring &instance_namespace_suffix,
                        const std::wstring &worker_runtime_directory)
    : service_pipe_name_(service_pipe_name),
      instance_namespace_suffix_(instance_namespace_suffix),
      worker_runtime_directory_(worker_runtime_directory),
      capabilities_(capabilities)
{
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool ManagerHost::configure_test_carrier_fixture(const std::wstring &root,
                                                 std::string *error)
{
    if (error != nullptr) error->clear();
    if (running_.load() || root.empty()) {
        if (error != nullptr) *error = "carrier fixture requires non-running ManagerHost and non-empty root";
        return false;
    }
    test_carrier_fixture_root_ = root;
    return true;
}
#endif

ManagerHost::~ManagerHost()
{
    stop();
}

ManagerRegistrationLease ManagerHost::registration() const
{
    return registration_snapshot();
}

ManagerRegistrationLease ManagerHost::registration_snapshot() const
{
    std::lock_guard<std::mutex> lock(registration_mutex_);
    return registration_;
}

bool ManagerHost::rebind_service_registration(
    uint32_t timeout_ms,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (timeout_ms == 0 || !instance_.acquired() ||
        stop_event_ == nullptr || stop_requested(stop_event_)) {
        if (error != nullptr) *error = "Manager 尚未运行或已停止";
        last_error_.store(ERROR_INVALID_STATE);
        return false;
    }

    /* 同一 Host 只允许一个 lease rotation；并发调用不能把较新的
     * registration 被较慢的旧请求覆盖。 */
    std::lock_guard<std::mutex> rebind_lock(registration_rebind_mutex_);

    ManagerRegistrationLease next;
    fastfs_status_t next_status = FASTFS_STATUS_IO;
    std::string next_error;
    const bool rebound = register_manager_with_service(
        service_pipe_name_, instance_.manager_id(), timeout_ms, &next,
        &next_status, &next_error);

    {
        std::lock_guard<std::mutex> lock(registration_mutex_);
        if (rebound && next.valid && next.service_epoch != 0) {
            registration_ = next;
            registration_status_ = FASTFS_STATUS_OK;
        } else {
            /* 不能继续拿旧 epoch 发送控制面请求；旧 lease 即使在内存中
             * 仍然完整，也已经被 Service 的 epoch fence 拒绝。 */
            registration_ = ManagerRegistrationLease{};
            registration_status_ = next_status;
        }
    }

    if (!rebound) {
        last_error_.store(ERROR_SERVICE_NOT_FOUND);
        if (error != nullptr) {
            *error = next_error.empty()
                ? "Service registration epoch rebind failed"
                : next_error;
        }
        (void)write_state(state_.load());
        return false;
    }

    (void)write_state(state_.load());
    return true;
}

bool ManagerHost::start()
{
    std::lock_guard<std::mutex> thread_lock(thread_mutex_);
    if (running_.load()) return true;
    std::string error;
    /* 启动失败在旧实现里完全静默：调用方只看到 false，磁盘上的 runtime/session
     * 状态又不可见。这里把阶段与已有错误串写到 stderr，保持不改变判定语义。 */
    auto report_start_failure = [](const char *stage, const std::string &detail) {
        std::string line = "fastfs-manager: start failed at ";
        line += stage;
        if (!detail.empty()) {
            line += ": ";
            line += detail;
        }
        std::fputs(line.c_str(), stderr);
        std::fputc('\n', stderr);
    };
    if (instance_.acquire(&error, instance_namespace_suffix_) !=
        FASTFS_STATUS_OK) {
        last_error_.store(instance_.last_platform_error());
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        report_start_failure("instance-acquire", error);
        return false;
    }
    if (!resolve_manager_runtime_paths(&runtime_paths_, &error) ||
        !ensure_manager_runtime_paths(runtime_paths_, &error)) {
        last_error_.store(ERROR_INVALID_DATA);
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        instance_.release();
        report_start_failure("runtime-paths", error);
        return false;
    }
    if (!refresh_mount_state(&error)) {
        last_error_.store(ERROR_INVALID_DATA);
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        instance_.release();
        report_start_failure("refresh-mount-state", error);
        return false;
    }
    load_mount_metadata_store();
    sweep_orphan_user_mount_dirs();
    /*
     * FA06.07 恢复门禁：在公开 pipe 与发布 READY 前，必须完整交付整表
     * Reserved 占用并安装成唯一 live 租约表。任一损坏、目录替换、identity
     * 冲突、未知项或预算超限都 fail closed：不交付部分 registry，不把恢复
     * 失败当作空表，也不修复/删除/接管磁盘记录。
     */
    if (!install_mount_request_recovery(&error)) {
        last_error_.store(ERROR_INVALID_DATA);
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        instance_.release();
        report_start_failure("mount-request-recovery", error);
        return false;
    }
    sweep_orphan_carrier_mount_dirs();
    {
        std::lock_guard<std::mutex> registration_lock(registration_mutex_);
        registration_ = ManagerRegistrationLease{};
        registration_status_ = FASTFS_STATUS_IO;
    }
    write_manager_state(runtime_paths_,
                        instance_.identity(),
                        instance_.manager_id(),
                        FASTFS_MANAGER_STATE_STARTING,
                        false,
                        0,
                        FASTFS_STATUS_BUSY,
                        nullptr);

    std::string registration_error;
    ManagerRegistrationLease initial_registration;
    fastfs_status_t initial_registration_status = FASTFS_STATUS_IO;
    register_manager_with_service(
        service_pipe_name_,
        instance_.manager_id(),
        1000,
        &initial_registration,
        &initial_registration_status,
        &registration_error);
    {
        std::lock_guard<std::mutex> registration_lock(registration_mutex_);
        registration_ = initial_registration;
        registration_status_ = initial_registration_status;
    }
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_event_ == nullptr) {
        last_error_.store(GetLastError());
        instance_.release();
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        return false;
    }
    if (!start_mount_lifecycle()) {
        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
        CloseHandle(stop_event_);
        stop_event_ = nullptr;
        instance_.release();
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        return false;
    }
    if (thread_.joinable()) thread_.join();
    state_.store(FASTFS_MANAGER_STATE_READY);
    if (!write_state(FASTFS_MANAGER_STATE_READY)) {
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        write_state(FASTFS_MANAGER_STATE_FAILED);
        stop_mount_lifecycle();
        CloseHandle(stop_event_);
        stop_event_ = nullptr;
        instance_.release();
        return false;
    }
    running_.store(true);
    auto abort_start = [&]() {
        if (stop_event_ != nullptr) SetEvent(stop_event_);
        HANDLE listen = nullptr;
        HANDLE client = nullptr;
        {
            std::lock_guard<std::mutex> lock(handles_mutex_);
            listen = listen_pipe_;
            client = client_pipe_;
        }
        if (listen != nullptr) CancelIoEx(listen, nullptr);
        if (client != nullptr) CancelIoEx(client, nullptr);
        if (thread_.joinable()) thread_.join();
        for (auto &watcher : reconnect_watcher_threads_) {
            if (watcher.joinable()) watcher.join();
        }
        reconnect_watcher_threads_.clear();
        stop_mount_workers();
        stop_mount_lifecycle();
        clear_mount_request_recovery();
        running_.store(false);
        state_.store(FASTFS_MANAGER_STATE_FAILED);
        write_state(FASTFS_MANAGER_STATE_FAILED);
        if (stop_event_ != nullptr) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
        instance_.release();
    };
    if (!start_reconnect_watchers()) {
        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
        abort_start();
        return false;
    }
    try {
        thread_ = std::thread(&ManagerHost::run, this);
    } catch (...) {
        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
        abort_start();
        return false;
    }
    write_active_mounts_snapshot(nullptr);
    if (service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
        instance_namespace_suffix_.empty()) {
        try {
            user_persistent_restore_thread_ =
                std::thread(&ManagerHost::restore_user_persistent_mounts, this);
        } catch (...) {
        }
    }
    return true;
}

bool ManagerHost::start_mount_lifecycle()
{
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (lifecycle_thread_.joinable()) return true;
    lifecycle_accepting_ = true;
    lifecycle_stopping_ = false;
    try {
        lifecycle_thread_ = std::thread(&ManagerHost::run_mount_lifecycle, this);
    } catch (...) {
        lifecycle_accepting_ = false;
        lifecycle_stopping_ = true;
        return false;
    }
    return true;
}

void ManagerHost::stop_mount_lifecycle()
{
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        lifecycle_accepting_ = false;
        lifecycle_stopping_ = true;
    }
    lifecycle_cv_.notify_all();
    if (lifecycle_thread_.joinable()) lifecycle_thread_.join();
}

void ManagerHost::run_mount_lifecycle()
{
    for (;;) {
        std::shared_ptr<MountRuntime> mount;
        {
            std::unique_lock<std::mutex> lock(lifecycle_mutex_);
            lifecycle_cv_.wait(lock, [&] {
                return lifecycle_stopping_ || !lifecycle_queue_.empty();
            });
            if (lifecycle_queue_.empty()) {
                if (lifecycle_stopping_) break;
                continue;
            }
            mount = std::move(lifecycle_queue_.front());
            lifecycle_queue_.pop_front();
        }
        if (!mount) continue;
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            if (mount->stop_phase == MountStopPhase::Queued) {
                mount->stop_phase = MountStopPhase::Running;
            }
        }
        perform_mount_stop(mount);
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->stop_phase = MountStopPhase::Complete;
        }
        mount->stop_cv.notify_all();
    }
}

bool ManagerHost::submit_mount_stop(
    const std::shared_ptr<MountRuntime> &mount,
    MountStopReason reason,
    bool wait_for_completion,
    bool mark_explicit_unmount)
{
    if (!mount) return false;
    bool enqueue = false;
    bool reset_reconnect_cancel = false;
    fastfs_manager_mount_reply previous_reply{};
    bool previous_unmount_accepted = false;
    std::unique_lock<std::mutex> state_lock(mount->state_mutex);
    {
        if (mount->stop_phase == MountStopPhase::None) {
            previous_reply = mount->reply;
            previous_unmount_accepted = mount->unmount_accepted;
            mount->stop_reason = reason;
            mount->stop_phase = MountStopPhase::Queued;
            mount->stopping = true;
            if (mount->reconnect_stop_event != nullptr) {
                SetEvent(mount->reconnect_stop_event);
                reset_reconnect_cancel = true;
            }
            if (mark_explicit_unmount) {
                mount->unmount_accepted = true;
                mount->reply.status = FASTFS_STATUS_OK;
                mount->reply.mount_state = FASTFS_MOUNT_STATE_DRAINING;
            }
            enqueue = true;
        } else if (mount->stop_phase == MountStopPhase::Complete &&
                   reason == MountStopReason::ManagerStop &&
                   !mount->reclaimed.load()) {
            /* 强杀未确认退出时保留 ownership，Manager stop 允许再次尝试。 */
                mount->stop_reason = reason;
                mount->stop_phase = MountStopPhase::Queued;
                mount->stopping = true;
                if (mount->reconnect_stop_event != nullptr) {
                    SetEvent(mount->reconnect_stop_event);
                }
                enqueue = true;
        }
    }

    if (enqueue) {
        bool accepted = false;
        try {
            /*
             * 按 state -> lifecycle 顺序持锁，把“Queued + DRAINING”和
             * 入队绑定成一个原子可见事务；executor 只会先出队再取 state
             * 锁，因此不会观察到尚未入队的半状态。
             */
            std::lock_guard<std::mutex> lock(lifecycle_mutex_);
            if (lifecycle_accepting_ &&
                !lifecycle_stopping_ &&
                lifecycle_queue_.size() < FASTFS_MANAGER_REGISTRY_CAPACITY) {
                lifecycle_queue_.push_back(mount);
                accepted = true;
            }
        } catch (...) {
            accepted = false;
        }
        if (!accepted) {
            if (mount->stop_phase == MountStopPhase::Queued) {
                mount->stop_phase = MountStopPhase::None;
                mount->stop_reason = MountStopReason::None;
                mount->stopping = false;
                if (reset_reconnect_cancel &&
                    mount->reconnect_stop_event != nullptr) {
                    ResetEvent(mount->reconnect_stop_event);
                }
                if (mark_explicit_unmount) {
                    mount->reply = previous_reply;
                    mount->unmount_accepted = previous_unmount_accepted;
                }
            }
            state_lock.unlock();
            mount->stop_cv.notify_all();
            return false;
        }
        state_lock.unlock();
        lifecycle_cv_.notify_one();
    } else {
        state_lock.unlock();
    }

    if (wait_for_completion) {
        std::unique_lock<std::mutex> lock(mount->state_mutex);
        mount->stop_cv.wait(lock, [&] {
            return mount->stop_phase == MountStopPhase::Complete;
        });
    }
    return true;
}

fastfs_manager_mount_reply ManagerHost::snapshot_mount_reply(
    const std::shared_ptr<MountRuntime> &mount) const
{
    fastfs_manager_mount_reply reply;
    fastfs_manager_mount_reply_init(&reply);
    if (!mount) return reply;
    std::lock_guard<std::mutex> lock(mount->state_mutex);
    return mount->reply;
}

bool ManagerHost::claim_is_current(
    const std::shared_ptr<MountRuntime> &mount) const
{
    if (!mount || !mount->claim.active() || mount->reclaimed.load()) {
        return false;
    }
    const std::wstring &claim_path = mount->claim.path();
    if (claim_path.empty()) return false;

    ManagerSessionClaimRecord disk_record;
    fastfs_status_t claim_status = FASTFS_STATUS_INTERNAL;
    std::string claim_error;
    if (!read_manager_session_claim(claim_path,
                                    &disk_record,
                                    &claim_status,
                                    &claim_error) ||
        !disk_record.is_valid()) {
        return false;
    }
    const auto &identity = instance_.identity();
    const ManagerRegistrationLease registration = registration_snapshot();
    return fastfs_runtime_id_equal(&disk_record.manager_id,
                                   &instance_.manager_id()) &&
           disk_record.manager_process_id == GetCurrentProcessId() &&
           disk_record.session_id == identity.session_id &&
           fastfs_runtime_id_equal(&disk_record.mount_id, &mount->mount_id) &&
           fastfs_runtime_id_equal(&disk_record.worker_id, &mount->worker_id) &&
           disk_record.worker_process_id == mount->worker_process_id &&
           disk_record.worker_process_creation_time ==
               mount->worker_creation_time &&
           registration.valid &&
           disk_record.service_epoch == registration.service_epoch;
}

bool ManagerHost::start_reconnect_watchers()
{
    /* 6E-P0.2：启动恢复必须有当前 Service registration 作为 epoch 权威。
     * registration 失败时 Manager 仍可保留只读事实供 LIST/STATUS，但不启动
     * 任何会尝试 claim 的恢复 watcher。 */
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid || registration.service_epoch == 0) {
        return true;
    }
    for (const auto &record : mount_records_) {
        if (!record.mount_id_valid ||
            record.inspection.disposition !=
                fastfs::worker::WorkerSessionDisposition::Running ||
            !record.inspection.process_identity_match ||
            !record.inspection.snapshot.is_valid()) {
            continue;
        }
        const auto &snapshot = record.inspection.snapshot;
        const bool legacy_descriptor =
            !snapshot.view_id_valid && !snapshot.generation_id_valid &&
            fastfs_worker_descriptor_ref_is_zero(&snapshot.descriptor);
        if (!legacy_descriptor) {
            /* 6E-P0.1：启动恢复不能只相信 worker.json 的自洽字段；
             * descriptor-enabled session 必须先重开 immutable artifact，
             * 失败时不创建 watcher、不获取 claim，并保留现场供诊断。 */
            fastfs::worker::WorkerSessionPaths paths;
            paths.runtime_root = runtime_paths_.root;
            paths.sessions_root = runtime_paths_.sessions_root;
            paths.session_root = record.session_root;
            paths.worker_state_path = record.session_root + L"\\worker.json";
            if (!fastfs::worker::verify_worker_descriptor_reference(
                    paths, snapshot, nullptr, nullptr)) {
                continue;
            }
        }
        std::shared_ptr<MountRuntime> active_mount;
        const std::wstring plan_path = runtime_paths_.sessions_root +
            L"\\.plan-v1-" + runtime_id_hex(record.mount_id) + L".fplan";
        const DWORD plan_attributes = GetFileAttributesW(plan_path.c_str());
        const bool plan_present =
            plan_attributes != INVALID_FILE_ATTRIBUTES;
        if (plan_present) {
            if ((plan_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                (plan_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                !restore_active_mount(record, &active_mount)) {
                /* 发现已发布但无法验证的 recovery plan 时不降级成只读
                 * watcher，保留现场并拒绝生成新的控制面。 */
                continue;
            }
            {
                std::lock_guard<std::mutex> lock(mount_mutex_);
                if (mount_workers_.size() >= FASTFS_MANAGER_REGISTRY_CAPACITY) {
                    continue;
                }
                mount_workers_.push_back(active_mount);
            }
        }
        try {
            reconnect_watcher_threads_.emplace_back(
                &ManagerHost::run_reconnect_watcher,
                this,
                record,
                active_mount);
        } catch (...) {
            if (active_mount != nullptr) {
                std::lock_guard<std::mutex> lock(mount_mutex_);
                auto it = std::find(mount_workers_.begin(),
                                    mount_workers_.end(),
                                    active_mount);
                if (it != mount_workers_.end()) mount_workers_.erase(it);
            }
            return false;
        }
    }
    return true;
}

bool ManagerHost::restore_active_mount(
    const ManagerMountRecord &record,
    std::shared_ptr<MountRuntime> *out_mount)
{
    if (out_mount == nullptr || !record.mount_id_valid ||
        !record.inspection.snapshot.is_valid()) {
        return false;
    }
    *out_mount = nullptr;
    const auto &snapshot = record.inspection.snapshot;
    const std::wstring plan_path = runtime_paths_.sessions_root +
        L"\\.plan-v1-" + runtime_id_hex(record.mount_id) + L".fplan";
    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!fastfs::worker::read_mount_worker_plan(
            plan_path, &plan, &plan_status, &plan_error) ||
        !fastfs_runtime_id_equal(&plan.mount_id, &record.mount_id) ||
        !fastfs_runtime_id_equal(&plan.worker_id, &snapshot.worker_id) ||
        plan.request_key.struct_size != sizeof(plan.request_key) ||
        !fastfs_request_key_is_valid(&plan.request_key) ||
        snapshot.control_pipe.empty()) {
        return false;
    }
    HANDLE process = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
        FALSE,
        snapshot.process_id);
    if (process == nullptr) return false;
    auto close_process = [&]() {
        if (process != nullptr) {
            CloseHandle(process);
            process = nullptr;
        }
    };
    if (process_creation_time_from_handle(process) !=
            snapshot.process_creation_time ||
        !verify_process_image(process, snapshot.executable_path)) {
        close_process();
        return false;
    }
    std::wstring executable_path;
    DWORD volume_serial = 0;
    DWORD file_index_high = 0;
    DWORD file_index_low = 0;
    DWORD identity_error = ERROR_SUCCESS;
    if (!capture_worker_exe_identity(snapshot.executable_path,
                                     &executable_path,
                                     &volume_serial,
                                     &file_index_high,
                                     &file_index_low,
                                     &identity_error) ||
        volume_serial != snapshot.executable_volume_serial ||
        ((static_cast<uint64_t>(file_index_high) << 32) |
         static_cast<uint64_t>(file_index_low)) !=
            snapshot.executable_file_id) {
        close_process();
        return false;
    }

    std::shared_ptr<MountRuntime> mount;
    try {
        mount = std::make_shared<MountRuntime>();
    } catch (...) {
        close_process();
        return false;
    }
    mount->mount_id = record.mount_id;
    mount->worker_id = snapshot.worker_id;
    mount->request_key = plan.request_key;
    if (!build_manager_mount_payload_from_plan(plan,
                                               &mount->request_payload)) {
        close_process();
        return false;
    }
    mount->plan_path = plan_path;
    mount->control_pipe_name = snapshot.control_pipe;
    mount->control_pipe = INVALID_HANDLE_VALUE;
    mount->process.hProcess = process;
    mount->process.dwProcessId = snapshot.process_id;
    process = nullptr;
    mount->worker_process_id = snapshot.process_id;
    mount->worker_creation_time = snapshot.process_creation_time;
    mount->worker_exe_final_path = std::move(executable_path);
    mount->worker_exe_volume_serial = volume_serial;
    mount->worker_exe_file_index_high = file_index_high;
    mount->worker_exe_file_index_low = file_index_low;
    mount->worker_supported_capabilities = plan.supported_capabilities;
    mount->required_capabilities = plan.required_capabilities;
    /* 重启恢复只在 session snapshot 已经带有完整 immutable reference 时
     * 恢复 Process Plane 的投影；Worker 重新 READY 前仍必须经过 control
     * reconnect/status 复核，不能凭 plan 的初始 descriptor-only support
     * 越过恢复门禁。 */
    if ((mount->required_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0 &&
        snapshot.view_id_valid != 0 && snapshot.generation_id_valid != 0 &&
        fastfs_worker_descriptor_ref_is_valid(&snapshot.descriptor)) {
        mount->worker_supported_capabilities |=
            FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    }
    mount->descriptor = snapshot.descriptor;
    fastfs_worker_status_init(&mount->last_status);
    mount->last_status.state = snapshot.state;
    mount->last_status.phase = snapshot.phase;
    mount->last_status.status = snapshot.status;
    mount->last_status.worker_id = snapshot.worker_id;
    mount->last_status.service_epoch = snapshot.service_epoch;
    mount->last_status.registration_valid = snapshot.registration_valid ? 1 : 0;
    mount->last_status.process_id = snapshot.process_id;
    mount->last_status.process_creation_time = snapshot.process_creation_time;
    mount->last_status.view_id_valid = snapshot.view_id_valid ? 1 : 0;
    mount->last_status.generation_id_valid = snapshot.generation_id_valid ? 1 : 0;
    mount->last_status.view_id = snapshot.view_id;
    mount->last_status.generation_id = snapshot.generation_id;
    mount->last_status.descriptor = snapshot.descriptor;
    mount->worker_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->reconnect_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->ready_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->terminal_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (mount->worker_stop_event == nullptr ||
        mount->reconnect_stop_event == nullptr ||
        mount->ready_event == nullptr ||
        mount->terminal_event == nullptr) {
        if (mount->worker_stop_event != nullptr) CloseHandle(mount->worker_stop_event);
        if (mount->reconnect_stop_event != nullptr) CloseHandle(mount->reconnect_stop_event);
        if (mount->ready_event != nullptr) CloseHandle(mount->ready_event);
        if (mount->terminal_event != nullptr) CloseHandle(mount->terminal_event);
        if (mount->process.hProcess != nullptr) {
            CloseHandle(mount->process.hProcess);
            mount->process.hProcess = nullptr;
        }
        return false;
    }
    fastfs_manager_mount_reply_init(&mount->reply);
    mount->reply.manager_state = FASTFS_MANAGER_STATE_STARTING;
    mount->reply.status = FASTFS_STATUS_OK;
    mount->reply.mount_state = FASTFS_MOUNT_STATE_STARTING;
    mount->reply.request_key = plan.request_key;
    mount->reply.mount_id = record.mount_id;
    mount->ready = false;
    mount->terminal = false;
    *out_mount = std::move(mount);
    return true;
}

void ManagerHost::run_reconnect_watcher(
    ManagerMountRecord record,
    std::shared_ptr<MountRuntime> active_mount)
{
    if (!record.mount_id_valid || stop_event_ == nullptr ||
        !instance_.acquired()) return;
    const std::string expected_sid = sid_ascii(instance_.identity().user_sid_text);
    if (expected_sid.empty()) return;

    fastfs::worker::WorkerSessionPaths paths;
    paths.runtime_root = runtime_paths_.root;
    paths.sessions_root = runtime_paths_.sessions_root;
    paths.session_root = record.session_root;
    paths.worker_state_path = record.session_root + L"\\worker.json";
    ManagerSessionClaim legacy_claim;
    ManagerSessionClaim *claim = active_mount != nullptr
        ? &active_mount->claim
        : &legacy_claim;
    while (!stop_requested(stop_event_)) {
        const ManagerRegistrationLease registration = registration_snapshot();
        if (!registration.valid || registration.service_epoch == 0) return;
        fastfs::worker::WorkerSessionInspection inspection;
        if (!fastfs::worker::inspect_worker_session(
                paths,
                record.mount_id,
                expected_sid,
                instance_.identity().session_id,
                &inspection,
                nullptr,
                nullptr) ||
            inspection.disposition !=
                fastfs::worker::WorkerSessionDisposition::Running ||
            !inspection.process_identity_match ||
            !inspection.snapshot.is_valid()) {
            /* 身份事实不再满足时只退出 watcher，保留现场给 LIST/STATUS。 */
            return;
        }
        const auto &snapshot = inspection.snapshot;
        const bool legacy_descriptor =
            !snapshot.view_id_valid && !snapshot.generation_id_valid &&
            fastfs_worker_descriptor_ref_is_zero(&snapshot.descriptor);
        if (!legacy_descriptor &&
            !fastfs::worker::verify_worker_descriptor_reference(
                paths, snapshot, nullptr, nullptr)) {
            /* descriptor/artifact 发生变化或不可重开时，停止恢复尝试，
             * 不把自洽但不可验证的 session 升格为活动 watcher。 */
            return;
        }

        HANDLE handshake_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE completion_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (handshake_event == nullptr || completion_event == nullptr) {
            if (handshake_event != nullptr) CloseHandle(handshake_event);
            if (completion_event != nullptr) CloseHandle(completion_event);
            last_error_.store(GetLastError());
            return;
        }
        WorkerReconnectServerResult result;
        std::string error;
        HANDLE accepted_control_pipe = INVALID_HANDLE_VALUE;
        std::thread server;
        try {
            server = std::thread([&, handshake_event, completion_event] {
                run_worker_reconnect_server(
                    inspection.snapshot,
                    instance_.identity(),
                    stop_event_,
                    handshake_event,
                    &result,
                    &error,
                    completion_event,
                    active_mount != nullptr ? &accepted_control_pipe : nullptr);
            });
        } catch (...) {
            CloseHandle(handshake_event);
            CloseHandle(completion_event);
            last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
            return;
        }

        HANDLE initial_waits[] = {stop_event_, handshake_event, completion_event};
        const DWORD initial_result = WaitForMultipleObjects(
            3, initial_waits, FALSE, INFINITE);
        if (initial_result == WAIT_OBJECT_0 + 1) {
            /* handshake 已完成；此时 result 的 proof 字段已经完整发布。 */
            const fastfs_worker_status &final_status = result.final_status;
            const bool final_descriptor_matches =
                (legacy_descriptor &&
                 !final_status.view_id_valid &&
                 !final_status.generation_id_valid &&
                 fastfs_worker_descriptor_ref_is_zero(
                     &final_status.descriptor)) ||
                (!legacy_descriptor &&
                 final_status.view_id_valid != 0 &&
                 final_status.generation_id_valid != 0 &&
                 fastfs_worker_descriptor_ref_is_valid(
                     &final_status.descriptor) &&
                 fastfs_worker_descriptor_ref_equal(
                     &final_status.descriptor, &snapshot.descriptor) &&
                 fastfs_runtime_id_equal(&final_status.view_id,
                                         &snapshot.view_id) &&
                 fastfs_runtime_id_equal(&final_status.generation_id,
                                         &snapshot.generation_id));
            bool proof_ok =
                result.handshake_completed && result.status == FASTFS_STATUS_OK &&
                final_status.state == FASTFS_WORKER_STATE_READY &&
                final_status.ready == 1 && final_status.registration_valid == 1 &&
                final_status.service_epoch == registration.service_epoch &&
                !fastfs_runtime_id_is_zero(&final_status.registration_token) &&
                fastfs_runtime_id_equal(&final_status.worker_id,
                                        &inspection.snapshot.worker_id) &&
                final_status.process_id == inspection.snapshot.process_id &&
                final_status.process_creation_time ==
                    inspection.snapshot.process_creation_time &&
                final_descriptor_matches;
            if (proof_ok) {
                if (!legacy_descriptor &&
                    !fastfs::worker::verify_worker_descriptor_reference(
                        paths, snapshot, nullptr, nullptr)) {
                    /* 在 claim 前再次重开，缩短 artifact 替换的验证窗口。 */
                    proof_ok = false;
                }
            }
            if (proof_ok) {
                if (claim->active() &&
                    claim->record().service_epoch != final_status.service_epoch) {
                    claim->release();
                }
                if (!claim->active()) {
                    fastfs_status_t claim_status = FASTFS_STATUS_INTERNAL;
                    std::string claim_error;
                    (void)claim->acquire(
                        paths.session_root,
                        instance_.identity(),
                        instance_.manager_id(),
                        inspection.snapshot.mount_id,
                        final_status.worker_id,
                        final_status.process_id,
                        final_status.process_creation_time,
                        registration.service_epoch,
                        &claim_status,
                        &claim_error);
                }
            }

            if (active_mount != nullptr) {
                /* accepted_control_pipe 只有在 server 线程返回后才可消费；
                 * join 也保证了握手 proof 与句柄移交的发布顺序。 */
                if (server.joinable()) server.join();
                bool activated = false;
                if (proof_ok && claim->active() &&
                    accepted_control_pipe != INVALID_HANDLE_VALUE) {
                    std::shared_ptr<WorkerControlOwner> owner;
                    try {
                        owner = std::make_shared<WorkerControlOwner>(
                            accepted_control_pipe,
                            active_mount->worker_stop_event,
                            active_mount->worker_process_id);
                    } catch (...) {
                        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
                    }
                    if (owner != nullptr) {
                        std::lock_guard<std::mutex> lock(
                            active_mount->state_mutex);
                        if (active_mount->stop_phase == MountStopPhase::None &&
                            !active_mount->stopping &&
                            !active_mount->terminal &&
                            !active_mount->reclaimed.load()) {
                            active_mount->control_owner = std::move(owner);
                            active_mount->control_pipe = accepted_control_pipe;
                            accepted_control_pipe = INVALID_HANDLE_VALUE;
                            active_mount->last_status = final_status;
                            active_mount->descriptor = final_status.descriptor;
                            active_mount->ready = true;
                            active_mount->reply.manager_state =
                                FASTFS_MANAGER_STATE_READY;
                            active_mount->reply.status = FASTFS_STATUS_OK;
                            active_mount->reply.mount_state =
                                FASTFS_MOUNT_STATE_READY;
                            active_mount->reply.view_id_valid =
                                final_status.view_id_valid;
                            active_mount->reply.generation_id_valid =
                                final_status.generation_id_valid;
                            if (final_status.view_id_valid != 0) {
                                active_mount->reply.view_id = final_status.view_id;
                                active_mount->reply.generation_id =
                                    final_status.generation_id;
                            } else {
                                /* Worker legacy status 明确声明没有
                                 * descriptor；其内部 zero 状态可能没有填充
                                 * runtime-id header，public reply 仍必须保持
                                 * valid=0 且 ID 为规范化零值。 */
                                fastfs_runtime_id_init(
                                    &active_mount->reply.view_id);
                                fastfs_runtime_id_init(
                                    &active_mount->reply.generation_id);
                            }
                            activated = true;
                        }
                    }
                }
                if (activated) {
                    try {
                        active_mount->monitor = std::thread(
                            &ManagerHost::monitor_mount_worker,
                            this,
                            active_mount);
                    } catch (...) {
                        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
                        std::lock_guard<std::mutex> lock(
                            active_mount->state_mutex);
                        active_mount->control_owner.reset();
                        if (active_mount->control_pipe != INVALID_HANDLE_VALUE) {
                            CloseHandle(active_mount->control_pipe);
                            active_mount->control_pipe = INVALID_HANDLE_VALUE;
                        }
                        active_mount->ready = false;
                        active_mount->terminal = true;
                        active_mount->terminal_status = FASTFS_STATUS_INTERNAL;
                        active_mount->reply.status = FASTFS_STATUS_INTERNAL;
                        active_mount->reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
                        claim->release();
                        activated = false;
                    }
                }
                if (accepted_control_pipe != INVALID_HANDLE_VALUE) {
                    DisconnectNamedPipe(accepted_control_pipe);
                    CloseHandle(accepted_control_pipe);
                    accepted_control_pipe = INVALID_HANDLE_VALUE;
                }
                CloseHandle(handshake_event);
                CloseHandle(completion_event);
                if (activated) return;
                if (claim->active()) claim->release();
                return;
            }

            HANDLE completion_waits[] = {stop_event_, completion_event};
            WaitForMultipleObjects(2, completion_waits, FALSE, INFINITE);
        } else if (initial_result == WAIT_OBJECT_0) {
            /* stop_event 已由 Manager stop 置位，server 会自行取消 overlapped I/O。 */
        } else if (initial_result != WAIT_OBJECT_0 + 2) {
            SetEvent(stop_event_);
        }
        if (server.joinable()) server.join();
        CloseHandle(handshake_event);
        CloseHandle(completion_event);
        if (stop_requested(stop_event_)) return;

        /* 客户端断线、坏握手或 claim 冲突都不能让 watcher 忙循环；下一轮重新做事实检查。 */
        wait_retry(stop_event_, 100);
    }
}

bool ManagerHost::refresh_mount_state(std::string *error)
{
    return scan_manager_mount_sessions(runtime_paths_,
                                        instance_.identity(),
                                        &mount_records_,
                                        error);
}

bool ManagerHost::install_mount_request_recovery(std::string *error)
{
    ManagerMountRequestRecovery recovered;
    std::string recovery_error;
    const fastfs_status_t status = recover_all_manager_mount_request_records(
        runtime_paths_, instance_.identity(), &recovered, &recovery_error);
    if (status != FASTFS_STATUS_OK || !recovered.leases) {
        if (error != nullptr) {
            *error = recovery_error.empty()
                ? "Manager 原始请求整表恢复失败；保留占用，不降级为空表"
                : recovery_error;
        }
        return false;
    }
    /* 恢复只读且整体交付；安装后由显式 MOUNT 与 OPEN 共用同一张表。 */
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        mount_request_records_ = std::move(recovered.records);
        // FA06.12：终态处置随整表一起交付；已退役的 key 不再占用路径。
        mount_request_retirements_ = std::move(recovered.retirements);
        // FA06.17：受理事实随整表一起交付；它是终态决策腿的准入期 revision 基线。
        for (const auto &acceptance : recovered.acceptances) {
            AdmittedMountOperation entry;
            entry.request_key = acceptance.request_key;
            entry.service_epoch = acceptance.service_epoch;
            entry.accepted = acceptance.disposition ==
                MountRequestAcceptanceDisposition::Accepted;
            entry.accepted_revision = entry.accepted ? acceptance.accepted_revision : 0;
            entry.rejected = acceptance.disposition ==
                MountRequestAcceptanceDisposition::Rejected;
            admitted_mount_operations_.push_back(std::move(entry));
        }
        mount_point_leases_ = std::move(recovered.leases);
    }
    return true;
}

void ManagerHost::clear_mount_request_recovery()
{
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    mount_point_leases_.reset();
    mount_request_records_.clear();
    mount_request_retirements_.clear();
    admitted_mount_operations_.clear();
}

size_t ManagerHost::mount_request_lease_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    return mount_point_leases_ ? mount_point_leases_->size() : 0;
}

bool ManagerHost::find_bound_temporary_operation(
    const fastfs_request_key &key,
    BoundTemporaryOperationRecord *out) const
{
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    for (const auto &item : bound_temporary_operations_) {
        if (!fastfs_request_key_equal(&item.ref.request_key, &key)) continue;
        if (out != nullptr) *out = item;
        return true;
    }
    return false;
}

bool ManagerHost::find_bound_temporary_operation_by_mount(
    const fastfs_mount_id &mount_id,
    BoundTemporaryOperationRecord *out) const
{
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    for (const auto &item : bound_temporary_operations_) {
        if (!fastfs_runtime_id_equal(&item.ref.mount_id, &mount_id)) continue;
        if (out != nullptr) *out = item;
        return true;
    }
    return false;
}

bool ManagerHost::ensure_bound_carrier_ready(uint32_t timeout_ms, std::string *error)
{
    if (error != nullptr) error->clear();
    const ManagerRegistrationLease reg = registration_snapshot();
    if (!reg.valid || reg.service_epoch == 0) {
        if (error != nullptr) *error = "service registration unavailable";
        return false;
    }
    if (fastfs_runtime_id_is_zero(&carrier_broker_manager_id_)) {
        if (!random_runtime_id(&carrier_broker_manager_id_)) {
            if (error != nullptr) *error = "failed to generate carrier broker manager id";
            return false;
        }
    }
    if (carrier_leaf_leases_ && carrier_broker_epoch_ == reg.service_epoch) {
        return true;
    }
    carrier_leaf_leases_.reset();
    carrier_broker_epoch_ = 0;

    auto broker = std::make_unique<ManagerCarrierBroker>();
    fastfs_status_t broker_status = FASTFS_STATUS_INTERNAL;
    CarrierBrokerOptions opts{true, timeout_ms};
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (!test_carrier_fixture_root_.empty()) {
        HANDLE probe_pipe = CreateFileW(
            service_pipe_name_.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (probe_pipe == INVALID_HANDLE_VALUE) {
            if (error != nullptr) *error = "failed to probe fixture service pipe";
            return false;
        }
        ULONG server_pid = 0;
        const BOOL got_pid = GetNamedPipeServerProcessId(probe_pipe, &server_pid);
        CloseHandle(probe_pipe);
        if (got_pid == FALSE || server_pid == 0) {
            if (error != nullptr) *error = "failed to get fixture service pid";
            return false;
        }
        HANDLE server_proc = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, server_pid);
        if (server_proc == nullptr) {
            if (error != nullptr) *error = "failed to open fixture service process";
            return false;
        }
        const bool opened = broker->open_fixture(
            test_carrier_fixture_root_, service_pipe_name_, server_proc,
            carrier_broker_manager_id_, opts, &broker_status, error);
        CloseHandle(server_proc);
        if (!opened) return false;
    } else
#endif
    {
        if (!broker->open(carrier_broker_manager_id_, opts, &broker_status, error)) {
            return false;
        }
    }
    if (!broker->prepare(&broker_status, error)) {
        return false;
    }
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (!test_carrier_fixture_root_.empty()) {
        carrier_leaf_leases_ = ManagerCarrierLeafLeases::fixture(
            instance_.identity(), std::move(broker));
    } else
#endif
    {
        carrier_leaf_leases_ = std::make_unique<ManagerCarrierLeafLeases>(
            instance_.identity(), std::move(broker));
    }
    carrier_broker_epoch_ = reg.service_epoch;
    return carrier_leaf_leases_ != nullptr;
}

ManagerMountRequestAuthorityDecision ManagerHost::decide_mount_request_authority(
    uint32_t message_type,
    const fastfs_request_key &key,
    const std::wstring *mount_point,
    const std::vector<uint8_t> &payload,
    std::string *error) const
{
    if (error != nullptr) error->clear();
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    /* 没有安装 live registry 就没有 authority：不猜测、不接管、不创建。 */
    if (!mount_point_leases_) {
        return ManagerMountRequestAuthorityDecision::NotCovered;
    }
    /*
     * 0) FA06.12：已终态退役的 key 先判定。它不再占用路径，但历史事实不可覆盖：
     *    同 payload 是已终结的请求（不再受理，也不当作新受理），改 payload 是冲突。
     */
    for (const auto &retirement : mount_request_retirements_) {
        if (!fastfs_request_key_equal(&retirement.request_key, &key)) continue;
        for (const auto &record : mount_request_records_) {
            if (!fastfs_request_key_equal(&record.lease.request_key, &key)) continue;
            if (record.original_payload != payload) {
                if (error != nullptr) *error = "同 key 的原始请求已终结且不可覆盖";
                return ManagerMountRequestAuthorityDecision::AlreadyExists;
            }
            break;
        }
        if (error != nullptr) *error = "同 key 的请求已到达终态并释放占用";
        return ManagerMountRequestAuthorityDecision::Busy;
    }
    const auto is_bound_record = [&](const fastfs_request_key &k) -> bool {
        for (const auto &b : bound_temporary_operations_) {
            if (fastfs_request_key_equal(&b.ref.request_key, &k)) return true;
        }
        return false;
    };
    const auto has_active_user_open_mount = [&](const fastfs_request_key &k) -> bool {
        std::lock_guard<std::mutex> mlock(mount_mutex_);
        for (const auto &candidate : mount_workers_) {
            if (!candidate ||
                (candidate->user_mount_dir.empty() &&
                 !candidate->temporary_session &&
                 !candidate->user_persistent) ||
                !fastfs_request_key_equal(&candidate->request_key, &k)) {
                continue;
            }
            std::lock_guard<std::mutex> slock(candidate->state_mutex);
            return !candidate->terminal && !candidate->stopping;
        }
        return false;
    };
    const auto revalidate_lease = [&](const ManagerMountRequestRecord &rec,
                                      std::string *err) -> fastfs_status_t {
        if (is_bound_record(rec.lease.request_key) ||
            rec.lease.carrier_binding.has_value()) {
            return carrier_leaf_leases_
                ? carrier_leaf_leases_->revalidate(
                      rec.lease.mount_id, rec.lease.request_key, err)
                : FASTFS_STATUS_BUSY;
        }
        if (has_active_user_open_mount(rec.lease.request_key)) {
            return FASTFS_STATUS_OK;
        }
        return mount_point_leases_->revalidate(
            rec.lease.mount_id, rec.lease.request_key, err);
    };
    /*
     * 1) 同 key：跨消息类型或原始 payload 改变都是稳定冲突；只有类型相同、
     *    payload 逐字节相同且目录 identity 重验通过才是 replay。records 与
     *    registry 来自同一次整表安装，任何不一致都 fail closed 为 BUSY。
     */
    for (const auto &record : mount_request_records_) {
        if (!fastfs_request_key_equal(&record.lease.request_key, &key)) continue;
        if (record.request_kind != message_type) {
            if (error != nullptr) *error = "同 key 已绑定另一种请求类型";
            return ManagerMountRequestAuthorityDecision::AlreadyExists;
        }
        if (record.original_payload != payload) {
            if (error != nullptr) *error = "同 key 原始请求已发布且不可覆盖";
            return ManagerMountRequestAuthorityDecision::AlreadyExists;
        }
        return revalidate_lease(record, error) ==
                       FASTFS_STATUS_OK
            ? ManagerMountRequestAuthorityDecision::Replay
            : ManagerMountRequestAuthorityDecision::Busy;
    }
    /*
     * 2) 不同 key 命中同一已占用规范化路径：ALREADY_EXISTS；被占用目录的
     *    identity 已不能重验时 fail closed 为 BUSY。只比较规范化文本，
     *    不做设备/UNC/别名探测，也不接管替换目录。已退役的记录不再占用路径。
     */
    if (mount_point != nullptr && !mount_point->empty()) {
        for (const auto &record : mount_request_records_) {
            bool retired = false;
            for (const auto &retirement : mount_request_retirements_) {
                if (fastfs_request_key_equal(&retirement.request_key, &record.lease.request_key)) {
                    retired = true; break;
                }
            }
            if (retired) continue;
            if (!manager_mount_paths_equal(record.lease.path, *mount_point)) continue;
            if (revalidate_lease(record, error) !=
                FASTFS_STATUS_OK) {
                return ManagerMountRequestAuthorityDecision::Busy;
            }
            if (error != nullptr) *error = "挂载点已被另一 request key 占用";
            return ManagerMountRequestAuthorityDecision::AlreadyExists;
        }
        /*
         * 2b) FA06.13：路径**文本**不同但指向同一目录（别名、链接、其它路径形式）
         *     时，文本比较看不到冲突。按 §4.2 的 path/identity 双口径补一次只读
         *     identity 探测：探测失败只是"没有 identity 事实"，不放行任何东西。
         *
         *     identity 口径（发布腿前置条件，不可改）：被占用一侧**只用 reserve 时
         *     捕获的 identity**（record.lease.directory），绝不用现采值——现采只描述
         *     "此刻的目录"，会掩盖替换。替换检测由 revalidate() 完成：它拿记录 identity
         *     与重开结果比对，不一致即 BUSY。探测只刻画**来访请求**的路径（该路径尚未
         *     准入，本就没有可用的保留 identity）。
         */
        ManagerMountDirectoryProbe probe;
        std::string probe_error;
        if (probe_manager_mount_directory(*mount_point, &probe, &probe_error)) {
            for (const auto &record : mount_request_records_) {
                bool retired = false;
                for (const auto &retirement : mount_request_retirements_) {
                    if (fastfs_request_key_equal(&retirement.request_key, &record.lease.request_key)) {
                        retired = true; break;
                    }
                }
                if (retired) continue;
                const bool same_identity = record.lease.directory == probe.directory;
                const bool same_target = manager_mount_paths_equal(record.lease.path, probe.final_path);
                if (!same_identity && !same_target) continue;
                if (revalidate_lease(record, error) !=
                    FASTFS_STATUS_OK) {
                    return ManagerMountRequestAuthorityDecision::Busy;
                }
                if (error != nullptr) *error = "挂载点目录已被另一 request key 占用";
                return ManagerMountRequestAuthorityDecision::AlreadyExists;
            }
        }
    }
    return ManagerMountRequestAuthorityDecision::NotCovered;
}

ManagerMountRequestAuthorityDecision ManagerHost::mount_request_authority_decision_for_test(
    uint32_t message_type,
    const fastfs_request_key &key,
    const std::wstring &mount_point,
    const std::vector<uint8_t> &payload) const
{
    const std::wstring *path = mount_point.empty() ? nullptr : &mount_point;
    try {
        return decide_mount_request_authority(message_type, key, path, payload, nullptr);
    } catch (...) {
        return ManagerMountRequestAuthorityDecision::Busy;
    }
}

size_t ManagerHost::mount_request_retirement_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    return mount_request_retirements_.size();
}

/*
 * FA06.15：OPEN 自动根流程的发布腿。
 *
 * 顺序（CONTRACT-01 §3.1 与 FA06.07 §4.2 共同约束）：
 *   1. 预留：在 Manager 自动根下预留 carrier leaf，取得**准入时**捕获的 identity；
 *      必须早于构造 definition，否则 identity 退化为现采值、掩盖预留后的替换。
 *   2. 构造 definition：source 取 OPEN 的原始 source，mount point 取预留的 leaf；
 *      identity 按 select_mount_directory_identity 的唯一规则选取（租约优先）。
 *   3. 入账：发布**原始 OPEN payload** 的不可变记录（不重编码成 MOUNT 记录）。
 *      入账早于提交，保证"accepted ⇒ 有可恢复 authority"。
 *   4. 提交：Service 侧返回 Created/Replay/Conflict/Busy，按原样透出，不改写语义。
 *
 * 任一步失败都返回 typed 状态；已经预留的占用保留（可由终态退役事实释放），
 * 不静默回退为"没有 authority 的提交"。
 */
void ManagerHost::publish_open_mount(const OpenMountRequest &open_request,
                                     const std::vector<uint8_t> &open_payload,
                                     OpenMountReply *reply)
{
    if (reply == nullptr) return;
    std::string error;
    fastfs_mount_id mount{};
    if (!fastfs::service::temporary_mount_id(open_request.key, &mount)) {
        reply->facts.status = FASTFS_STATUS_INTERNAL;
        return;
    }
    /*
     * 0. 前置事实：Service registration 与临时挂载能力。两者都不成立时**不产生任何
     *    副作用**（不预留、不入账）——没有 Service 就不该留下占用与记录。
     */
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid) {
        reply->facts.status = FASTFS_STATUS_BUSY;
        return;
    }
    bool use_bound_temporary = false;
    {
        fastfs_service_reply capabilities;
        fastfs_status_t capability_status = FASTFS_STATUS_INTERNAL;
        std::string capability_error;
        if (!query_service_capabilities_with_service(service_pipe_name_, 5000, &capabilities,
                &capability_status, &capability_error)) {
            reply->facts.status = capability_status == FASTFS_STATUS_OK
                ? FASTFS_STATUS_UNSUPPORTED : capability_status;
            return;
        }
        use_bound_temporary = (capabilities.capabilities & k_bound_temporary_capabilities) ==
                              k_bound_temporary_capabilities;
        if (!use_bound_temporary &&
            !fastfs_capabilities_satisfy(capabilities.capabilities,
                FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1, nullptr)) {
            reply->facts.status = FASTFS_STATUS_UNSUPPORTED;
            return;
        }
    }
    /* 1. 预留：v2 carrier leaf 或旧自动根；source 必须排除，避免根落在源树内。 */
    std::wstring wide_source;
    if (!fastfs::worker::utf8_to_wide(open_request.source, &wide_source) || wide_source.empty()) {
        reply->facts.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return;
    }
    if (service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
        instance_namespace_suffix_.empty() &&
        try_reuse_active_temporary_open(wide_source, open_request.key, reply)) {
        return;
    }
    MountPointLeaseSnapshot lease;
    bool reserved_replay = false;
    std::optional<CarrierLeafLeaseSnapshot> bound_leaf_snapshot;
    if (use_bound_temporary) {
        if (!ensure_bound_carrier_ready(5000, &error) || !carrier_leaf_leases_) {
            reply->facts.status = FASTFS_STATUS_ACCESS_DENIED;
            return;
        }
        CarrierLeafLeaseSnapshot leaf_snap;
        const auto leaf_status = carrier_leaf_leases_->reserve(
            mount, open_request.key, {wide_source}, &leaf_snap, &reserved_replay, &error);
        if (leaf_status != FASTFS_STATUS_OK) {
            reply->facts.status = leaf_status;
            return;
        }
        lease.mount_id = mount;
        lease.request_key = open_request.key;
        lease.path = leaf_snap.binding.leaf_path;
        lease.directory = leaf_snap.binding.leaf_identity;
        lease.state = MountPointLeaseState::Reserved;
        lease.carrier_binding = leaf_snap.binding;
        bound_leaf_snapshot = std::move(leaf_snap);
    } else {
        const auto reserve_status = reserve_publish_mount_point(mount, open_request.key,
            {wide_source}, &lease, &reserved_replay, &error);
        if (reserve_status != FASTFS_STATUS_OK) {
            {
                wchar_t diag[MAX_PATH]{};
                GetTempPathW(MAX_PATH, diag);
                const std::wstring path = std::wstring(diag) + L"fa06-15-reserve.log";
                HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (file != INVALID_HANDLE_VALUE) {
                    const std::string text = "status=" + std::to_string(reserve_status) + " error=" + error + "\n";
                    DWORD count = 0;
                    WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &count, nullptr);
                    CloseHandle(file);
                }
            }
            reply->facts.status = reserve_status;
            return;
        }
    }
    std::wstring wide_mount = lease.path;
    std::string mount_text;
    if (wide_mount.empty() ||
        !utf8_text(lease.path, &mount_text) || mount_text.empty()) {
        reply->facts.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return;
    }
    /* 2. 构造 definition：OPEN 的 source + 预留出来的 mount point。 */
    fastfs_manager_mount_request operation;
    fastfs_manager_mount_request_init(&operation);
    operation.request_key = open_request.key;
    operation.frontend = fastfs::worker::resolve_configured_default_frontend_id(true);
    operation.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    operation.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    operation.required_capabilities = 0;
    operation.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    const std::string source_text = open_request.source;
        if (source_text.empty() || mount_text.empty()) {
        reply->facts.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return;
    }
    const size_t base = sizeof(operation);
    const size_t source_offset = base;
    const size_t mount_offset = source_offset + source_text.size();
    fastfs_wire_span_init(&operation.source, source_offset, source_text.size());
    fastfs_wire_span_init(&operation.mount_point, mount_offset, mount_text.size());
    std::vector<uint8_t> operation_payload(mount_offset + mount_text.size(), 0);
    std::memcpy(operation_payload.data(), &operation, sizeof(operation));
    std::memcpy(operation_payload.data() + source_offset, source_text.data(), source_text.size());
    std::memcpy(operation_payload.data() + mount_offset, mount_text.data(), mount_text.size());
    fastfs::service::PersistentMountDefinition definition;
    fastfs_status_t definition_status = FASTFS_STATUS_INVALID_ARGUMENT;
    if (!build_persistent_mount_definition(operation, operation_payload,
            &definition, &definition_status)) {
        reply->facts.status = definition_status;
        return;
    }
    if (use_bound_temporary && bound_leaf_snapshot) {
        fastfs_mount_directory_identity_v1 leaf_id{};
        fastfs_mount_directory_identity_v1_init(&leaf_id);
        leaf_id.volume_serial = bound_leaf_snapshot->binding.leaf_identity.volume_serial;
        std::memcpy(leaf_id.file_id,
                    bound_leaf_snapshot->binding.leaf_identity.file_id.data(), 16);
        definition.directory_identity = leaf_id;
    } else {
        /* identity：唯一规则（租约优先），锁序与 authority 判定一致。 */
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        fastfs_mount_directory_identity_v1 selected{};
        std::string identity_error;
        fastfs_status_t identity_status = fastfs::manager::select_mount_directory_identity(
            mount_point_leases_.get(), definition.mount_id, open_request.key,
            wide_mount, &selected, &identity_error);
        if (identity_status != FASTFS_STATUS_OK) {
            reply->facts.status = identity_status;
            return;
        }
        definition.directory_identity = selected;
    }
    /* 3. 入账：v2 Bound Temporary 仅保留进程内会话权威，不落盘 v2 journal。 */
    ManagerMountRequestRecord record;
    record.lease = lease;
    record.original_payload = open_payload;
    record.request_kind = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    ManagerMountRequestRecord published = record;
    if (!use_bound_temporary) {
        bool publish_replayed = false;
        std::string publish_error;
        const auto publish_status = publish_manager_mount_request_record(
            runtime_paths_, instance_.identity(), record, &published, &publish_replayed, &publish_error);
        if (publish_status != FASTFS_STATUS_OK) {
            reply->facts.status = publish_status;
            return;
        }
    }
    /*
     * 发布成功即产生一条**权威事实**：必须同时登记进 live authority 表，否则
     * 消费门禁看不到刚发布的记录，重放会绕过占用判定重新提交。
     * replayed（同一事实重放）不重复登记。
     */
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        bool known = false;
        for (const auto &item : mount_request_records_) {
            if (!fastfs_request_key_equal(&item.lease.request_key,
                    &open_request.key)) continue;
            known = true; break;
        }
        if (!known) {
            try {
                mount_request_records_.push_back(published);
            } catch (...) {
                reply->facts.status = FASTFS_STATUS_OUT_OF_MEMORY;
                return;
            }
        }
    }
    /* 4. 提交：Service 侧结果码原样透出（能力位已在步骤 0 校验）。 */
    if (use_bound_temporary && bound_leaf_snapshot) {
        fastfs::service::BoundMountDefinition bdef;
        bdef.definition = definition;
        bdef.binding = bound_leaf_snapshot->binding;
        std::vector<uint8_t> encoded_bound_def;
        std::array<uint8_t, 32> binding_digest{};
        if (!fastfs::service::encode_bound_mount_definition(bdef, &encoded_bound_def, {true}) ||
            !fastfs::service::compute_carrier_binding_sha256(
                bound_leaf_snapshot->binding, &binding_digest)) {
            reply->facts.status = FASTFS_STATUS_INVALID_ARGUMENT;
            return;
        }
        fastfs_service_bound_mount_operation_reply bound_reply;
        fastfs_service_bound_mount_operation_reply_init(&bound_reply);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        const bool submitted = submit_bound_mount_operation_with_service(
            service_pipe_name_, registration, open_request.key, encoded_bound_def,
            0, k_bound_temporary_required_roles, 30000, &bound_reply, &service_status, &service_error);
        if (!submitted || service_status != FASTFS_STATUS_OK ||
            bound_reply.status != FASTFS_STATUS_OK) {
            const fastfs_status_t reject_status = service_status != FASTFS_STATUS_OK
                ? service_status
                : (bound_reply.status != FASTFS_STATUS_OK
                       ? bound_reply.status : FASTFS_STATUS_IO);
            if (reject_status == FASTFS_STATUS_ACCESS_DENIED &&
                service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
                source_requires_user_session_worker(wide_source)) {
                std::fprintf(stderr,
                             "fastfs-manager: OPEN source inaccessible to LocalService; "
                             "starting user-session worker on user mount directory\n");
                {
                    std::lock_guard<std::mutex> lock(mount_request_mutex_);
                    if (carrier_leaf_leases_) {
                        carrier_leaf_leases_->release(
                            definition.mount_id, open_request.key, true, nullptr);
                    }
                }
                if (bound_leaf_snapshot && !bound_leaf_snapshot->binding.leaf_path.empty()) {
                    const std::wstring &fallback_leaf = bound_leaf_snapshot->binding.leaf_path;
                    const size_t slash = fallback_leaf.find_last_of(L"\\/");
                    if (slash != std::wstring::npos) {
                        const std::wstring parent = fallback_leaf.substr(0, slash);
                        if (!remove_plyfs_temp_mount_dir(parent, fallback_leaf, true, false)) {
                            queue_pending_retired_leaf_cleanup(parent, fallback_leaf);
                        }
                    }
                }
                std::wstring user_mount_dir;
                fastfs_mount_directory_identity_v1 user_dir_id{};
                std::string user_mount_utf8;
                fastfs_manager_mount_reply local_reply;
                fastfs_manager_mount_reply_init(&local_reply);
                local_reply.status = FASTFS_STATUS_IO;
                bool started_local = false;
                if (create_user_session_mount_dir(
                        runtime_paths_.root,
                        runtime_id_hex(definition.mount_id),
                        wide_source,
                        &user_mount_dir,
                        &user_dir_id) &&
                    utf8_text(user_mount_dir, &user_mount_utf8) &&
                    !user_mount_utf8.empty()) {
                    fastfs_manager_mount_request user_op;
                    fastfs_manager_mount_request_init(&user_op);
                    user_op.request_key = open_request.key;
                    user_op.frontend = fastfs::worker::resolve_configured_default_frontend_id(true);
                    user_op.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
                    user_op.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
                    user_op.required_capabilities = 0;
                    user_op.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
                    const size_t u_base = sizeof(user_op);
                    const size_t u_src_off = u_base;
                    const size_t u_mnt_off = u_src_off + source_text.size();
                    fastfs_wire_span_init(&user_op.source, u_src_off, source_text.size());
                    fastfs_wire_span_init(&user_op.mount_point, u_mnt_off, user_mount_utf8.size());
                    std::vector<uint8_t> user_op_payload(u_mnt_off + user_mount_utf8.size(), 0);
                    std::memcpy(user_op_payload.data(), &user_op, sizeof(user_op));
                    std::memcpy(user_op_payload.data() + u_src_off,
                                source_text.data(), source_text.size());
                    std::memcpy(user_op_payload.data() + u_mnt_off,
                                user_mount_utf8.data(), user_mount_utf8.size());
                    {
                        std::lock_guard<std::mutex> lock(mount_request_mutex_);
                        for (auto &item : mount_request_records_) {
                            if (!fastfs_request_key_equal(
                                    &item.lease.request_key, &open_request.key)) continue;
                            item.lease.path = user_mount_dir;
                            item.lease.directory.volume_serial = user_dir_id.volume_serial;
                            std::memcpy(item.lease.directory.file_id.data(),
                                        user_dir_id.file_id,
                                        item.lease.directory.file_id.size());
                            item.lease.carrier_binding.reset();
                            break;
                        }
                    }
                    started_local =
                        start_local_mount_worker(nullptr,
                                                 user_op,
                                                 user_op_payload,
                                                 &definition.mount_id,
                                                 &user_dir_id,
                                                 user_mount_dir,
                                                 true,
                                                 &local_reply) &&
                        local_reply.status == FASTFS_STATUS_OK;
                }
                if (started_local) {
                    record_admitted_operation(open_request.key, 1,
                        registration.service_epoch, true);
                    record_mount_metadata(definition.mount_id, open_request.key,
                        source_text, user_mount_utf8, false,
                        FASTFS_MOUNT_STATE_STARTING);
                    write_active_mounts_snapshot(nullptr);
                    reply->facts.status = FASTFS_STATUS_OK;
                    reply->facts.mount_state = FASTFS_MOUNT_STATE_STARTING;
                    reply->facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW;
                    reply->facts.mount_id = definition.mount_id;
                    reply->facts.request_key = open_request.key;
                    reply->mount_point = user_mount_utf8;
                    fastfs_wire_span_init(&reply->facts.mount_point, sizeof(reply->facts),
                        reply->mount_point.size());
                    return;
                }
                if (!user_mount_dir.empty()) {
                    (void)remove_plyfs_temp_mount_dir(
                        runtime_paths_.root + L"\\user-mounts", user_mount_dir);
                }
                {
                    std::lock_guard<std::mutex> lock(mount_request_mutex_);
                    mount_request_records_.erase(std::remove_if(
                        mount_request_records_.begin(), mount_request_records_.end(),
                        [&open_request](const auto &item) {
                            return fastfs_request_key_equal(
                                &item.lease.request_key, &open_request.key);
                        }), mount_request_records_.end());
                }
                reply->facts.status = local_reply.status != FASTFS_STATUS_OK
                    ? local_reply.status : FASTFS_STATUS_IO;
                record_admitted_operation(open_request.key, 0, registration.service_epoch, false);
                return;
            }
            reply->facts.status = reject_status;
            record_admitted_operation(open_request.key, 0, registration.service_epoch, false);
            return;
        }
        record_admitted_operation(open_request.key, bound_reply.journal_revision,
            registration.service_epoch, true);
        BoundTemporaryOperationRecord brec;
        brec.ref.request_key = bound_reply.request_key;
        brec.ref.mount_id = bound_reply.mount_id;
        std::memcpy(brec.ref.intent_digest, bound_reply.intent_digest, 32);
        std::memcpy(brec.ref.target_definition_digest, bound_reply.target_definition_digest, 32);
        std::memcpy(brec.ref.binding_digest, binding_digest.data(), 32);
        brec.service_epoch = bound_reply.service_epoch;
        brec.leaf_path = bound_leaf_snapshot->binding.leaf_path;
        brec.leaf_identity = bound_leaf_snapshot->binding.leaf_identity;
        brec.source_identity = capture_canonical_source_identity(wide_source);
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            bound_temporary_operations_.push_back(std::move(brec));
            service_temporary_operations_.push_back(open_request.key);
        }
        record_mount_metadata(bound_reply.mount_id, bound_reply.request_key,
            source_text, mount_text, false, FASTFS_MOUNT_STATE_STARTING);
        write_active_mounts_snapshot(nullptr);
    } else {
        fastfs::worker::MountWorkerPlan plan;
        plan.mount_id = definition.mount_id;
        plan.request_key = open_request.key;
        plan.frontend = definition.frontend;
        plan.flags = definition.flags;
        plan.source = definition.source;
        plan.mount_point = definition.mount_point;
        fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
        std::string plan_error;
        const std::wstring plan_path = runtime_paths_.sessions_root +
            L"\\.plan-v1-" + runtime_id_hex(definition.mount_id) + L".fplan";
        if (!fastfs::service::persistent_mount_worker_id(definition.mount_id, &plan.worker_id) ||
            !fastfs::worker::write_mount_worker_plan(plan_path, plan, &plan_status, &plan_error)) {
            reply->facts.status = plan_status;
            return;
        }
        std::vector<uint8_t> encoded_definition;
        if (!fastfs::service::encode_persistent_mount_definition(definition, &encoded_definition)) {
            reply->facts.status = FASTFS_STATUS_INVALID_ARGUMENT;
            return;
        }
        fastfs_service_persistent_mount_operation_reply service_reply;
        fastfs_service_persistent_mount_operation_reply_init(&service_reply);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        const bool submitted = submit_persistent_mount_operation_with_service(
            service_pipe_name_, registration, open_request.key, encoded_definition, 0, 30000,
            &service_reply, &service_status, &service_error);
        if (!submitted || service_status != FASTFS_STATUS_OK ||
            service_reply.status != FASTFS_STATUS_OK) {
            reply->facts.status = service_status != FASTFS_STATUS_OK ? service_status :
                (service_reply.status != FASTFS_STATUS_OK ? service_reply.status : FASTFS_STATUS_IO);
            /*
             * FA06.16：提交未成功时占用已经存在（入账早于提交）。若 Service 明确答复
             * "查无此 operation"，说明从未受理 → 五项释放证明平凡成立 → 直接退役，不让
             * 被拒的请求长期占住目录；答复不确定时保留占用。
             */
            record_admitted_operation(open_request.key, 0, registration.service_epoch, false);
            std::string retire_reason;
            retire_unaccepted_mount_request(open_request.key, &retire_reason);
            return;
        }
        /*
         * FA06.17：受理事实落盘。它是终态决策腿的**准入期 revision 基线**，重启后仍可比对；
         * 内存态的同一份事实只在本进程有效。
         */
        publish_acceptance_fact(lease.mount_id, open_request.key, lease.path, lease.directory,
            MountRequestAcceptanceDisposition::Accepted, service_reply.journal_revision,
            registration.service_epoch);
        /*
         * FA06.16：受理事实（内存态）。revision 供终态决策腿与投影逐字节比对。
         */
        record_admitted_operation(open_request.key, service_reply.journal_revision,
            registration.service_epoch, true);
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            service_temporary_operations_.push_back(open_request.key);
        }
    }
    reply->facts.status = FASTFS_STATUS_OK;
    reply->facts.mount_state = FASTFS_MOUNT_STATE_STARTING;
    reply->facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW;
    reply->facts.mount_id = definition.mount_id;
    reply->facts.request_key = open_request.key;
    reply->mount_point = mount_text;
    fastfs_wire_span_init(&reply->facts.mount_point, sizeof(reply->facts),
        reply->mount_point.size());
}

/* FA06.20：两次短锁之间只读查询 Service；不重复 SUBMIT、写 plan 或创建 Worker。 */
bool ManagerHost::replay_open_mount(const OpenMountRequest &open_request,
                                    const std::vector<uint8_t> &open_payload,
                                    OpenMountReply *reply)
{
    if (reply == nullptr) return false;
    ManagerMountRequestRecord record;
    AdmittedMountOperation admitted;
    MountPointLeaseSnapshot lease;
    BoundTemporaryOperationRecord bound_record;
    bool is_bound = false;
    bool local_user_open = false;
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &candidate : mount_workers_) {
            if (candidate && !candidate->user_mount_dir.empty() &&
                fastfs_request_key_equal(&candidate->request_key, &open_request.key)) {
                local_user_open = true;
                break;
            }
        }
    }
    const auto collect = [&]() -> bool {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        is_bound = false;
        for (const auto &b : bound_temporary_operations_) {
            if (fastfs_request_key_equal(&b.ref.request_key, &open_request.key)) {
                bound_record = b;
                is_bound = true;
                break;
            }
        }
        if (!is_bound && !local_user_open && !mount_point_leases_) return false;
        bool record_found = false;
        for (const auto &item : mount_request_records_) {
            if (!fastfs_request_key_equal(&item.lease.request_key, &open_request.key)) continue;
            if (item.request_kind != FASTFS_MANAGER_MESSAGE_OPEN_MOUNT ||
                item.original_payload != open_payload) return false;
            record = item;
            record_found = true;
            break;
        }
        if (!record_found) return false;
        for (const auto &retirement : mount_request_retirements_) {
            if (fastfs_request_key_equal(&retirement.request_key, &open_request.key)) return false;
        }
        bool admitted_found = false;
        for (const auto &item : admitted_mount_operations_) {
            if (!fastfs_request_key_equal(&item.request_key, &open_request.key)) continue;
            admitted = item;
            admitted_found = true;
            break;
        }
        if (!admitted_found || !admitted.accepted || admitted.accepted_revision == 0 ||
            admitted.service_epoch == 0) return false;
        if (is_bound) {
            if (!carrier_leaf_leases_ ||
                carrier_leaf_leases_->revalidate(
                    record.lease.mount_id, open_request.key, nullptr) != FASTFS_STATUS_OK) {
                return false;
            }
            lease = record.lease;
        } else if (local_user_open) {
            lease = record.lease;
        } else {
            if (mount_point_leases_->revalidate(record.lease.mount_id,
                    open_request.key, nullptr) != FASTFS_STATUS_OK ||
                mount_point_leases_->snapshot(record.lease.mount_id,
                    open_request.key, &lease) != FASTFS_STATUS_OK) return false;
        }
        return true;
    };
    if (!collect()) return false;
    const uint64_t baseline_revision = admitted.accepted_revision;
    const uint64_t baseline_epoch = admitted.service_epoch;
    const fastfs_mount_id baseline_mount = record.lease.mount_id;

    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid || registration.service_epoch == 0 ||
        registration.service_epoch != admitted.service_epoch) return false;
    uint32_t observed_op_state = 0;
    if (local_user_open) {
        std::shared_ptr<MountRuntime> local_mount;
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &candidate : mount_workers_) {
                if (candidate && !candidate->user_mount_dir.empty() &&
                    fastfs_request_key_equal(&candidate->request_key, &open_request.key)) {
                    local_mount = candidate;
                    break;
                }
            }
        }
        if (!local_mount) return false;
        uint32_t local_state = FASTFS_MOUNT_STATE_FAILED;
        {
            std::lock_guard<std::mutex> lock(local_mount->state_mutex);
            if (local_mount->terminal || local_mount->stopping) return false;
            local_state = local_mount->reply.mount_state;
        }
        if (local_state != FASTFS_MOUNT_STATE_STARTING &&
            local_state != FASTFS_MOUNT_STATE_READY) {
            return false;
        }
        observed_op_state = local_state == FASTFS_MOUNT_STATE_READY
            ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY
            : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS;
    } else if (is_bound) {
        fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
        fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        if (!query_bound_mount_operation_status_with_service(
                service_pipe_name_, registration, bound_record.ref, 30000,
                &bound_reply, &service_status, &service_error) ||
            service_status != FASTFS_STATUS_OK || bound_reply.status != FASTFS_STATUS_OK ||
            bound_reply.service_epoch != registration.service_epoch ||
            bound_reply.journal_revision < baseline_revision ||
            (bound_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
             bound_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS &&
             bound_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING &&
             bound_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY)) return false;
        observed_op_state = bound_reply.operation_state;
    } else {
        fastfs_service_persistent_mount_operation_reply service_reply;
        fastfs_service_persistent_mount_operation_reply_init(&service_reply);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        if (!query_persistent_mount_operation_status_with_service(
                service_pipe_name_, registration, open_request.key, 30000,
                &service_reply, &service_status, &service_error) ||
            service_status != FASTFS_STATUS_OK || service_reply.status != FASTFS_STATUS_OK ||
            !fastfs_request_key_equal(&service_reply.request_key, &open_request.key) ||
            !fastfs_runtime_id_equal(&service_reply.mount_id, &record.lease.mount_id) ||
            service_reply.service_epoch != registration.service_epoch ||
            service_reply.journal_revision < baseline_revision ||
            (service_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
             service_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS &&
             service_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING &&
             service_reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY)) return false;
        observed_op_state = service_reply.operation_state;
    }

    if (!collect() || admitted.accepted_revision != baseline_revision ||
        admitted.service_epoch != baseline_epoch ||
        !fastfs_runtime_id_equal(&record.lease.mount_id, &baseline_mount)) return false;
    const ManagerRegistrationLease final_registration = registration_snapshot();
    if (!final_registration.valid || final_registration.service_epoch != baseline_epoch) return false;
    OpenMountReply replay;
    fastfs_manager_open_mount_reply_init(&replay.facts);
    replay.facts.manager_state = state_.load();
    replay.facts.status = FASTFS_STATUS_OK;
    replay.facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_REPLAYED;
    replay.facts.request_key = open_request.key;
    replay.facts.mount_id = lease.mount_id;
    replay.facts.mount_state = observed_op_state ==
        FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY
        ? FASTFS_MOUNT_STATE_READY : FASTFS_MOUNT_STATE_STARTING;
    if (!utf8_text(lease.path, &replay.mount_point) || replay.mount_point.empty()) return false;
    fastfs_wire_span_init(&replay.facts.mount_point, sizeof(replay.facts),
        replay.mount_point.size());
    *reply = std::move(replay);
    return true;
}

fastfs_status_t ManagerHost::reserve_publish_mount_point(
    const fastfs_mount_id &mount,
    const fastfs_request_key &key,
    const std::vector<std::wstring> &excluded_paths,
    MountPointLeaseSnapshot *out,
    bool *replayed,
    std::string *error)
{
    if (out != nullptr) *out = MountPointLeaseSnapshot{};
    if (replayed != nullptr) *replayed = false;
    if (out == nullptr || replayed == nullptr ||
        !fastfs_runtime_id_is_valid(&mount) ||
        fastfs_runtime_id_is_zero(&mount) ||
        !fastfs_request_key_is_valid(&key)) {
        if (error != nullptr) *error = "预留参数无效";
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (error != nullptr) error->clear();
    ManagerMountRootPaths paths;
    std::string root_error;
    const auto root_status = resolve_manager_mount_root(&paths, &root_error);
    if (root_status != FASTFS_STATUS_OK) {
        if (error != nullptr) *error = root_error;
        return root_status;
    }
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    if (!mount_point_leases_) {
        /*
         * 预留必须落在同一张 live 租约表上：authority 判定、identity 读取与
         * 终态释放都按 (mount id, request key) 寻址这张表。
         */
        mount_point_leases_ =
            std::make_unique<MountPointLeaseRegistry>(instance_.identity());
    }
    std::string registry_error;
    const auto status = mount_point_leases_->reserve_automatic(
        paths, mount, key, excluded_paths, out, replayed, &registry_error);
    if (status != FASTFS_STATUS_OK && error != nullptr) {
        *error = registry_error;
    }
    return status;
}

bool ManagerHost::retire_mount_request(const fastfs_mount_id &mount,
                                       const fastfs_request_key &key,
                                       const MountPointReleaseProof &proof,
                                       std::string *error)
{
    if (error != nullptr) error->clear();
    /* 释放证明五项齐全才允许写终态事实；缺一不可，宁可继续保留占用。 */
    if (!proof.frontend_stopped || !proof.worker_exited || !proof.owner_joined ||
        !proof.claim_released || !proof.directory_retained) {
        if (error != nullptr) *error = "释放证明不完整；保留占用，不写终态事实";
        return false;
    }
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    bool is_bound = false;
    for (const auto &b : bound_temporary_operations_) {
        if (fastfs_request_key_equal(&b.ref.request_key, &key)) {
            is_bound = true;
            break;
        }
    }
    if (!is_bound && !mount_point_leases_) {
        if (error != nullptr) *error = "Manager 未安装 live 租约表";
        return false;
    }
    const ManagerMountRequestRecord *record = nullptr;
    for (const auto &item : mount_request_records_) {
        if (fastfs_request_key_equal(&item.lease.request_key, &key)) { record = &item; break; }
    }
    if (record == nullptr) {
        if (error != nullptr) *error = "没有对应的入账记录；不写终态事实";
        return false;
    }
    if (!fastfs_runtime_id_equal(&record->lease.mount_id, &mount)) {
        if (error != nullptr) *error = "mount id 与入账记录不一致；保留占用";
        return false;
    }
    for (const auto &retirement : mount_request_retirements_) {
        if (!fastfs_request_key_equal(&retirement.request_key, &key)) continue;
        if (error != nullptr) *error = "同 key 已有终态处置；不重复发布";
        return false;
    }
    std::string registry_error;
    std::wstring retired_bound_leaf_path;
    if (is_bound) {
        if (!carrier_leaf_leases_ ||
            carrier_leaf_leases_->revalidate(mount, key, &registry_error) != FASTFS_STATUS_OK) {
            if (error != nullptr) *error = "v2 carrier 租约无法复核：" + registry_error;
            return false;
        }
        for (const auto &b : bound_temporary_operations_) {
            if (fastfs_request_key_equal(&b.ref.request_key, &key)) {
                retired_bound_leaf_path = b.leaf_path;
                break;
            }
        }
        bound_temporary_operations_.erase(
            std::remove_if(bound_temporary_operations_.begin(), bound_temporary_operations_.end(),
                           [&](const auto &b) {
                               return fastfs_request_key_equal(&b.ref.request_key, &key);
                           }),
            bound_temporary_operations_.end());
        (void)carrier_leaf_leases_->release(mount, key, false, nullptr);
        if (!retired_bound_leaf_path.empty()) {
            const size_t slash = retired_bound_leaf_path.find_last_of(L"\\/");
            if (slash != std::wstring::npos) {
                const std::wstring parent = retired_bound_leaf_path.substr(0, slash);
                if (!remove_plyfs_temp_mount_dir(parent, retired_bound_leaf_path, true, false)) {
                    queue_pending_retired_leaf_cleanup(parent, retired_bound_leaf_path);
                }
            }
        }
    } else {
        auto status = mount_point_leases_->transition(mount, key,
            MountPointLeaseState::ReleasePending, &registry_error);
        if (status != FASTFS_STATUS_OK) {
            /*
             * 恢复出来的 Reserved 占用没有"直接释放"路径：先落到失败终态再进入释放待决。
             * 该中间态只存在于租约状态机，不对外投影挂载状态。
             */
            status = mount_point_leases_->transition(mount, key, MountPointLeaseState::Failed, &registry_error);
            if (status == FASTFS_STATUS_OK) {
                status = mount_point_leases_->transition(mount, key,
                    MountPointLeaseState::ReleasePending, &registry_error);
            }
        }
        if (status != FASTFS_STATUS_OK) {
            if (error != nullptr) *error = "租约不能进入释放待决：" + registry_error;
            return false;
        }
        status = mount_point_leases_->release_retained(mount, key, proof, &registry_error);
        if (status != FASTFS_STATUS_OK) {
            if (error != nullptr) *error = "占用释放失败，保留占用：" + registry_error;
            return false;
        }
        /*
         * 占用已释放：live 租约表里的条目不再承载任何资源（carrier 句柄已释放、状态为
         * Released），把它移出表，避免退役过的 key 长期占用表容量。磁盘事实仍按"先释放
         * 内存占用、再落盘终态事实"的顺序处理：终态事实未落盘时重启会保守地恢复占用。
         */
        {
            mount_point_leases_->forget_released(mount, key);
        }
    }
    /* 占用已释放；此时才落盘终态事实。中途崩溃只会让占用保守地重新恢复。 */
    MountRequestRetirement retirement;
    retirement.request_key = key;
    retirement.mount_id = mount;
    retirement.path = record->lease.path;
    retirement.directory = record->lease.directory;
    retirement.disposition = MountRequestTerminalDisposition::Released;
    retirement.proof = proof;
    MountRequestRetirement published = retirement;
    if (!is_bound) {
        bool replayed = false;
        std::string publish_error;
        auto status = publish_manager_mount_retirement(runtime_paths_, instance_.identity(), retirement,
            &published, &replayed, &publish_error);
        if (status != FASTFS_STATUS_OK) {
            if (error != nullptr) {
                *error = "占用已释放但终态事实未落盘（重启后占用会保守恢复）：" + publish_error;
            }
            return false;
        }
    }
    mount_request_retirements_.push_back(published);
    remove_mount_metadata(mount);
    if (error != nullptr) error->clear();
    return true;
}

void ManagerHost::record_admitted_operation_for_test(const fastfs_request_key &key,
                                                     uint64_t accepted_revision,
                                                     uint64_t service_epoch)
{
    record_admitted_operation(key, accepted_revision, service_epoch, true);
}

/*
 * FA06.17：落盘受理事实。受理事实与入账记录同目录、不同文件类型（`.fmac`），
 * 不可变、无覆盖发布：同一 key 的不同事实不覆盖既有事实。
 */
void ManagerHost::publish_acceptance_fact(const fastfs_mount_id &mount,
                                           const fastfs_request_key &key,
                                           const std::wstring &path,
                                           const MountDirectoryIdentity &directory,
                                           MountRequestAcceptanceDisposition disposition,
                                           uint64_t accepted_revision,
                                           uint64_t service_epoch)
{
    MountRequestAcceptance acceptance;
    acceptance.request_key = key;
    acceptance.mount_id = mount;
    acceptance.path = path;
    acceptance.directory = directory;
    acceptance.disposition = disposition;
    acceptance.accepted_revision = accepted_revision;
    acceptance.service_epoch = service_epoch;
    MountRequestAcceptance published;
    bool replayed = false;
    std::string error;
    /*
     * 发布失败不回滚已发生的受理：内存态基线仍然有效；重启后 revision 不可比对，
     * 终态腿按合同保留占用（fail closed）。
     */
    publish_manager_mount_acceptance(runtime_paths_, instance_.identity(), acceptance,
        &published, &replayed, &error);
}

/*
 * FA06.16：受理事实登记与查询（内存态）。
 *
 * 只登记 Service 侧已经答复的事实：受理时分配的 revision 与当时的 Service epoch。
 * 未答复、传输失败或答复被中途打断时不登记受理 revision——此时 revision 不可比对，
 * 终态决策腿按合同保留占用。
 */
void ManagerHost::record_admitted_operation(const fastfs_request_key &key,
                                            uint64_t accepted_revision,
                                            uint64_t service_epoch,
                                            bool accepted)
{
    if (!fastfs_request_key_is_valid(&key)) return;
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    for (auto &entry : admitted_mount_operations_) {
        if (!fastfs_request_key_equal(&entry.request_key, &key)) continue;
        /* 已受理的事实不被后续的失败降级：受理 revision 是终态腿的比对基准。 */
        if (entry.accepted && !accepted) return;
        entry.accepted = accepted;
        entry.accepted_revision = accepted ? accepted_revision : 0;
        entry.service_epoch = service_epoch;
        return;
    }
    AdmittedMountOperation entry;
    entry.request_key = key;
    entry.accepted = accepted;
    entry.accepted_revision = accepted ? accepted_revision : 0;
    entry.service_epoch = service_epoch;
    try {
        admitted_mount_operations_.push_back(entry);
    } catch (...) {
        /* 登记失败不改变已发布的占用；终态腿会因 revision 不可比对而保留占用。 */
    }
}

bool ManagerHost::find_admitted_operation(const fastfs_request_key &key,
                                          AdmittedMountOperation *out) const
{
    if (out == nullptr) return false;
    *out = AdmittedMountOperation{};
    std::lock_guard<std::mutex> lock(mount_request_mutex_);
    for (const auto &entry : admitted_mount_operations_) {
        if (!fastfs_request_key_equal(&entry.request_key, &key)) continue;
        *out = entry;
        return true;
    }
    return false;
}

/*
 * FA06.16：终态决策腿。
 *
 * 顺序：定位占用 → 取租约侧事实 → 读回投影（或复用调用方已读回的投影）→ 纯判定
 * → 满足充要条件才写终态处置事实并释放占用。
 *
 * 任何一步不成立都**保留占用**：
 *   - 投影不可得（Service 未公告 bit 35）→ 不猜终态；
 *   - epoch 不明或属于更早 epoch → 历史事实不算当前终态；
 *   - durable 终态不是 REMOVED → 活观察不能充当终态事实；
 *   - revision 与准入事实不可比对或不一致 → 可能不是同一个 operation；
 *   - 五项释放证明不齐 → 缺项即保留。
 */
bool ManagerHost::try_retire_mount_request_if_terminal(
    const fastfs_request_key &key,
    const fastfs_service_persistent_mount_operation_terminal_reply *projection,
    uint64_t observed_revision,
    std::string *reason)
{
    if (reason != nullptr) reason->clear();
    if (!fastfs_request_key_is_valid(&key)) {
        if (reason != nullptr) *reason = "invalid-request-key";
        return false;
    }

    /* 1. 定位占用：只有存在入账记录且未退役的 key 才有可释放的占用。 */
    fastfs_mount_id mount{};
    bool has_occupancy = false;
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        for (const auto &record : mount_request_records_) {
            if (!fastfs_request_key_equal(&record.lease.request_key, &key)) continue;
            if (fastfs_runtime_id_is_zero(&record.lease.mount_id)) continue;
            mount = record.lease.mount_id;
            has_occupancy = true;
            break;
        }
        if (!has_occupancy) {
            for (const auto &retirement : mount_request_retirements_) {
                if (!fastfs_request_key_equal(&retirement.request_key, &key)) continue;
                if (reason != nullptr) *reason = "no-occupancy";
                return false;
            }
        }
    }
    if (!has_occupancy) {
        if (reason != nullptr) *reason = "no-occupancy";
        return false;
    }

    /* 2. 租约侧事实：Manager 自己是否还有该 key 的前端在跑；目录是否仍被精确 identity 保护。 */
    bool frontend_stopped = true;
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &worker : mount_workers_) {
            if (!worker) continue;
            if (!fastfs_request_key_equal(&worker->request_key, &key)) continue;
            frontend_stopped = false;
            break;
        }
    }
    BoundTemporaryOperationRecord bound;
    const bool is_bound = find_bound_temporary_operation(key, &bound);
    bool directory_retained = false;
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        if (is_bound) {
            if (carrier_leaf_leases_) {
                std::string lease_error;
                directory_retained =
                    carrier_leaf_leases_->revalidate(mount, key, &lease_error) ==
                    FASTFS_STATUS_OK;
            }
        } else if (mount_point_leases_) {
            std::string lease_error;
            directory_retained =
                mount_point_leases_->revalidate(mount, key, &lease_error) ==
                FASTFS_STATUS_OK;
        }
    }

    /* 3. 投影：调用方已读回则复用，否则自行查询一次。 */
    fastfs_service_persistent_mount_operation_terminal_reply local{};
    const fastfs_service_persistent_mount_operation_terminal_reply *effective = projection;
    if (effective == nullptr) {
        const ManagerRegistrationLease registration = registration_snapshot();
        if (!registration.valid) {
            if (reason != nullptr) *reason = "registration-unavailable";
            return false;
        }
        fastfs_status_t status = FASTFS_STATUS_INTERNAL;
        std::string error;
        if (is_bound) {
            fastfs_service_bound_mount_operation_terminal_reply bound_terminal;
            fastfs_service_bound_mount_operation_terminal_reply_init(&bound_terminal);
            if (!query_bound_mount_operation_terminal_with_service(
                    service_pipe_name_, registration, bound.ref, 30000,
                    &bound_terminal, &status, &error)) {
                if (reason != nullptr) {
                    *reason = std::string("projection-unavailable:") + error;
                }
                return false;
            }
            convert_bound_terminal_reply(bound_terminal, &local);
        } else if (!query_persistent_mount_operation_terminal_with_service(
                service_pipe_name_, registration, key, 30000, &local, &status, &error)) {
            if (reason != nullptr) {
                *reason = std::string("projection-unavailable:") + error;
            }
            return false;
        }
        effective = &local;
    }
    if (effective->status != FASTFS_STATUS_OK) {
        if (reason != nullptr) *reason = "projection-unavailable";
        return false;
    }

    /* 4. 组装事实并判定（纯函数）。 */
    ManagerTerminalFacts facts;
    facts.projection_available = true;
    facts.terminal_state = effective->terminal_state;
    facts.worker_observation = effective->worker_observation;
    facts.owner_released = effective->owner_released != 0;
    facts.claim_released = effective->claim_released != 0;
    facts.record_revision = effective->record_revision;
    facts.record_service_epoch = effective->record_service_epoch;
    facts.current_service_epoch = effective->current_service_epoch;
    if (observed_revision != 0) {
        facts.observation_revision_known = true;
        facts.observed_revision = observed_revision;
    }
    AdmittedMountOperation admitted;
    if (find_admitted_operation(key, &admitted) && admitted.accepted) {
        facts.admission_revision_known = true;
        facts.admitted_revision = admitted.accepted_revision;
    }
    facts.frontend_stopped = frontend_stopped;
    facts.directory_retained = directory_retained;
    const ManagerTerminalDecision decision = decide_manager_mount_terminal(facts);
    if (!decision.eligible()) {
        if (reason != nullptr) {
            *reason = manager_terminal_decision_reason_text(decision.reason);
        }
        return false;
    }

    /* 5. 释放占用并落盘终态事实；失败按"保留占用"处理。 */
    std::string retire_error;
    if (!retire_mount_request(mount, key, decision.proof, &retire_error)) {
        if (reason != nullptr) {
            *reason = std::string("retire-failed:") + retire_error;
        }
        return false;
    }
    return true;
}

/*
 * FA06.16：从未受理的占用退役。
 *
 * 只有 Service 明确答复"查无此 operation"（NOT_FOUND）才认为从未受理：此时没有任何
 * frontend/Worker/owner/claim 启动过，五项释放证明平凡成立。Service 不可达、答复不是
 * NOT_FOUND、或 epoch 已经变化时都保留占用——不能把"查不到"当成"从未存在"。
 */
bool ManagerHost::retire_unaccepted_mount_request(const fastfs_request_key &key,
                                                   std::string *reason)
{
    if (reason != nullptr) reason->clear();
    if (!fastfs_request_key_is_valid(&key)) {
        if (reason != nullptr) *reason = "invalid-request-key";
        return false;
    }
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid) {
        if (reason != nullptr) *reason = "registration-unavailable";
        return false;
    }
    fastfs_service_persistent_mount_operation_reply service_reply;
    fastfs_service_persistent_mount_operation_reply_init(&service_reply);
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    const bool queried = query_persistent_mount_operation_status_with_service(
        service_pipe_name_, registration, key, 30000, &service_reply, &status, &error);
    if (!queried && status != FASTFS_STATUS_NOT_FOUND) {
        if (reason != nullptr) {
            *reason = std::string("operation-status-unavailable:") + error;
        }
        return false;
    }
    if (status == FASTFS_STATUS_NOT_FOUND) {
        /* epoch 口径：Service 的 authority 若已换代，旧 journal 的"查不到"不能当结论。 */
        AdmittedMountOperation admitted;
        if (find_admitted_operation(key, &admitted) && admitted.service_epoch != 0 &&
            admitted.service_epoch != registration.service_epoch) {
            if (reason != nullptr) *reason = "stale-epoch";
            return false;
        }
        MountPointReleaseProof proof;
        proof.frontend_stopped = true;
        proof.worker_exited = true;
        proof.owner_joined = true;
        proof.claim_released = true;
        proof.directory_retained = true;
        fastfs_mount_id mount{};
        bool has_occupancy = false;
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            for (const auto &record : mount_request_records_) {
                if (!fastfs_request_key_equal(&record.lease.request_key, &key)) continue;
                mount = record.lease.mount_id;
                has_occupancy = true;
                break;
            }
        }
        if (!has_occupancy) {
            if (reason != nullptr) *reason = "no-occupancy";
            return false;
        }
        /* 目录必须仍被准入期 identity 精确保护，否则不释放。 */
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            if (!mount_point_leases_) {
                if (reason != nullptr) *reason = "no-lease-registry";
                return false;
            }
            std::string lease_error;
            if (mount_point_leases_->revalidate(mount, key, &lease_error) !=
                FASTFS_STATUS_OK) {
                if (reason != nullptr) {
                    *reason = std::string("directory-not-retained:") + lease_error;
                }
                return false;
            }
        }
        /*
         * FA06.17：落盘"从未受理"的受理事实，让重启后的终态腿仍能识别这一情形
         * （而不是把它当成 revision 不可比对的未知占用）。
         */
        std::wstring occupied_path;
        MountDirectoryIdentity occupied_directory;
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            for (const auto &record : mount_request_records_) {
                if (!fastfs_request_key_equal(&record.lease.request_key, &key)) continue;
                occupied_path = record.lease.path;
                occupied_directory = record.lease.directory;
                break;
            }
        }
        publish_acceptance_fact(mount, key, occupied_path, occupied_directory,
            MountRequestAcceptanceDisposition::Rejected, 0, registration.service_epoch);
        std::string retire_error;
        if (!retire_mount_request(mount, key, proof, &retire_error)) {
            if (reason != nullptr) {
                *reason = std::string("retire-failed:") + retire_error;
            }
            return false;
        }
        return true;
    }
    if (reason != nullptr) *reason = "operation-exists";
    return false;
}

bool ManagerHost::request_stop()
{
    const uint32_t old = state_.load();
    if (old == FASTFS_MANAGER_STATE_STOPPED) return true;
    state_.store(FASTFS_MANAGER_STATE_DRAINING);
    if (stop_event_ != nullptr) SetEvent(stop_event_);
    return true;
}
void ManagerHost::wait_for_stop() const
{
    if (stop_event_ != nullptr) WaitForSingleObject(stop_event_, INFINITE);
}

void ManagerHost::stop()
{
    if (instance_.acquired()) write_state(FASTFS_MANAGER_STATE_DRAINING);
    request_stop();
    HANDLE listen = nullptr;
    HANDLE client = nullptr;
    {
        std::lock_guard<std::mutex> lock(handles_mutex_);
        listen = listen_pipe_;
        client = client_pipe_;
    }
    if (listen != nullptr) CancelIoEx(listen, nullptr);
    if (client != nullptr) CancelIoEx(client, nullptr);
    std::thread worker;
    std::vector<std::thread> reconnect_watchers;
    {
        std::lock_guard<std::mutex> lock(thread_mutex_);
        worker = std::move(thread_);
        reconnect_watchers = std::move(reconnect_watcher_threads_);
    }
    if (worker.joinable()) worker.join();
    for (auto &watcher : reconnect_watchers) {
        if (watcher.joinable()) watcher.join();
    }
    if (user_persistent_restore_thread_.joinable()) {
        user_persistent_restore_thread_.join();
    }
    stop_service_temporary_mounts();
    stop_mount_workers();
    stop_mount_lifecycle();
    clear_mount_request_recovery();
    running_.store(false);
    state_.store(FASTFS_MANAGER_STATE_STOPPED);
    if (instance_.acquired()) write_state(FASTFS_MANAGER_STATE_STOPPED);
    if (stop_event_ != nullptr) {
        CloseHandle(stop_event_);
        stop_event_ = nullptr;
    }
    instance_.release();
}

bool ManagerHost::write_state(uint32_t state)
{
    const ManagerRegistrationLease registration = registration_snapshot();
    fastfs_status_t registration_status = FASTFS_STATUS_IO;
    {
        std::lock_guard<std::mutex> lock(registration_mutex_);
        registration_status = registration_status_;
    }
    return write_manager_state(runtime_paths_,
                               instance_.identity(),
                               instance_.manager_id(),
                               state,
                               registration.valid,
                               registration.service_epoch,
                               registration_status,
                               nullptr);
}

void ManagerHost::stop_service_temporary_mounts()
{
    // listener 已 join；不会和 SUBMIT 的单写者并发。不杀 Worker、不猜测 owner。
    std::vector<std::wstring> retired_bound_leaf_paths;
    const auto registration = registration_snapshot();
    if (registration.valid) {
        const ULONGLONG deadline = GetTickCount64() + 15000;
        for (const auto &key : service_temporary_operations_) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) { last_error_.store(ERROR_TIMEOUT); break; }
            BoundTemporaryOperationRecord bound;
            if (find_bound_temporary_operation(key, &bound)) {
                fastfs_service_bound_mount_operation_lifecycle_reply reply;
                fastfs_service_bound_mount_operation_lifecycle_reply_init(&reply);
                fastfs_status_t status = FASTFS_STATUS_INTERNAL;
                std::string error;
                bool ok = remove_bound_mount_operation_with_service(
                    service_pipe_name_, registration, bound.ref,
                    static_cast<uint32_t>(deadline - now),
                    &reply, &status, &error) && status == FASTFS_STATUS_OK;
                while (ok && reply.operation_state ==
                           FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING) {
                    const ULONGLONG cur = GetTickCount64();
                    if (cur >= deadline) break;
                    Sleep(25);
                    if (!remove_bound_mount_operation_with_service(
                            service_pipe_name_, registration, bound.ref,
                            static_cast<uint32_t>(std::max<ULONGLONG>(1, deadline - cur)),
                            &reply, &status, &error) || status != FASTFS_STATUS_OK) {
                        ok = false;
                        break;
                    }
                }
                if (!ok ||
                    (reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
                     reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED)) {
                    last_error_.store(ERROR_IO_INCOMPLETE);
                } else if (!bound.leaf_path.empty()) {
                    retired_bound_leaf_paths.push_back(bound.leaf_path);
                }
                continue;
            }
            fastfs_service_persistent_mount_operation_reply reply;
            fastfs_service_persistent_mount_operation_reply_init(&reply);
            fastfs_status_t status = FASTFS_STATUS_INTERNAL;
            std::string error;
            if (!remove_persistent_mount_operation_with_service(
                    service_pipe_name_, registration, key,
                    static_cast<uint32_t>(deadline - now),
                    &reply, &status, &error) || status != FASTFS_STATUS_OK ||
                reply.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED) {
                // 不伪造清理成功，Service receipt 保留 exact 诊断事实。
                last_error_.store(ERROR_IO_INCOMPLETE);
            }
        }
    }
    service_temporary_operations_.clear();
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        bound_temporary_operations_.clear();
    }
    carrier_leaf_leases_.reset();
    carrier_broker_epoch_ = 0;
    for (const auto &leaf_path : retired_bound_leaf_paths) {
        const size_t slash = leaf_path.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            (void)remove_plyfs_temp_mount_dir(
                leaf_path.substr(0, slash), leaf_path, true, false);
        }
    }
    flush_pending_retired_leaf_cleanups(false);
}

std::wstring ManagerHost::pipe_name() const
{
    return manager_pipe_name_for(instance_.identity(),
                                 instance_namespace_suffix_);
}

std::wstring ManagerHost::worker_executable_path() const
{
    const std::wstring directory = worker_runtime_directory_.empty()
        ? module_directory() : worker_runtime_directory_;
    return directory.empty() ? std::wstring()
                             : directory + L"\\plyfs-worker.exe";
}

bool ManagerHost::create_and_connect(HANDLE *out_pipe)
{
    if (out_pipe == nullptr || !instance_.acquired()) return false;
    *out_pipe = nullptr;
    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD security_error = ERROR_SUCCESS;
    if (!build_user_security_attributes(instance_.identity(),
                                        &attributes,
                                        &descriptor,
                                        &security_error)) {
        last_error_.store(security_error);
        return false;
    }
    const std::wstring name = pipe_name();
    HANDLE pipe = CreateNamedPipeW(
        name.c_str(),
        k_pipe_open_mode,
        k_pipe_mode,
        1,
        static_cast<DWORD>(FASTFS_MANAGER_MAX_FRAME),
        static_cast<DWORD>(FASTFS_MANAGER_MAX_FRAME),
        0,
        &attributes);
    LocalFree(descriptor);
    if (pipe == INVALID_HANDLE_VALUE) {
        remember_error(&last_error_);
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(handles_mutex_);
        listen_pipe_ = pipe;
    }
    const bool connected = connect_overlapped(pipe, stop_event_);
    {
        std::lock_guard<std::mutex> lock(handles_mutex_);
        if (listen_pipe_ == pipe) listen_pipe_ = nullptr;
    }
    if (!connected) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return false;
    }
    *out_pipe = pipe;
    return true;
}

void ManagerHost::run()
{
    while (running_.load() && !stop_requested(stop_event_)) {
        HANDLE pipe = nullptr;
        if (!create_and_connect(&pipe)) break;
        {
            std::lock_guard<std::mutex> lock(handles_mutex_);
            client_pipe_ = pipe;
        }
        if (!instance_.pipe_peer_matches(pipe)) {
            last_error_.store(ERROR_ACCESS_DENIED);
        } else {
            process_client(pipe);
        }
        {
            std::lock_guard<std::mutex> lock(handles_mutex_);
            if (client_pipe_ == pipe) client_pipe_ = nullptr;
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    running_.store(false);
}

bool ManagerHost::process_client(HANDLE pipe)
{
    while (!stop_requested(stop_event_)) {
        fastfs_ipc_frame_header request{};
        if (!read_exact(pipe, stop_event_, &request, sizeof(request))) return false;

        fastfs_manager_reply reply;
        fastfs_manager_reply_init(&reply);
        reply.manager_state = state_.load();
        reply.manager_id = instance_.manager_id();
        const ManagerRegistrationLease registration = registration_snapshot();
        reply.registration_valid = registration.valid ? 1 : 0;
        reply.service_epoch = registration.service_epoch;
        reply.capabilities = capabilities_;
        fastfs_status_t status = FASTFS_STATUS_OK;

        if (request.magic != FASTFS_IPC_FRAME_MAGIC ||
            (request.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
            (request.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 ||
            request.header_size != sizeof(request) ||
            request.payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
            status = FASTFS_STATUS_PROTOCOL;
        }

        std::vector<uint8_t> payload;
        if (status == FASTFS_STATUS_OK) {
            try {
                payload.resize(static_cast<size_t>(request.payload_size));
            } catch (...) {
                status = FASTFS_STATUS_OUT_OF_MEMORY;
            }
            if (status == FASTFS_STATUS_OK && !payload.empty() &&
                !read_exact(pipe, stop_event_, payload.data(), payload.size())) {
                return false;
            }
            if (status == FASTFS_STATUS_OK &&
                !fastfs_ipc_frame_is_valid(
                    &request,
                    sizeof(request) + payload.size(),
                    FASTFS_MANAGER_MAX_PAYLOAD)) {
                status = FASTFS_STATUS_PROTOCOL;
            }
        }

        if (status == FASTFS_STATUS_OK &&
            request.message_type == FASTFS_MANAGER_MESSAGE_HELLO) {
            if (payload.size() != sizeof(fastfs_manager_hello)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_hello hello{};
                std::memcpy(&hello, payload.data(), sizeof(hello));
                if (!fastfs_manager_hello_is_valid(&hello)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else if (!fastfs_capabilities_satisfy(
                               capabilities_,
                               hello.required_capabilities,
                               nullptr)) {
                    status = FASTFS_STATUS_UNSUPPORTED;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT) {
            /*
             * FA06.05/09/15：OPEN 成功路径（自动根流程）。顺序固定为
             *   预留（准入时捕获 identity）→ 构造 definition → 入账（原始 OPEN payload）
             *   → 提交 Service。
             * - 预留必须早于 definition：否则 identity 只能退化为现采值，现采只描述
             *   "此刻的目录"，会掩盖预留之后发生的替换（CONTRACT-01 §3.1）。
             * - 入账必须早于提交：保证"accepted ⇒ 有可恢复 authority"（FA06.07 §4.2）。
             * - 原始 OPEN payload 作为 authority 保留，不重编码成 MOUNT 记录。
             */
            OpenMountRequest open_request;
            OpenMountReply reply;
            fastfs_manager_open_mount_reply_init(&reply.facts);
            reply.facts.manager_state = state_.load();
            if (!decode_open_mount_request(payload, &open_request)) {
                reply.facts.status = FASTFS_STATUS_PROTOCOL;
            } else {
                auto authority_decision =
                    ManagerMountRequestAuthorityDecision::NotCovered;
                try {
                    authority_decision = decide_mount_request_authority(
                        FASTFS_MANAGER_MESSAGE_OPEN_MOUNT,
                        open_request.key,
                        nullptr,
                        payload,
                        nullptr);
                } catch (...) {
                    authority_decision = ManagerMountRequestAuthorityDecision::Busy;
                }
                switch (authority_decision) {
                case ManagerMountRequestAuthorityDecision::AlreadyExists:
                    reply.facts.status = FASTFS_STATUS_ALREADY_EXISTS;
                    break;
                case ManagerMountRequestAuthorityDecision::Replay:
                    if (!replay_open_mount(open_request, payload, &reply)) {
                        reply.facts.status = FASTFS_STATUS_BUSY;
                    }
                    break;
                case ManagerMountRequestAuthorityDecision::Busy:
                    /*
                     * 占用已存在但恢复/Service proof 未完成：不能投影 READY，
                     * 也不能把不完整 replay 当成功接受。
                     */
                    reply.facts.status = FASTFS_STATUS_BUSY;
                    break;
                case ManagerMountRequestAuthorityDecision::NotCovered:
                default:
                    publish_open_mount(open_request, payload, &reply);
                    break;
                }
            }
            std::vector<uint8_t> reply_bytes;
            if (!encode_open_mount_reply(reply, &reply_bytes)) {
                return false;
            }
            if (!send_payload_reply(pipe, request, reply_bytes.data(), reply_bytes.size(),
                    reply.facts.status != FASTFS_STATUS_OK)) return false;
            continue;
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_GET_CAPABILITIES) {
            if (!payload.empty()) status = FASTFS_STATUS_INVALID_ARGUMENT;
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_LIST) {
            if (!payload.empty()) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                if (!send_mount_list_reply(pipe, request)) return false;
                continue;
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_STATUS) {
            if (payload.size() != sizeof(fastfs_manager_mount_control_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_mount_control_request control_request{};
                std::memcpy(&control_request, payload.data(), sizeof(control_request));
                if (!fastfs_manager_mount_control_request_is_valid(&control_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    if (!send_mount_status_reply(pipe, request, control_request)) {
                        return false;
                    }
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type ==
                       FASTFS_MANAGER_MESSAGE_OPERATION_STATUS) {
            if (payload.size() !=
                sizeof(fastfs_manager_operation_status_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_operation_status_request status_request{};
                std::memcpy(&status_request, payload.data(),
                            sizeof(status_request));
                if (!fastfs_manager_operation_status_request_is_valid(
                        &status_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    if (!send_operation_status_reply(pipe, request,
                                                     status_request)) {
                        return false;
                    }
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type ==
                       FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL) {
            if (payload.size() != sizeof(fastfs_manager_operation_cancel_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_operation_cancel_request cancel_request{};
                std::memcpy(&cancel_request, payload.data(), sizeof(cancel_request));
                if (!fastfs_manager_operation_cancel_request_is_valid(&cancel_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else if (!send_operation_cancel_reply(pipe, request, cancel_request)) {
                    return false;
                } else {
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_UNMOUNT) {
            if (payload.size() != sizeof(fastfs_manager_mount_control_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_mount_control_request control_request{};
                std::memcpy(&control_request, payload.data(), sizeof(control_request));
                if (!fastfs_manager_mount_control_request_is_valid(&control_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    if (!send_mount_unmount_reply(pipe, request, control_request)) {
                        return false;
                    }
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_MOUNT) {
            if (payload.empty()) {
                /* 保留 FA05-I00 的空 payload 兼容行为。 */
                status = FASTFS_STATUS_UNSUPPORTED;
            } else if (payload.size() < sizeof(fastfs_manager_mount_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_manager_mount_request mount_request{};
                std::memcpy(&mount_request,
                            payload.data(),
                            sizeof(mount_request));
                const bool schema_ok =
                    fastfs_manager_mount_request_is_valid(
                        &mount_request,
                        payload.size());
                const bool text_ok = schema_ok &&
                    validate_mount_utf8_span(
                        payload, mount_request.source, true) &&
                    validate_mount_utf8_span(
                        payload, mount_request.mount_point, true) &&
                    validate_mount_utf8_span(
                        payload, mount_request.upper_path, false);
                if (!schema_ok || !text_ok) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    fastfs_manager_mount_reply mount_reply;
                    if (!start_mount_worker(pipe,
                                             mount_request,
                                             payload,
                                             &mount_reply)) {
                        return false;
                    }
                    if (!send_payload_reply(pipe,
                                            request,
                                            &mount_reply,
                                            sizeof(mount_reply),
                                            mount_reply.status !=
                                                FASTFS_STATUS_OK)) {
                        return false;
                    }
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK &&
                   request.message_type == FASTFS_MANAGER_MESSAGE_RUN) {
            if (payload.size() < sizeof(fastfs_process_run_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_process_run_request run_request{};
                std::memcpy(&run_request,
                            payload.data(),
                            sizeof(run_request));
                const bool schema_ok =
                    fastfs_manager_run_request_is_valid(
                        &run_request,
                        payload.size());
                const bool text_ok = schema_ok &&
                    validate_mount_utf8_span(
                        payload, run_request.executable_path, true,
                        FASTFS_MANAGER_RUN_MAX_PATH_BYTES) &&
                    validate_mount_utf8_span(
                        payload, run_request.working_directory, false,
                        FASTFS_MANAGER_RUN_MAX_PATH_BYTES) &&
                    validate_mount_utf8_span(
                        payload, run_request.argument_blob, false,
                        FASTFS_MANAGER_RUN_MAX_ARGUMENT_BYTES);
                if (!schema_ok || !text_ok) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    if (!send_run_reply(pipe,
                                        request,
                                        run_request,
                                        payload)) {
                        return false;
                    }
                    continue;
                }
            }
        } else if (status == FASTFS_STATUS_OK) {
            /* FA05-I00 只冻结操作编号；没有 Worker/状态仓库时禁止伪造成功。 */
            status = FASTFS_STATUS_UNSUPPORTED;
        }
        reply.status = status;
        if (!send_reply(pipe, request, reply)) return false;
    }
    return false;
}

bool ManagerHost::send_reply(HANDLE pipe,
                             const fastfs_ipc_frame_header &request,
                             const fastfs_manager_reply &reply)
{
    return send_payload_reply(pipe,
                              request,
                              &reply,
                              sizeof(reply),
                              reply.status != FASTFS_STATUS_OK);
}

bool ManagerHost::send_payload_reply(HANDLE pipe,
                                     const fastfs_ipc_frame_header &request,
                                     const void *payload,
                                     size_t payload_size,
                                     bool error)
{
    if (payload == nullptr || payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
        return false;
    }
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (error) response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = payload_size;
    response.request_id = request.request_id;
    return write_exact(pipe, stop_event_, &response, sizeof(response)) &&
           write_exact(pipe, stop_event_, payload, payload_size);
}

bool ManagerHost::build_worker_run_payload(
    const fastfs_process_run_request &request,
    const std::vector<uint8_t> &public_payload,
    const fastfs_worker_status &status,
    std::vector<uint8_t> *worker_payload) const
{
    if (worker_payload == nullptr ||
        !fastfs_manager_run_request_is_valid(
            &request, public_payload.size()) ||
        !fastfs_worker_status_is_valid(&status) ||
        status.view_id_valid == 0 || status.generation_id_valid == 0 ||
        status.service_epoch == 0 ||
        fastfs_runtime_id_is_zero(&status.worker_id) ||
        fastfs_runtime_id_is_zero(&status.view_id) ||
        fastfs_runtime_id_is_zero(&status.generation_id) ||
        !fastfs_worker_descriptor_ref_is_valid(&status.descriptor)) {
        return false;
    }

    fastfs_worker_run_request worker_request;
    fastfs_worker_run_request_init(&worker_request);
    worker_request.request_key = request.request_key;
    worker_request.mount_id = request.mount_id;
    worker_request.worker_id = status.worker_id;
    worker_request.view_id = status.view_id;
    worker_request.generation_id = status.generation_id;
    worker_request.service_epoch = status.service_epoch;
    worker_request.exposure_mode = request.exposure_mode;
    worker_request.flags = request.flags;
    worker_request.required_capabilities = request.required_capabilities;

    size_t total = sizeof(worker_request);
    const auto layout_span = [&](const fastfs_wire_span &source,
                                 fastfs_wire_span *destination,
                                 uint64_t maximum) {
        if (destination == nullptr || source.size > maximum ||
            source.size > std::numeric_limits<size_t>::max() - total ||
            total + static_cast<size_t>(source.size) >
                FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES) {
            return false;
        }
        fastfs_wire_span_init(destination,
                              static_cast<uint64_t>(total),
                              source.size);
        total += static_cast<size_t>(source.size);
        return true;
    };
    if (!layout_span(request.executable_path,
                     &worker_request.executable_path,
                     FASTFS_WORKER_RUN_MAX_PATH_BYTES) ||
        !layout_span(request.working_directory,
                     &worker_request.working_directory,
                     FASTFS_WORKER_RUN_MAX_PATH_BYTES) ||
        !layout_span(request.argument_blob,
                     &worker_request.argument_blob,
                     FASTFS_WORKER_RUN_MAX_ARGUMENT_BYTES)) {
        return false;
    }

    try {
        worker_payload->assign(total, 0);
    } catch (...) {
        return false;
    }
    std::memcpy(worker_payload->data(),
                &worker_request,
                sizeof(worker_request));
    const auto copy_span = [&](const fastfs_wire_span &source,
                               const fastfs_wire_span &destination) {
        if (source.size == 0) return true;
        const uint8_t *bytes = fastfs_wire_span_data(
            public_payload.data(), public_payload.size(), &source);
        if (bytes == nullptr) return false;
        std::memcpy(worker_payload->data() + destination.offset,
                    bytes,
                    static_cast<size_t>(source.size));
        return true;
    };
    return copy_span(request.executable_path,
                     worker_request.executable_path) &&
           copy_span(request.working_directory,
                     worker_request.working_directory) &&
           copy_span(request.argument_blob,
                     worker_request.argument_blob) &&
           fastfs_worker_run_request_is_valid(
               reinterpret_cast<const fastfs_worker_run_request *>(
                   worker_payload->data()),
               worker_payload->size());
}

bool ManagerHost::send_run_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request_frame,
    const fastfs_process_run_request &request,
    const std::vector<uint8_t> &public_payload)
{
    fastfs_manager_run_reply reply;
    fastfs_manager_run_reply_init(&reply);
    reply.manager_state = state_.load();
    reply.request_key = request.request_key;
    reply.process_state = FASTFS_MANAGER_RUN_STATE_FAILED;
    const ManagerRegistrationLease registration = registration_snapshot();

    const auto set_failure = [&](fastfs_status_t status) {
        fastfs_manager_run_reply_init(&reply);
        reply.manager_state = state_.load();
        reply.request_key = request.request_key;
        reply.status = status;
        reply.process_state = FASTFS_MANAGER_RUN_STATE_FAILED;
    };
    const auto send_current = [&]() {
        return send_payload_reply(pipe,
                                  request_frame,
                                  &reply,
                                  sizeof(reply),
                                  reply.status != FASTFS_STATUS_OK);
    };

    /* PROCESS_PLAN 是 Manager→Worker forwarding 的硬门；能力位为 0 时
     * 在查找 registry 前结束，保持既有 typed UNSUPPORTED 行为。 */
    const fastfs_runtime_capabilities_t process_plan =
        FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    if (request.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        (FASTFS_MANAGER_CAPABILITIES & process_plan) == 0 ||
        !fastfs_capabilities_satisfy(
            FASTFS_MANAGER_CAPABILITIES,
            request.required_capabilities | process_plan,
            nullptr)) {
        set_failure(FASTFS_STATUS_UNSUPPORTED);
        return send_current();
    }
    if (!registration.valid) {
        set_failure(FASTFS_STATUS_BUSY);
        return send_current();
    }

    std::shared_ptr<MountRuntime> mount;
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &candidate : mount_workers_) {
            if (candidate &&
                fastfs_runtime_id_equal(&candidate->mount_id,
                                         &request.mount_id)) {
                mount = candidate;
                break;
            }
        }
    }
    if (mount == nullptr) {
        set_failure(FASTFS_STATUS_NOT_FOUND);
        return send_current();
    }

    fastfs_worker_status status_snapshot{};
    std::shared_ptr<WorkerControlOwner> owner;
    bool run_started = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->run_ledger.state() != ManagerRunLedgerState::Empty) {
            fastfs_manager_run_reply replay;
            const ManagerRunLedgerDecision decision = mount->run_ledger.admit(
                request.request_key, public_payload, &replay);
            if (decision.replay) {
                reply = replay;
                return send_current();
            }
            set_failure(decision.status);
            return send_current();
        }

        const fastfs_worker_status &status = mount->last_status;
        const bool descriptor_valid = status.view_id_valid != 0 &&
            status.generation_id_valid != 0 &&
            fastfs_worker_descriptor_ref_is_valid(&status.descriptor) &&
            !fastfs_worker_descriptor_ref_is_zero(&mount->descriptor) &&
            fastfs_worker_descriptor_ref_equal(&status.descriptor,
                                               &mount->descriptor) &&
            fastfs_runtime_id_equal(&request.view_id, &status.view_id) &&
            fastfs_runtime_id_equal(&request.generation_id,
                                    &status.generation_id);
        const bool identity_valid =
            mount->reply.mount_state == FASTFS_MOUNT_STATE_READY &&
            !mount->terminal && !mount->stopping &&
            mount->stop_phase == MountStopPhase::None &&
            !mount->reclaimed.load() && status.ready != 0 &&
            status.registration_valid != 0 &&
            status.state == FASTFS_WORKER_STATE_READY &&
            status.status == FASTFS_STATUS_OK &&
            fastfs_runtime_id_equal(&status.worker_id, &mount->worker_id) &&
            status.process_id == mount->worker_process_id &&
            status.process_creation_time == mount->worker_creation_time &&
            status.service_epoch == registration.service_epoch &&
            (mount->worker_supported_capabilities & process_plan) != 0 &&
            fastfs_capabilities_satisfy(
                mount->worker_supported_capabilities,
                request.required_capabilities,
                nullptr) &&
            descriptor_valid && mount->control_owner != nullptr &&
            claim_is_current(mount);
        if (!identity_valid) {
            set_failure(FASTFS_STATUS_ACCESS_DENIED);
            return send_current();
        }

        const ManagerRunLedgerDecision decision = mount->run_ledger.admit(
            request.request_key, public_payload, nullptr);
        if (!decision.start) {
            set_failure(decision.status);
            return send_current();
        }
        status_snapshot = status;
        owner = mount->control_owner;
        ++mount->run_in_flight;
        run_started = true;
    }

    const auto release_run = [&]() {
        if (!run_started) return;
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->run_in_flight != 0) --mount->run_in_flight;
        mount->run_cv.notify_all();
        run_started = false;
    };
    const auto complete_run = [&](fastfs_manager_run_reply value) {
        if (!fastfs_manager_run_reply_is_valid(&value) ||
            !fastfs_request_key_equal(&value.request_key,
                                      &request.request_key)) {
            set_failure(FASTFS_STATUS_PROTOCOL);
            value = reply;
        }
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            if (!mount->run_ledger.complete(value)) {
                set_failure(FASTFS_STATUS_PROTOCOL);
                value = reply;
            }
        }
        reply = value;
        release_run();
        return send_current();
    };

    std::vector<uint8_t> worker_payload;
    if (!build_worker_run_payload(request,
                                  public_payload,
                                  status_snapshot,
                                  &worker_payload)) {
        set_failure(FASTFS_STATUS_PROTOCOL);
        return complete_run(reply);
    }

    const ULONGLONG deadline = GetTickCount64() + k_manager_run_timeout_ms;
    bool worker_payload_bound = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        worker_payload_bound = mount->run_ledger.bind_worker_payload(
            worker_payload);
    }
    if (!worker_payload_bound) {
        set_failure(FASTFS_STATUS_PROTOCOL);
        return complete_run(reply);
    }
    fastfs_runtime_id private_request_id;
    if (!owner->submit_run_until(worker_payload,
                                 deadline,
                                 &private_request_id)) {
        set_failure(FASTFS_STATUS_IO);
        return complete_run(reply);
    }
    bool private_id_bound = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        private_id_bound = mount->run_ledger.bind_private_request_id(
            private_request_id);
    }
    if (!private_id_bound) {
        set_failure(FASTFS_STATUS_PROTOCOL);
        return complete_run(reply);
    }

    WorkerControlFrame worker_frame;
    if (!owner->wait_run_until(private_request_id, deadline, &worker_frame) ||
        worker_frame.header.message_type != FASTFS_WORKER_MESSAGE_RUN ||
        worker_frame.payload.size() != sizeof(fastfs_worker_run_reply)) {
        set_failure(FASTFS_STATUS_IO);
        return complete_run(reply);
    }

    fastfs_worker_run_reply worker_reply{};
    std::memcpy(&worker_reply,
                worker_frame.payload.data(),
                sizeof(worker_reply));
    const bool worker_identity_valid =
        fastfs_worker_run_reply_is_valid(&worker_reply) &&
        fastfs_request_key_equal(&worker_reply.request_key,
                                 &request.request_key) &&
        fastfs_runtime_id_equal(&worker_reply.mount_id,
                                &request.mount_id) &&
        fastfs_runtime_id_equal(&worker_reply.worker_id,
                                &status_snapshot.worker_id) &&
        fastfs_runtime_id_equal(&worker_reply.view_id,
                                &status_snapshot.view_id) &&
        fastfs_runtime_id_equal(&worker_reply.generation_id,
                                &status_snapshot.generation_id) &&
        worker_reply.service_epoch == status_snapshot.service_epoch;
    if (!worker_identity_valid) {
        set_failure(FASTFS_STATUS_PROTOCOL);
        return complete_run(reply);
    }
    reply.status = worker_reply.status;
    reply.manager_state = state_.load();
    reply.request_key = worker_reply.request_key;
    reply.process_state = worker_reply.process_state;
    reply.process_id = worker_reply.process_id;
    reply.exit_code = worker_reply.exit_code;
    reply.exit_code_valid = worker_reply.exit_code_valid;
    return complete_run(reply);
}

bool ManagerHost::send_mount_status_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_manager_mount_control_request &control_request)
{
    if (!refresh_mount_state(nullptr)) return false;
    fastfs_manager_mount_status_reply reply;
    fastfs_manager_mount_status_reply_init(&reply);
    reply.manager_state = state_.load();
    reply.request_key = control_request.request_key;
    reply.record.mount_id_valid = 1;
    reply.record.mount_id = control_request.mount_id;
    reply.record.mount_state = FASTFS_MOUNT_STATE_FAILED;
    reply.record.observation = FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED;
    reply.status = FASTFS_STATUS_NOT_FOUND;
    for (const auto &record : mount_records_) {
        if (!record.mount_id_valid ||
            !fastfs_runtime_id_equal(&record.mount_id,
                                     &control_request.mount_id)) continue;
        to_wire_record(record, &reply.record);
        reply.status = FASTFS_STATUS_OK;
        break;
    }

    if (reply.status == FASTFS_STATUS_NOT_FOUND) {
        std::shared_ptr<MountRuntime> local_mount;
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &candidate : mount_workers_) {
                if (candidate &&
                    fastfs_runtime_id_equal(&candidate->mount_id,
                                            &control_request.mount_id)) {
                    local_mount = candidate;
                    break;
                }
            }
        }
        if (local_mount) {
            std::lock_guard<std::mutex> lock(local_mount->state_mutex);
            reply.record.mount_id_valid = 1;
            reply.record.mount_id = local_mount->mount_id;
            reply.record.mount_state = local_mount->reply.mount_state;
            reply.record.observation =
                (local_mount->reply.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
                 local_mount->reply.mount_state == FASTFS_MOUNT_STATE_FAILED)
                ? FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL
                : FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING;
            reply.status = FASTFS_STATUS_OK;
        }
    }

    /*
     * Service-owned persistent mounts deliberately do not appear in the
     * Manager-owned session scan.  They still need a public mount-ID status
     * projection, otherwise a caller which has only the durable outbox
     * identity cannot distinguish an accepted operation from a missing one.
     * Keep this bridge read-only and require the authenticated Manager pipe
     * peer before forwarding the caller key to Service.
     */
    if (reply.status == FASTFS_STATUS_NOT_FOUND &&
        instance_.pipe_peer_matches(pipe)) {
        const ManagerRegistrationLease registration = registration_snapshot();
        if (!registration.valid) {
            reply.status = FASTFS_STATUS_NOT_FOUND;
        } else {
            BoundTemporaryOperationRecord bound;
            const bool is_bound =
                find_bound_temporary_operation(control_request.request_key, &bound) ||
                find_bound_temporary_operation_by_mount(control_request.mount_id, &bound);
            const fastfs_request_key expected_key =
                is_bound ? bound.ref.request_key : control_request.request_key;
            fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
            std::string service_error;
            fastfs_status_t reply_status = FASTFS_STATUS_INTERNAL;
            fastfs_request_key reply_key{};
            fastfs_mount_id reply_mount_id{};
            uint32_t reply_op_state = 0;
            bool queried = false;
            if (is_bound && fastfs_request_key_is_valid(&bound.ref.request_key)) {
                fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
                fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
                queried = query_bound_mount_operation_status_with_service(
                    service_pipe_name_, registration, bound.ref, 30000,
                    &bound_reply, &service_status, &service_error);
                reply_status = bound_reply.status;
                reply_key = bound_reply.request_key;
                reply_mount_id = bound_reply.mount_id;
                reply_op_state = bound_reply.operation_state;
            } else {
                fastfs_service_persistent_mount_operation_reply service_reply;
                fastfs_service_persistent_mount_operation_reply_init(&service_reply);
                queried = query_persistent_mount_operation_status_with_service(
                    service_pipe_name_, registration, control_request.request_key,
                    30000, &service_reply, &service_status, &service_error);
                reply_status = service_reply.status;
                reply_key = service_reply.request_key;
                reply_mount_id = service_reply.mount_id;
                reply_op_state = service_reply.operation_state;
            }
            bool valid_state = false;
            const uint32_t mapped_state = map_service_operation_state_to_mount_state(
                reply_op_state, &valid_state);
            if (!queried || service_status != FASTFS_STATUS_OK ||
                reply_status != FASTFS_STATUS_OK) {
                reply.status = service_status != FASTFS_STATUS_OK
                    ? service_status : reply_status;
            } else if (!fastfs_request_key_equal(
                           &reply_key,
                           &expected_key) ||
                       !fastfs_runtime_id_equal(
                           &reply_mount_id,
                           &control_request.mount_id) ||
                       fastfs_runtime_id_is_zero(&reply_mount_id) ||
                       !valid_state) {
                reply.status = FASTFS_STATUS_PROTOCOL;
            } else {
                reply.record.mount_state = mapped_state;
                reply.record.mount_id_valid = 1;
                reply.record.mount_id = control_request.mount_id;
                reply.record.observation =
                    FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED;
                reply.request_key = control_request.request_key;
                reply.status = FASTFS_STATUS_OK;
            }
        }
    } else if (reply.status == FASTFS_STATUS_NOT_FOUND &&
               !instance_.pipe_peer_matches(pipe)) {
        reply.status = FASTFS_STATUS_ACCESS_DENIED;
    }
    return send_payload_reply(pipe,
                              request,
                              &reply,
                              sizeof(reply),
                              reply.status != FASTFS_STATUS_OK);
}

bool ManagerHost::send_operation_status_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_manager_operation_status_request &status_request)
{
    fastfs_manager_operation_status_reply reply;
    fastfs_manager_operation_status_reply_init(&reply);
    reply.manager_state = state_.load();

    /* The public pipe is per user/session. Recheck the OS-authenticated peer
     * before bridging its request key into the Service-SID control plane. */
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!instance_.pipe_peer_matches(pipe)) {
        reply.status = FASTFS_STATUS_ACCESS_DENIED;
    } else if (!registration.valid) {
        reply.status = FASTFS_STATUS_NOT_FOUND;
    } else {
        fastfs_request_key effective_status_key = status_request.request_key;
        bool is_aliased_open = false;
        {
            std::lock_guard<std::mutex> lock(metadata_mutex_);
            for (const auto &alias : open_key_aliases_) {
                if (fastfs_request_key_equal(&alias.alias_key,
                                             &status_request.request_key)) {
                    effective_status_key = alias.target_key;
                    is_aliased_open = true;
                    break;
                }
            }
        }
        std::shared_ptr<MountRuntime> local_mount;
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &candidate : mount_workers_) {
                if (candidate &&
                    (candidate->temporary_session || candidate->user_persistent) &&
                    fastfs_request_key_equal(&candidate->request_key,
                                             &effective_status_key)) {
                    local_mount = candidate;
                    break;
                }
            }
        }
        if (local_mount) {
            uint32_t local_state = FASTFS_MOUNT_STATE_FAILED;
            {
                std::lock_guard<std::mutex> lock(local_mount->state_mutex);
                local_state = local_mount->reply.mount_state;
            }
            reply.status = FASTFS_STATUS_OK;
            reply.operation_state = map_mount_state_to_operation_state(local_state);
            reply.terminal_state = map_mount_state_to_terminal_state(local_state);
            reply.journal_revision = 1;
            reply.target_revision = 1;
            reply.request_key = status_request.request_key;
            reply.mount_id = local_mount->mount_id;
            reply.record_service_epoch = registration.service_epoch;
            reply.current_service_epoch = registration.service_epoch;
            reply.registration_epoch =
                local_state == FASTFS_MOUNT_STATE_READY ? registration.service_epoch : 0;
            const bool is_terminal =
                local_state == FASTFS_MOUNT_STATE_STOPPED ||
                local_state == FASTFS_MOUNT_STATE_FAILED;
            reply.owner_released = is_terminal ? 1u : 0u;
            reply.claim_released = is_terminal ? 1u : 0u;
            return send_payload_reply(pipe, request, &reply, sizeof(reply), false);
        }
        BoundTemporaryOperationRecord bound;
        const bool is_bound = find_bound_temporary_operation(effective_status_key, &bound);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        fastfs_status_t reply_status = FASTFS_STATUS_INTERNAL;
        uint32_t op_state = 0;
        uint64_t journal_rev = 0;
        uint64_t target_rev = 0;
        fastfs_request_key reply_key{};
        fastfs_mount_id reply_mount_id{};
        bool queried = false;
        if (is_bound) {
            fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
            fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
            queried = query_bound_mount_operation_status_with_service(
                service_pipe_name_, registration, bound.ref, 30000,
                &bound_reply, &service_status, &service_error);
            reply_status = bound_reply.status;
            op_state = bound_reply.operation_state;
            journal_rev = bound_reply.journal_revision;
            target_rev = bound_reply.target_revision;
            reply_key = bound_reply.request_key;
            reply_mount_id = bound_reply.mount_id;
        } else {
            fastfs_service_persistent_mount_operation_reply service_reply;
            fastfs_service_persistent_mount_operation_reply_init(&service_reply);
            queried = query_persistent_mount_operation_status_with_service(
                service_pipe_name_, registration, effective_status_key,
                30000, &service_reply, &service_status, &service_error);
            reply_status = service_reply.status;
            op_state = service_reply.operation_state;
            journal_rev = service_reply.journal_revision;
            target_rev = service_reply.target_revision;
            reply_key = service_reply.request_key;
            reply_mount_id = service_reply.mount_id;
        }
        if (!queried || service_status != FASTFS_STATUS_OK ||
            reply_status != FASTFS_STATUS_OK) {
            reply.status = service_status != FASTFS_STATUS_OK
                ? service_status : reply_status;
        } else if (!fastfs_request_key_equal(&reply_key,
                                            &effective_status_key) ||
                   !fastfs_runtime_id_is_valid(&reply_mount_id) ||
                   fastfs_runtime_id_is_zero(&reply_mount_id) ||
                   op_state < FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED ||
                   op_state > FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED) {
            reply.status = FASTFS_STATUS_PROTOCOL;
        } else {
            reply.status = FASTFS_STATUS_OK;
            reply.operation_state = op_state;
            reply.journal_revision = journal_rev;
            reply.target_revision = target_rev;
            reply.request_key = is_aliased_open ? status_request.request_key : reply_key;
            reply.mount_id = reply_mount_id;
            if (op_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY) {
                update_mount_metadata_state(reply_mount_id, FASTFS_MOUNT_STATE_READY);
                write_active_mounts_snapshot(nullptr);
            }
            fastfs_service_persistent_mount_operation_terminal_reply terminal_reply;
            fastfs_service_persistent_mount_operation_terminal_reply_init(
                &terminal_reply);
            fastfs_status_t terminal_status = FASTFS_STATUS_UNSUPPORTED;
            std::string terminal_error;
            bool terminal_ok = false;
            if (is_bound) {
                fastfs_service_bound_mount_operation_terminal_reply bound_terminal;
                fastfs_service_bound_mount_operation_terminal_reply_init(&bound_terminal);
                terminal_ok = query_bound_mount_operation_terminal_with_service(
                    service_pipe_name_, registration, bound.ref, 30000,
                    &bound_terminal, &terminal_status, &terminal_error);
                if (terminal_ok && bound_terminal.status == FASTFS_STATUS_OK) {
                    convert_bound_terminal_reply(bound_terminal, &terminal_reply);
                }
            } else {
                terminal_ok = query_persistent_mount_operation_terminal_with_service(
                    service_pipe_name_, registration, effective_status_key,
                    30000, &terminal_reply, &terminal_status, &terminal_error);
            }
            if (terminal_ok && terminal_reply.status == FASTFS_STATUS_OK) {
                reply.terminal_state = terminal_reply.terminal_state;
                reply.operation_phase = terminal_reply.operation_phase;
                reply.worker_observation = terminal_reply.worker_observation;
                reply.owner_disposition = terminal_reply.owner_disposition;
                reply.owner_released = terminal_reply.owner_released;
                reply.claim_released = terminal_reply.claim_released;
                reply.record_service_epoch = terminal_reply.record_service_epoch;
                reply.current_service_epoch = terminal_reply.current_service_epoch;
                reply.registration_epoch = terminal_reply.registration_epoch;
                reply.owner_fence_service_epoch =
                    terminal_reply.owner_fence_service_epoch;
            }
            if (reply.status == FASTFS_STATUS_OK) {
                std::string retire_reason;
                try_retire_mount_request_if_terminal(effective_status_key,
                    &terminal_reply, journal_rev, &retire_reason);
                if (op_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED ||
                    op_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED ||
                    op_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED) {
                    remove_mount_metadata(reply_mount_id);
                    write_active_mounts_snapshot(nullptr);
                }
            }
        }
    }

    /* All error replies retain the initializer's zero operation fields. */
    return send_payload_reply(pipe,
                              request,
                              &reply,
                              sizeof(reply),
                              reply.status != FASTFS_STATUS_OK);
}

bool ManagerHost::send_operation_cancel_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_manager_operation_cancel_request &cancel_request)
{
    fastfs_manager_operation_status_reply reply;
    fastfs_manager_operation_status_reply_init(&reply);
    reply.manager_state = state_.load();
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!instance_.pipe_peer_matches(pipe)) {
        reply.status = FASTFS_STATUS_ACCESS_DENIED;
    } else if (!registration.valid) {
        reply.status = FASTFS_STATUS_NOT_FOUND;
    } else {
        std::shared_ptr<MountRuntime> local_mount;
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &candidate : mount_workers_) {
                if (candidate &&
                    (candidate->temporary_session || candidate->user_persistent) &&
                    fastfs_request_key_equal(&candidate->request_key,
                                             &cancel_request.request_key)) {
                    local_mount = candidate;
                    break;
                }
            }
        }
        if (local_mount) {
            (void)submit_mount_stop(local_mount,
                                    MountStopReason::ExplicitUnmount,
                                    false,
                                    true);
            reply.status = FASTFS_STATUS_OK;
            reply.operation_state = FASTFS_MANAGER_OPERATION_CANCELLED;
            reply.journal_revision = 1;
            reply.target_revision = 1;
            reply.request_key = cancel_request.request_key;
            reply.mount_id = local_mount->mount_id;
            return send_payload_reply(pipe, request, &reply, sizeof(reply), false);
        }
        BoundTemporaryOperationRecord bound;
        const bool is_bound = find_bound_temporary_operation(cancel_request.request_key, &bound);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        fastfs_status_t reply_status = FASTFS_STATUS_INTERNAL;
        uint32_t op_state = 0;
        uint64_t journal_rev = 0;
        uint64_t target_rev = 0;
        fastfs_request_key reply_key{};
        fastfs_mount_id reply_mount_id{};
        bool cancelled = false;
        if (is_bound) {
            fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
            fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
            cancelled = cancel_bound_mount_operation_with_service(
                service_pipe_name_, registration, bound.ref, 30000,
                &bound_reply, &service_status, &service_error);
            reply_status = bound_reply.status;
            op_state = bound_reply.operation_state;
            journal_rev = bound_reply.journal_revision;
            target_rev = bound_reply.target_revision;
            reply_key = bound_reply.request_key;
            reply_mount_id = bound_reply.mount_id;
        } else {
            fastfs_service_persistent_mount_operation_reply service_reply;
            fastfs_service_persistent_mount_operation_reply_init(&service_reply);
            cancelled = cancel_persistent_mount_operation_with_service(
                service_pipe_name_, registration, cancel_request.request_key,
                30000, &service_reply, &service_status, &service_error);
            reply_status = service_reply.status;
            op_state = service_reply.operation_state;
            journal_rev = service_reply.journal_revision;
            target_rev = service_reply.target_revision;
            reply_key = service_reply.request_key;
            reply_mount_id = service_reply.mount_id;
        }
        if (!cancelled || service_status != FASTFS_STATUS_OK ||
            reply_status != FASTFS_STATUS_OK) {
            reply.status = service_status != FASTFS_STATUS_OK
                ? service_status : reply_status;
        } else if (op_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED ||
                   !fastfs_request_key_equal(&reply_key, &cancel_request.request_key) ||
                   !fastfs_runtime_id_is_valid(&reply_mount_id) ||
                   fastfs_runtime_id_is_zero(&reply_mount_id) ||
                   journal_rev == 0 || target_rev == 0) {
            reply.status = FASTFS_STATUS_PROTOCOL;
        } else {
            reply.status = FASTFS_STATUS_OK;
            reply.operation_state = FASTFS_MANAGER_OPERATION_CANCELLED;
            reply.journal_revision = journal_rev;
            reply.target_revision = target_rev;
            reply.request_key = reply_key;
            reply.mount_id = reply_mount_id;
        }
    }
    if (reply.status != FASTFS_STATUS_OK) {
        reply.operation_state = 0;
        reply.journal_revision = 0;
        reply.target_revision = 0;
        fastfs_runtime_id_init(&reply.request_key.client_id);
        fastfs_runtime_id_init(&reply.request_key.request_id);
        fastfs_runtime_id_init(&reply.mount_id);
    }
    return send_payload_reply(pipe, request, &reply, sizeof(reply),
                              reply.status != FASTFS_STATUS_OK);
}

bool ManagerHost::send_mount_unmount_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_manager_mount_control_request &control_request)
{
    fastfs_manager_mount_reply reply;
    fastfs_manager_mount_reply_init(&reply);
    reply.manager_state = state_.load();
    reply.request_key = control_request.request_key;
    reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
    const ManagerRegistrationLease registration = registration_snapshot();

    std::shared_ptr<MountRuntime> mount;
    bool matched_by_mount_id = false;
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &candidate : mount_workers_) {
            if (candidate &&
                fastfs_request_key_equal(&candidate->request_key,
                                         &control_request.request_key)) {
                mount = candidate;
                break;
            }
        }
        if (!mount && !fastfs_runtime_id_is_zero(&control_request.mount_id)) {
            for (const auto &candidate : mount_workers_) {
                if (candidate &&
                    fastfs_runtime_id_equal(&candidate->mount_id,
                                            &control_request.mount_id)) {
                    mount = candidate;
                    matched_by_mount_id = true;
                    break;
                }
            }
        }
    }
    if (!mount) {
        /* The durable persistent operation is owned by Service, not by this
         * Manager's Worker registry.  Forward UNMOUNT as operation-key REMOVE
         * only after rechecking the OS-authenticated public-pipe peer. */
        uint64_t remove_revision = 0;
        fastfs_request_key effective_key = control_request.request_key;
        if (!instance_.pipe_peer_matches(pipe)) {
            reply.status = FASTFS_STATUS_ACCESS_DENIED;
        } else if (!registration.valid) {
            reply.status = FASTFS_STATUS_NOT_FOUND;
        } else {
            BoundTemporaryOperationRecord bound;
            const bool is_bound =
                find_bound_temporary_operation(control_request.request_key, &bound) ||
                find_bound_temporary_operation_by_mount(control_request.mount_id, &bound);
            if (is_bound && fastfs_request_key_is_valid(&bound.ref.request_key)) {
                effective_key = bound.ref.request_key;
            }
            fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
            std::string service_error;
            fastfs_status_t reply_status = FASTFS_STATUS_INTERNAL;
            uint32_t op_state = 0;
            fastfs_request_key reply_key{};
            fastfs_mount_id reply_mount_id{};
            bool removed = false;
            if (is_bound && fastfs_request_key_is_valid(&bound.ref.request_key)) {
                fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
                fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
                removed = remove_bound_mount_operation_with_service(
                    service_pipe_name_, registration, bound.ref, 30000,
                    &bound_reply, &service_status, &service_error);
                if (removed && service_status == FASTFS_STATUS_OK &&
                    bound_reply.status == FASTFS_STATUS_OK &&
                    bound_reply.operation_state ==
                        FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING) {
                    // 短时间等待 Service 侧 Worker 停稳，确保即时触发终态退役与载体叶目录清理。
                    const ULONGLONG drain_deadline = GetTickCount64() + 5000;
                    while (bound_reply.operation_state ==
                               FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING &&
                           GetTickCount64() < drain_deadline) {
                        Sleep(25);
                        fastfs_service_bound_mount_operation_lifecycle_reply poll_reply;
                        fastfs_service_bound_mount_operation_lifecycle_reply_init(&poll_reply);
                        fastfs_status_t poll_status = FASTFS_STATUS_INTERNAL;
                        std::string poll_error;
                        const ULONGLONG now = GetTickCount64();
                        const uint32_t rem_ms = now < drain_deadline
                            ? static_cast<uint32_t>(drain_deadline - now) : 1u;
                        if (!remove_bound_mount_operation_with_service(
                                service_pipe_name_, registration, bound.ref, rem_ms,
                                &poll_reply, &poll_status, &poll_error) ||
                            poll_status != FASTFS_STATUS_OK ||
                            poll_reply.status != FASTFS_STATUS_OK) {
                            break;
                        }
                        bound_reply = poll_reply;
                    }
                }
                remove_revision = bound_reply.journal_revision;
                reply_status = bound_reply.status;
                op_state = bound_reply.operation_state;
                reply_key = bound_reply.request_key;
                reply_mount_id = bound_reply.mount_id;
            } else {
                fastfs_service_persistent_mount_operation_reply service_reply;
                fastfs_service_persistent_mount_operation_reply_init(&service_reply);
                removed = remove_persistent_mount_operation_with_service(
                    service_pipe_name_, registration,
                    control_request.request_key, 30000, &service_reply,
                    &service_status, &service_error);
                remove_revision = service_reply.journal_revision;
                reply_status = service_reply.status;
                op_state = service_reply.operation_state;
                reply_key = service_reply.request_key;
                reply_mount_id = service_reply.mount_id;
            }
            bool valid_state = false;
            const uint32_t mapped_state = map_service_operation_state_to_mount_state(
                op_state, &valid_state);
            if (!removed || service_status != FASTFS_STATUS_OK ||
                reply_status != FASTFS_STATUS_OK) {
                reply.status = service_status != FASTFS_STATUS_OK
                    ? service_status : reply_status;
            } else if (!fastfs_request_key_equal(
                           &reply_key,
                           &effective_key) ||
                       !fastfs_runtime_id_equal(
                           &reply_mount_id,
                           &control_request.mount_id) ||
                       fastfs_runtime_id_is_zero(&reply_mount_id) ||
                       !valid_state) {
                reply.status = FASTFS_STATUS_PROTOCOL;
            } else {
                reply.mount_id = reply_mount_id;
                reply.mount_state = mapped_state == FASTFS_MOUNT_STATE_READY ||
                                    mapped_state == FASTFS_MOUNT_STATE_STARTING
                    ? FASTFS_MOUNT_STATE_DRAINING : mapped_state;
            }
        }
        if (reply.status == FASTFS_STATUS_OK && reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) {
            service_temporary_operations_.erase(std::remove_if(
                service_temporary_operations_.begin(), service_temporary_operations_.end(),
                [&effective_key](const auto &key) {
                    return fastfs_request_key_equal(&key, &effective_key);
                }), service_temporary_operations_.end());
        }
        /*
         * FA06.16：REMOVE 之后做一次终态判定。REMOVING 阶段投影还不是 REMOVED，此时
         * 保留占用；等 durable REMOVED 且证据齐全后由状态轮询或下一次 REMOVE 退役。
         */
        if (reply.status == FASTFS_STATUS_OK) {
            std::string retire_reason;
            try_retire_mount_request_if_terminal(effective_key, nullptr,
                remove_revision, &retire_reason);
            if (reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) {
                remove_mount_metadata(reply.mount_id);
            } else {
                update_mount_metadata_state(reply.mount_id, reply.mount_state);
            }
            write_active_mounts_snapshot(nullptr);
            flush_pending_retired_leaf_cleanups(true);
        }
        return send_payload_reply(pipe,
                                  request,
                                  &reply,
                                  sizeof(reply),
                                  reply.status != FASTFS_STATUS_OK);
    }

    bool accept = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        reply = mount->reply;
        reply.manager_state = state_.load();
        if (!fastfs_runtime_id_equal(&mount->mount_id,
                                     &control_request.mount_id)) {
            reply.status = FASTFS_STATUS_ALREADY_EXISTS;
        } else if (mount->reply.mount_state == FASTFS_MOUNT_STATE_CREATED ||
                   mount->reply.mount_state == FASTFS_MOUNT_STATE_STARTING) {
            reply.status = FASTFS_STATUS_BUSY;
        } else if (mount->reply.mount_state == FASTFS_MOUNT_STATE_READY) {
            if (mount->stop_phase != MountStopPhase::None) {
                reply.status = FASTFS_STATUS_BUSY;
            } else if (!claim_is_current(mount)) {
                reply.status = FASTFS_STATUS_ACCESS_DENIED;
            } else {
                accept = true;
            }
        } else if (mount->reply.mount_state == FASTFS_MOUNT_STATE_DRAINING) {
            if (!mount->unmount_accepted) reply.status = FASTFS_STATUS_BUSY;
        } else if (mount->reply.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
                   mount->reply.mount_state == FASTFS_MOUNT_STATE_FAILED) {
            if (!mount->unmount_accepted) {
                fastfs_manager_mount_reply_init(&reply);
                reply.manager_state = state_.load();
                reply.request_key = control_request.request_key;
                reply.status = FASTFS_STATUS_NOT_FOUND;
                reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
            }
        }
    }

    if (accept) {
        if (mount->user_persistent) {
            remove_user_persistent_mount(mount->mount_id);
        }
        if (!submit_mount_stop(mount,
                                MountStopReason::ExplicitUnmount,
                                false,
                                true)) {
            reply = snapshot_mount_reply(mount);
            reply.manager_state = state_.load();
            reply.status = FASTFS_STATUS_OUT_OF_MEMORY;
            reply.mount_state = FASTFS_MOUNT_STATE_READY;
        } else {
            reply = snapshot_mount_reply(mount);
            reply.manager_state = state_.load();
            update_mount_metadata_state(mount->mount_id, reply.mount_state);
            write_active_mounts_snapshot(nullptr);
        }
    }
    if (matched_by_mount_id) {
        reply.request_key = control_request.request_key;
    }
    return send_payload_reply(pipe,
                              request,
                              &reply,
                              sizeof(reply),
                              reply.status != FASTFS_STATUS_OK);
}

bool ManagerHost::send_mount_list_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request)
{
    flush_pending_retired_leaf_cleanups(true);
    fastfs_manager_mount_list_reply header;
    fastfs_manager_mount_list_reply_init(&header);
    header.manager_state = state_.load();
    std::vector<fastfs_manager_mount_record> records;
    const ULONGLONG deadline = GetTickCount64() + 3000;
    const auto collect = [&]() -> fastfs_status_t {
        if (!instance_.pipe_peer_matches(pipe)) return FASTFS_STATUS_ACCESS_DENIED;
        if (!refresh_mount_state(nullptr)) return FASTFS_STATUS_IO;
        if (mount_records_.size() > FASTFS_MANAGER_MAX_MOUNTS) return FASTFS_STATUS_BUSY;
        for (const auto &local : mount_records_) {
            fastfs_manager_mount_record record;
            to_wire_record(local, &record);
            records.push_back(record);
        }
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &candidate : mount_workers_) {
                if (!candidate) continue;
                uint32_t local_state = FASTFS_MOUNT_STATE_FAILED;
                bool is_terminal = true;
                {
                    std::lock_guard<std::mutex> state_lock(candidate->state_mutex);
                    local_state = candidate->reply.mount_state;
                    is_terminal = candidate->terminal ||
                                  local_state == FASTFS_MOUNT_STATE_STOPPED ||
                                  local_state == FASTFS_MOUNT_STATE_FAILED;
                }
                if (is_terminal) continue;
                const bool already_listed = std::any_of(
                    records.begin(), records.end(),
                    [&candidate](const auto &item) {
                        return item.mount_id_valid &&
                               fastfs_runtime_id_equal(&item.mount_id,
                                                       &candidate->mount_id);
                    });
                if (already_listed) continue;
                if (records.size() >= FASTFS_MANAGER_MAX_MOUNTS) {
                    return FASTFS_STATUS_BUSY;
                }
                fastfs_manager_mount_record record;
                fastfs_manager_mount_record_init(&record);
                record.mount_id_valid = 1;
                record.mount_id = candidate->mount_id;
                record.mount_state = local_state;
                record.observation = FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING;
                records.push_back(record);
            }
        }
        std::vector<CallerMountControl> controls;
        if (!scan_manager_mount_controls(runtime_paths_, instance_.identity(), &controls, nullptr))
            return FASTFS_STATUS_INVALID_DATA;
        std::vector<BoundTemporaryOperationRecord> bound_snapshot;
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            bound_snapshot = bound_temporary_operations_;
        }
        const auto registration = registration_snapshot();
        if ((!controls.empty() || !bound_snapshot.empty()) && !registration.valid) {
            return FASTFS_STATUS_BUSY;
        }
        for (const auto &bound : bound_snapshot) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) return FASTFS_STATUS_BUSY;
            fastfs_service_bound_mount_operation_lifecycle_reply bound_reply;
            fastfs_service_bound_mount_operation_lifecycle_reply_init(&bound_reply);
            fastfs_status_t status = FASTFS_STATUS_INTERNAL;
            const bool queried = query_bound_mount_operation_status_with_service(
                service_pipe_name_, registration, bound.ref,
                static_cast<uint32_t>(std::min<ULONGLONG>(deadline - now, 1000)),
                &bound_reply, &status, nullptr);
            if (status == FASTFS_STATUS_NOT_FOUND &&
                bound_reply.status == FASTFS_STATUS_NOT_FOUND) continue;
            if (!queried || status != FASTFS_STATUS_OK || bound_reply.status != FASTFS_STATUS_OK)
                return status != FASTFS_STATUS_OK ? status :
                    bound_reply.status != FASTFS_STATUS_OK ? bound_reply.status : FASTFS_STATUS_IO;
            bool valid_state = false;
            const uint32_t mapped_state = map_service_operation_state_to_mount_state(
                bound_reply.operation_state, &valid_state);
            if (!valid_state) return FASTFS_STATUS_PROTOCOL;
            fastfs_manager_mount_record record;
            fastfs_manager_mount_record_init(&record);
            record.mount_id_valid = 1;
            record.mount_id = bound.ref.mount_id;
            record.mount_state = mapped_state;
            const auto previous = std::find_if(records.begin(), records.end(),
                [&bound](const auto &item) { return item.mount_id_valid &&
                    fastfs_runtime_id_equal(&item.mount_id, &bound.ref.mount_id); });
            if (previous != records.end()) *previous = record;
            else {
                if (records.size() >= FASTFS_MANAGER_MAX_MOUNTS) return FASTFS_STATUS_BUSY;
                records.push_back(record);
            }
        }
        for (const auto &control : controls) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) return FASTFS_STATUS_BUSY;
            fastfs_service_persistent_mount_operation_reply operation;
            fastfs_service_persistent_mount_operation_reply_init(&operation);
            fastfs_status_t status = FASTFS_STATUS_INTERNAL;
            const bool queried = query_persistent_mount_operation_status_with_service(
                service_pipe_name_, registration, control.request_key,
                static_cast<uint32_t>(std::min<ULONGLONG>(deadline - now, 1000)),
                &operation, &status, nullptr);
            // caller 可以在 SUBMIT 前持久化 intent；未受理不能冒充 Service mount。
            if (status == FASTFS_STATUS_NOT_FOUND &&
                operation.status == FASTFS_STATUS_NOT_FOUND) continue;
            if (!queried || status != FASTFS_STATUS_OK || operation.status != FASTFS_STATUS_OK)
                return status != FASTFS_STATUS_OK ? status :
                    operation.status != FASTFS_STATUS_OK ? operation.status : FASTFS_STATUS_IO;
            if (!fastfs_request_key_equal(&operation.request_key, &control.request_key) ||
                !fastfs_runtime_id_equal(&operation.mount_id, &control.mount_id))
                return FASTFS_STATUS_PROTOCOL;
            fastfs_manager_mount_record record;
            fastfs_manager_mount_record_init(&record);
            record.mount_id_valid = 1;
            record.mount_id = control.mount_id;
            switch (operation.operation_state) {
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING:
                record.mount_state = FASTFS_MOUNT_STATE_STARTING; break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY:
                record.mount_state = FASTFS_MOUNT_STATE_READY; break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING:
                record.mount_state = FASTFS_MOUNT_STATE_DRAINING; break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED:
                record.mount_state = FASTFS_MOUNT_STATE_STOPPED; break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED:
                record.mount_state = FASTFS_MOUNT_STATE_FAILED; break;
            default: return FASTFS_STATUS_PROTOCOL;
            }
            const auto previous = std::find_if(records.begin(), records.end(),
                [&control](const auto &item) { return item.mount_id_valid &&
                    fastfs_runtime_id_equal(&item.mount_id, &control.mount_id); });
            if (previous != records.end()) *previous = record;
            else {
                if (records.size() >= FASTFS_MANAGER_MAX_MOUNTS) return FASTFS_STATUS_BUSY;
                records.push_back(record);
            }
        }
        return FASTFS_STATUS_OK;
    };
    try { header.status = collect(); }
    catch (const std::bad_alloc &) { header.status = FASTFS_STATUS_OUT_OF_MEMORY; }
    catch (...) { header.status = FASTFS_STATUS_INTERNAL; }
    // 错误回复不带部分记录，客户端不会把它当作完整成功列表。
    if (header.status != FASTFS_STATUS_OK) records.clear();
    else write_active_mounts_snapshot(&records);
    header.record_count = static_cast<uint32_t>(records.size());
    std::vector<uint8_t> payload(sizeof(header) +
                                 records.size() *
                                     sizeof(fastfs_manager_mount_record));
    std::memcpy(payload.data(), &header, sizeof(header));
    if (!records.empty()) std::memcpy(payload.data() + sizeof(header), records.data(),
                                    records.size() * sizeof(records[0]));
    return send_payload_reply(pipe,
                              request,
                              payload.data(),
                              payload.size(),
                              header.status != FASTFS_STATUS_OK);
}

bool ManagerHost::start_mount_worker(
    HANDLE requester_pipe,
    const fastfs_manager_mount_request &request,
    const std::vector<uint8_t> &payload,
    fastfs_manager_mount_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_manager_mount_reply_init(reply);
    reply->manager_state = state_.load();
    reply->request_key = request.request_key;
    reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
    /*
     * FA06.09：显式 MOUNT 与 OPEN 共用同一份恢复/发布 authority。冲突与
     * identity 不确定必须在任何 plan/pipe/Worker/Service 副作用之前 fail
     * closed；replay 与无覆盖沿用既有 dispatch。该判定只读，不发布新记录、
     * 不创建目录，也不把 Reserved 当成 READY 或受理。
     */
    try {
        std::wstring mount_point_text;
        bool has_mount_point = mount_text_from_span(payload, request.mount_point, &mount_point_text);
        if (has_mount_point) {
            std::wstring normalized;
            has_mount_point = normalize_manager_mount_path(mount_point_text, &normalized);
            mount_point_text = std::move(normalized);
        }
        const auto authority_decision = decide_mount_request_authority(
            FASTFS_MANAGER_MESSAGE_MOUNT,
            request.request_key,
            has_mount_point ? &mount_point_text : nullptr,
            payload,
            nullptr);
        if (authority_decision == ManagerMountRequestAuthorityDecision::AlreadyExists) {
            reply->status = FASTFS_STATUS_ALREADY_EXISTS;
            return true;
        }
        if (authority_decision == ManagerMountRequestAuthorityDecision::Busy) {
            /* 临时诊断（dev 固定实例排查）：authority 判 BUSY 时把 request key 与
             * 挂载点打印出来，区分"挂载点租约重校验失败"与"容量/注册"两类原因。 */
            std::fprintf(stderr,
                         "fastfs-manager: MOUNT authority=BUSY mount_point=%ls\n",
                         has_mount_point ? mount_point_text.c_str() : L"(none)");
            reply->status = FASTFS_STATUS_BUSY;
            return true;
        }
    } catch (const std::bad_alloc &) {
        reply->status = FASTFS_STATUS_BUSY;
        return true;
    } catch (...) {
        reply->status = FASTFS_STATUS_BUSY;
        return true;
    }
    const ManagerRegistrationLease registration = registration_snapshot();

    if (!registration.valid) {
        reply->status = FASTFS_STATUS_BUSY;
        return true;
    }
    if (!fastfs_capabilities_satisfy(
            capabilities_,
            request.required_capabilities,
            nullptr)) {
        reply->status = FASTFS_STATUS_UNSUPPORTED;
        return true;
    }
    /*
     * 幂等轮询优先：client 的 wait_until_ready 会携带同一 request_key 周期性重发
     * MOUNT。若该 request_key 已由 Manager 本地 Worker（含 user-session 临时/持久
     * 挂载）接管，必须在重新探测目录属性/重路由到 Service 之前直接返回当前快照——
     * 否则 WinFsp/ProjFS 挂载一旦就绪就会把挂载点变成 reparse point，导致第二次轮询
     * 误判路径权限或触发本地 reparse 校验拒绝 (status=5)。
     */
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &existing : mount_workers_) {
            if (!existing ||
                !fastfs_request_key_equal(&existing->request_key,
                                          &request.request_key)) {
                continue;
            }
            if (existing->request_payload == payload) {
                *reply = snapshot_mount_reply(existing);
            } else {
                *reply = snapshot_mount_reply(existing);
                reply->request_key = request.request_key;
                reply->status = FASTFS_STATUS_ALREADY_EXISTS;
            }
            return true;
        }
    }
    bool service_temporary =
        request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY &&
        (request.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
        (request.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0;
    bool temporary_user_fallback = false;
    bool persistent_user_fallback = false;
    if (service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
        (request.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
        (request.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0) {
        std::wstring wide_source;
        std::wstring wide_mount;
        const bool has_src = mount_text_from_span(payload, request.source, &wide_source);
        const bool has_mnt = mount_text_from_span(payload, request.mount_point, &wide_mount);
        const bool inaccessible =
            (has_src && source_requires_user_session_worker(wide_source)) ||
            (has_mnt && path_inaccessible_to_local_service(wide_mount));
        if (service_temporary && inaccessible) {
            std::fprintf(stderr,
                         "fastfs-manager: MOUNT source/target inaccessible to LocalService; "
                         "using user-session worker\n");
            service_temporary = false;
            temporary_user_fallback = true;
        } else if (request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
                   inaccessible) {
            std::fprintf(stderr,
                         "fastfs-manager: persistent MOUNT source/target inaccessible to LocalService; "
                         "using user-session persistent worker\n");
            persistent_user_fallback = true;
        }
    }
    if ((request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
         !persistent_user_fallback) ||
        service_temporary) {
        /*
         * Persistent MOUNT is a caller-facing alias for the Service
         * operation SUBMIT wire.  It must not enter the Manager-owned
         * Worker registry: Manager shutdown is intentionally independent
         * from the Service-owned mount lifetime.
         */
        if (!instance_.pipe_peer_matches(requester_pipe)) {
            reply->status = FASTFS_STATUS_ACCESS_DENIED;
            return true;
        }
        fastfs::service::PersistentMountDefinition definition;
        fastfs_status_t definition_status = FASTFS_STATUS_INVALID_ARGUMENT;
        if (!build_persistent_mount_definition(
                request, payload, &definition, &definition_status)) {
            reply->status = definition_status;
            return true;
        }
        /*
         * FA06.11 6.1: the identity selection rule has exactly one owner:
         * lease first (the admission-time fact), otherwise a fresh capture
         * (only describes the directory as it is now), otherwise an explicit
         * absent shape. A lease must be reserved **before** this point,
         * otherwise only the fresh capture is left and a replacement between
         * reservation and submit stays invisible.
         */
        {
            std::wstring wide_mount;
            const bool wide_ok =
                fastfs::worker::utf8_to_wide(definition.mount_point, &wide_mount);
            fastfs_mount_directory_identity_v1 selected{};
            std::string identity_error;
            fastfs_status_t identity_status = FASTFS_STATUS_INTERNAL;
            {
                /*
                 * 锁序与 authority 判定一致：先 mount_request_mutex_，再租约表
                 * 内部锁；租约表指针只在锁内使用，不外泄。
                 */
                std::lock_guard<std::mutex> lock(mount_request_mutex_);
                identity_status =
                    fastfs::manager::select_mount_directory_identity(
                        mount_point_leases_.get(), definition.mount_id,
                        request.request_key,
                        wide_ok ? wide_mount : std::wstring(), &selected,
                        &identity_error);
            }
            if (identity_status != FASTFS_STATUS_OK) {
                /*
                 * identity 事实拿不到就明确失败：不猜、不提交"没有 identity"
                 * 的定义。目录本身不存在时上面返回的是 OK + absent 形状，
                 * 那一条按显式 absent 继续（由 Service 受理时再判定）。
                 */
                std::fprintf(stderr,
                             "fastfs-manager: MOUNT identity rejected status=%u detail=%s\n",
                             static_cast<unsigned>(identity_status),
                             identity_error.c_str());
                reply->status = identity_status;
                return true;
            }
            definition.directory_identity = selected;
        }
        std::wstring service_temp_plan_path;
        if (service_temporary) {
            fastfs_service_reply capabilities;
            fastfs_status_t capability_status = FASTFS_STATUS_INTERNAL;
            std::string capability_error;
            if (!query_service_capabilities_with_service(
                    service_pipe_name_, 5000, &capabilities,
                    &capability_status, &capability_error) ||
                !fastfs_capabilities_satisfy(
                    capabilities.capabilities,
                    FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1, nullptr)) {
                reply->status = capability_status == FASTFS_STATUS_OK
                    ? FASTFS_STATUS_UNSUPPORTED : capability_status;
                return true;
            }
            // 仅保存 caller 的控制索引，不在 Manager 中创建或接管 Worker。
            // 在 SUBMIT 之前写入，防止受理后 caller 无法按 mount ID 卸载。
            fastfs::worker::MountWorkerPlan plan;
            plan.mount_id = definition.mount_id;
            plan.request_key = request.request_key;
            plan.frontend = definition.frontend;
            plan.flags = definition.flags;
            plan.source = definition.source;
            plan.mount_point = definition.mount_point;
            fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
            std::string plan_error;
            service_temp_plan_path = runtime_paths_.sessions_root +
                L"\\.plan-v1-" + runtime_id_hex(definition.mount_id) + L".fplan";
            if (!fastfs::service::persistent_mount_worker_id(
                    definition.mount_id, &plan.worker_id) ||
                !fastfs::worker::write_mount_worker_plan(
                    service_temp_plan_path, plan, &plan_status, &plan_error)) {
                reply->status = plan_status;
                return true;
            }
        }
        std::vector<uint8_t> encoded_definition;
        if (!fastfs::service::encode_persistent_mount_definition(
                definition, &encoded_definition)) {
            reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
            return true;
        }

        if (service_temporary && std::none_of(
                service_temporary_operations_.begin(), service_temporary_operations_.end(),
                [&request](const auto &key) {
                    return fastfs_request_key_equal(&key, &request.request_key);
                })) {
            if (service_temporary_operations_.size() >= FASTFS_MANAGER_REGISTRY_CAPACITY) {
                reply->status = FASTFS_STATUS_BUSY;
                return true;
            }
            try { service_temporary_operations_.push_back(request.request_key); }
            catch (...) {
                reply->status = FASTFS_STATUS_OUT_OF_MEMORY;
                return true;
            }
        }

        fastfs_service_persistent_mount_operation_reply service_reply;
        fastfs_service_persistent_mount_operation_reply_init(&service_reply);
        fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
        std::string service_error;
        const bool submitted =
            submit_persistent_mount_operation_with_service(
                service_pipe_name_, registration, request.request_key,
                encoded_definition, 0, 30000, &service_reply,
                &service_status, &service_error);
        if (!submitted || service_status != FASTFS_STATUS_OK ||
            service_reply.status != FASTFS_STATUS_OK) {
            /* 把三层失败结果分开打印：request_key/定义冲突、journal 结果与 Service
             * 拒绝此前都折成同一个 BUSY，现场无法区分是哪一层拒绝。 */
            const fastfs_status_t effective_status =
                service_status != FASTFS_STATUS_OK ? service_status : service_reply.status;
            std::fprintf(stderr,
                         "fastfs-manager: MOUNT submit submitted=%d service_status=%u "
                         "reply_status=%u operation_state=%u journal_revision=%llu\n",
                         submitted ? 1 : 0,
                         static_cast<unsigned>(service_status),
                         static_cast<unsigned>(service_reply.status),
                         static_cast<unsigned>(service_reply.operation_state),
                         static_cast<unsigned long long>(service_reply.journal_revision));
            if (service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
                (request.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
                (request.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0 &&
                effective_status == FASTFS_STATUS_ACCESS_DENIED) {
                if (request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT) {
                    std::fprintf(stderr,
                                 "fastfs-manager: Service denied persistent MOUNT (status=5); "
                                 "falling back to user-session persistent worker\n");
                    persistent_user_fallback = true;
                } else if (service_temporary) {
                    std::fprintf(stderr,
                                 "fastfs-manager: Service denied temporary MOUNT (status=5); "
                                 "falling back to user-session temporary worker\n");
                    service_temporary = false;
                    temporary_user_fallback = true;
                    service_temporary_operations_.erase(
                        std::remove_if(
                            service_temporary_operations_.begin(),
                            service_temporary_operations_.end(),
                            [&request](const auto &key) {
                                return fastfs_request_key_equal(
                                    &key, &request.request_key);
                            }),
                        service_temporary_operations_.end());
                    if (!service_temp_plan_path.empty()) {
                        (void)DeleteFileW(service_temp_plan_path.c_str());
                    }
                } else {
                    reply->status = effective_status;
                    return true;
                }
            } else {
                reply->status = effective_status;
                return true;
            }
        }
        if (!persistent_user_fallback && !temporary_user_fallback) {
            if (!fastfs_request_key_equal(&service_reply.request_key,
                                          &request.request_key) ||
                !fastfs_runtime_id_equal(&service_reply.mount_id,
                                         &definition.mount_id)) {
                reply->status = FASTFS_STATUS_PROTOCOL;
                return true;
            }
            reply->mount_id = service_reply.mount_id;
            switch (service_reply.operation_state) {
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED:
                reply->status = FASTFS_STATUS_IO;
                reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
                return true;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING:
                reply->mount_state = FASTFS_MOUNT_STATE_STARTING;
                break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY:
                reply->mount_state = FASTFS_MOUNT_STATE_READY;
                break;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING:
                reply->status = FASTFS_STATUS_BUSY;
                reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
                fastfs_runtime_id_init(&reply->mount_id);
                return true;
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED:
            case FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED:
                reply->status = FASTFS_STATUS_NOT_FOUND;
                reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
                fastfs_runtime_id_init(&reply->mount_id);
                return true;
            default:
                reply->status = FASTFS_STATUS_PROTOCOL;
                reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
                fastfs_runtime_id_init(&reply->mount_id);
                return true;
            }
            record_mount_metadata(
                reply->mount_id,
                request.request_key,
                definition.source,
                definition.mount_point,
                request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT,
                reply->mount_state);
            write_active_mounts_snapshot(nullptr);
            return true;
        }
    }

    fastfs_mount_directory_identity_v1 explicit_dir_identity{};
    fastfs_mount_directory_identity_v1_init(&explicit_dir_identity);
    const fastfs_mount_directory_identity_v1 *explicit_dir_identity_ptr = nullptr;
    fastfs_mount_id persistent_fixed_mount_id{};
    const fastfs_mount_id *fixed_mount_id_ptr = nullptr;
    std::string local_source_utf8;
    std::string local_mount_utf8;
    if (persistent_user_fallback) {
        fastfs::service::PersistentMountDefinition pdef;
        fastfs_status_t pdef_status = FASTFS_STATUS_INVALID_ARGUMENT;
        if (!build_persistent_mount_definition(request, payload, &pdef, &pdef_status)) {
            reply->status = pdef_status;
            return true;
        }
        persistent_fixed_mount_id = pdef.mount_id;
        fixed_mount_id_ptr = &persistent_fixed_mount_id;
        local_source_utf8 = pdef.source;
        local_mount_utf8 = pdef.mount_point;
    } else {
        std::wstring ws, wm;
        if (mount_text_from_span(payload, request.source, &ws)) (void)utf8_text(ws, &local_source_utf8);
        if (mount_text_from_span(payload, request.mount_point, &wm)) (void)utf8_text(wm, &local_mount_utf8);
    }
    if (temporary_user_fallback || persistent_user_fallback) {
        std::wstring wide_mount;
        if (mount_text_from_span(payload, request.mount_point, &wide_mount) &&
            !wide_mount.empty()) {
            if (persistent_user_fallback &&
                GetFileAttributesW(wide_mount.c_str()) == INVALID_FILE_ATTRIBUTES) {
                (void)CreateDirectoryW(wide_mount.c_str(), nullptr);
            }
            HANDLE dir_handle = CreateFileW(
                wide_mount.c_str(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (dir_handle != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION info{};
                const bool ok = GetFileInformationByHandle(dir_handle, &info) != FALSE &&
                                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                                fastfs::contracts::capture_mount_directory_identity_from_handle(
                                    dir_handle, &explicit_dir_identity, nullptr);
                CloseHandle(dir_handle);
                if (!ok) {
                    reply->status = FASTFS_STATUS_ACCESS_DENIED;
                    return true;
                }
                explicit_dir_identity_ptr = &explicit_dir_identity;
            }
        }
    }

    const bool started = start_local_mount_worker(
        requester_pipe,
        request,
        payload,
        fixed_mount_id_ptr,
        explicit_dir_identity_ptr,
        std::wstring(),
        temporary_user_fallback,
        reply,
        persistent_user_fallback);
    if (started && reply->status == FASTFS_STATUS_OK) {
        record_mount_metadata(
            reply->mount_id,
            request.request_key,
            local_source_utf8,
            local_mount_utf8,
            persistent_user_fallback,
            reply->mount_state);
        if (persistent_user_fallback) {
            save_user_persistent_mount(
                reply->mount_id,
                request.request_key,
                local_source_utf8,
                local_mount_utf8,
                request.frontend,
                request.flags);
            ensure_manager_autostart_registered();
        }
        write_active_mounts_snapshot(nullptr);
    }
    return started;
}

bool ManagerHost::start_local_mount_worker(
    HANDLE requester_pipe,
    const fastfs_manager_mount_request &request,
    const std::vector<uint8_t> &payload,
    const fastfs_mount_id *fixed_mount_id,
    const fastfs_mount_directory_identity_v1 *fixed_directory_identity,
    const std::wstring &user_mount_dir,
    bool temporary_session,
    fastfs_manager_mount_reply *reply,
    bool user_persistent)
{
    if (reply == nullptr) return false;
    fastfs_manager_mount_reply_init(reply);
    reply->manager_state = state_.load();
    reply->request_key = request.request_key;
    reply->mount_state = FASTFS_MOUNT_STATE_FAILED;
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid) {
        reply->status = FASTFS_STATUS_BUSY;
        return true;
    }

    std::shared_ptr<MountRuntime> mount;
    try {
        mount = std::make_shared<MountRuntime>();
        mount->request_payload = payload;
    } catch (...) {
        reply->status = FASTFS_STATUS_OUT_OF_MEMORY;
        return true;
    }
    mount->request_key = request.request_key;
    mount->required_capabilities = request.required_capabilities;
    mount->user_mount_dir = user_mount_dir;
    mount->temporary_session = temporary_session;
    mount->user_persistent = user_persistent;
    {
        std::wstring wide_src;
        if (mount_text_from_span(payload, request.source, &wide_src)) {
            mount->source_identity = capture_canonical_source_identity(wide_src);
        }
    }
    fastfs_manager_mount_reply_init(&mount->reply);
    mount->reply.manager_state = state_.load();
    mount->reply.request_key = request.request_key;
    mount->reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
    if (fixed_mount_id != nullptr) {
        mount->mount_id = *fixed_mount_id;
        if (!random_runtime_id(&mount->worker_id)) {
            reply->status = FASTFS_STATUS_INTERNAL;
            return true;
        }
    } else if (!random_runtime_id(&mount->mount_id) ||
               !random_runtime_id(&mount->worker_id)) {
        reply->status = FASTFS_STATUS_INTERNAL;
        return true;
    }
    mount->reply.mount_id = mount->mount_id;

    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &existing : mount_workers_) {
            if (!existing ||
                !fastfs_request_key_equal(&existing->request_key,
                                          &request.request_key)) {
                continue;
            }
            if (existing->request_payload == payload) {
                *reply = snapshot_mount_reply(existing);
            } else {
                /*
                 * P1-1 契约边界：幂等键只比较原始 payload 字节；
                 * 相同 key 的同义请求若字节布局不同（span 排列、未知尾部
                 * 差异），按确定性参数冲突处理，不能静默复用或二次启动。
                 */
                *reply = snapshot_mount_reply(existing);
                reply->request_key = request.request_key;
                reply->status = FASTFS_STATUS_ALREADY_EXISTS;
            }
            return true;
        }
        /*
         * P1-1：registry 有界。达到 FASTFS_MANAGER_REGISTRY_CAPACITY 时先淘汰
         * 已回收的终态失败记录（保留 Ready/进行中与未回收现场）；无可
         * 淘汰空间时有界拒绝，不再创建 plan/pipe/process。
         */
        if (mount_workers_.size() >= FASTFS_MANAGER_REGISTRY_CAPACITY) {
            for (;;) {
                auto oldest = mount_workers_.end();
                ManagerRegistryEvictionCandidate oldest_candidate;
                for (auto it = mount_workers_.begin();
                     it != mount_workers_.end(); ++it) {
                    const auto &record = *it;
                    ManagerRegistryEvictionCandidate candidate;
                    if (record != nullptr) {
                        candidate.reclaimed = record->reclaimed.load();
                        std::lock_guard<std::mutex> record_lock(record->state_mutex);
                        candidate.stop_complete =
                            record->stop_phase == MountStopPhase::Complete;
                        candidate.mount_state = record->reply.mount_state;
                        candidate.terminal_sequence = record->terminal_sequence;
                    }
                    if (!manager_registry_candidate_is_evictable(candidate)) {
                        continue;
                    }
                    if (oldest == mount_workers_.end() ||
                        candidate.terminal_sequence <
                            oldest_candidate.terminal_sequence) {
                        oldest = it;
                        oldest_candidate = candidate;
                    }
                }
                if (oldest == mount_workers_.end()) break;
                mount_workers_.erase(oldest);
                if (mount_workers_.size() < FASTFS_MANAGER_REGISTRY_CAPACITY) break;
            }
        }
        if (mount_workers_.size() >= FASTFS_MANAGER_REGISTRY_CAPACITY) {
            reply->status = FASTFS_STATUS_BUSY;
            return true;
        }
        mount_workers_.push_back(mount);
    }

    auto fail_bootstrap = [&](fastfs_status_t status,
                              uint32_t mount_state) {
        std::fprintf(stderr,
                     "fastfs-manager: MOUNT bootstrap failed status=%u state=%u plan=%ls\n",
                     static_cast<unsigned>(status),
                     static_cast<unsigned>(mount_state),
                     mount->plan_path.c_str());
        /* FA05-I02B-6B 定案：任何 bootstrap 失败都必须停止 Worker 并回收
         * 句柄/claim，不能留下客户端无法管理的活动挂载。6C 统一由
         * lifecycle executor 执行；Manager stop 场景由同一执行器兜底，
         * 重复提交只合并为一个 stop 序列。 */
        if (!submit_mount_stop(mount,
                               MountStopReason::BootstrapFailure,
                               true)) {
            perform_mount_stop(mount);
            {
                std::lock_guard<std::mutex> lock(mount->state_mutex);
                mount->stop_phase = MountStopPhase::Complete;
            }
            mount->stop_cv.notify_all();
        }
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->reply.status = status;
            mount->reply.mount_state = mount_state;
            mount->bootstrap_failed = true;
            *reply = mount->reply;
        }
    };

    const std::wstring id_hex = runtime_id_hex(mount->mount_id);
    mount->plan_path = runtime_paths_.sessions_root +
        L"\\.plan-v1-" + id_hex + L".fplan";
    mount->control_pipe_name = L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + id_hex;

    const uint8_t *source_bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &request.source);
    const uint8_t *mount_bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &request.mount_point);
    const uint8_t *upper_bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &request.upper_path);
    if (source_bytes == nullptr || mount_bytes == nullptr ||
        (request.upper_path.size != 0 && upper_bytes == nullptr)) {
        fail_bootstrap(FASTFS_STATUS_PROTOCOL, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    fastfs::worker::MountWorkerPlan plan;
    plan.mount_id = mount->mount_id;
    plan.worker_id = mount->worker_id;
    plan.request_key = request.request_key;
    plan.frontend = request.frontend;
    plan.flags = request.flags;
    plan.requested_budget_bytes = request.requested_budget_bytes;
    plan.exposure_mode = request.exposure_mode;
    plan.required_capabilities = request.required_capabilities;
    if (fixed_directory_identity != nullptr) {
        plan.directory_identity = *fixed_directory_identity;
    }
    /* descriptor 与 shared-base capability 都只由明确受支持的只读计划声明。 */
    const bool descriptor_probe =
        (request.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0 &&
        request.frontend == FASTFS_FRONTEND_PROJFS &&
        request.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
        (request.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
        (request.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) == 0 &&
        request.upper_path.size == 0;
    const bool shared_import = (request.flags &
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0;
    const bool temporary_disconnect =
        temporary_session &&
        request.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
        request.flags == FASTFS_MOUNT_FLAG_READ_ONLY &&
        !shared_import &&
        request.upper_path.size == 0 &&
        request.required_capabilities == 0 &&
        request.requested_budget_bytes == 0;
    plan.stop_on_control_disconnect = temporary_disconnect;
    plan.supported_capabilities = (descriptor_probe && !temporary_disconnect)
        ? FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR
        : 0;
    if (shared_import)
        plan.supported_capabilities |= FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    mount->worker_supported_capabilities = plan.supported_capabilities;
    try {
        plan.source.assign(reinterpret_cast<const char *>(source_bytes),
                           static_cast<size_t>(request.source.size));
        plan.mount_point.assign(reinterpret_cast<const char *>(mount_bytes),
                                static_cast<size_t>(request.mount_point.size));
        if (request.upper_path.size != 0) {
            plan.upper_path.assign(reinterpret_cast<const char *>(upper_bytes),
                                   static_cast<size_t>(request.upper_path.size));
        }
    } catch (...) {
        fail_bootstrap(FASTFS_STATUS_OUT_OF_MEMORY, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    if (shared_import) {
        if (requester_pipe == nullptr || requester_pipe == INVALID_HANDLE_VALUE ||
            service_pipe_name_.empty()) {
            fail_bootstrap(FASTFS_STATUS_ACCESS_DENIED,
                           FASTFS_MOUNT_STATE_FAILED);
            return true;
        }
        std::wstring source_path;
        if (!fastfs::worker::utf8_to_wide(plan.source, &source_path)) {
            fail_bootstrap(FASTFS_STATUS_INVALID_ARGUMENT,
                           FASTFS_MOUNT_STATE_FAILED);
            return true;
        }
        HANDLE caller_token = nullptr;
        if (!capture_manager_pipe_caller_token(requester_pipe,
                                               &caller_token)) {
            fail_bootstrap(FASTFS_STATUS_ACCESS_DENIED,
                           FASTFS_MOUNT_STATE_FAILED);
            return true;
        }
        fastfs_runtime_id cache_domain_id;
        fastfs_runtime_id_init(&cache_domain_id);
        std::vector<uint8_t> encoded_descriptor;
        fastfs_status_t import_status = FASTFS_STATUS_INTERNAL;
        std::string import_error;
        const bool imported = import_raw_source_with_service(
            service_pipe_name_, registration, caller_token, source_path,
            30000, &cache_domain_id, &encoded_descriptor,
            &import_status, &import_error);
        CloseHandle(caller_token);
        if (!imported) {
            fail_bootstrap(import_status, FASTFS_MOUNT_STATE_FAILED);
            return true;
        }

        plan.source.clear();
        plan.shared_base_section = true;
        plan.shared_cache_domain_id = cache_domain_id;
        plan.shared_object_descriptor = std::move(encoded_descriptor);
        if (!random_runtime_id(&plan.shared_view_id) ||
            !random_runtime_id(&plan.shared_generation_id) ||
            !random_runtime_id(&plan.shared_pin_request_id) ||
            !random_runtime_id(&plan.shared_unpin_request_id)) {
            fail_bootstrap(FASTFS_STATUS_INTERNAL, FASTFS_MOUNT_STATE_FAILED);
            return true;
        }
    }

    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!fastfs::worker::write_mount_worker_plan(
            mount->plan_path, plan, &plan_status, &plan_error)) {
        fail_bootstrap(plan_status, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    mount->worker_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->reconnect_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->ready_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    mount->terminal_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (mount->worker_stop_event == nullptr ||
        mount->reconnect_stop_event == nullptr || mount->ready_event == nullptr ||
        mount->terminal_event == nullptr) {
        fail_bootstrap(FASTFS_STATUS_IO, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    DWORD pipe_error = ERROR_SUCCESS;
    mount->control_pipe = create_mount_control_pipe(
        mount->control_pipe_name,
        instance_.identity(),
        &pipe_error);
    if (mount->control_pipe == INVALID_HANDLE_VALUE) {
        last_error_.store(pipe_error);
        fail_bootstrap(FASTFS_STATUS_IO, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    const std::wstring worker_path = worker_executable_path();
    const DWORD worker_attributes = GetFileAttributesW(worker_path.c_str());
    if (worker_path.empty() || worker_attributes == INVALID_FILE_ATTRIBUTES ||
        (worker_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        fail_bootstrap(FASTFS_STATUS_NOT_FOUND, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    /* P0-5：启动前捕获 EXE 最终路径与 volume/file ID 身份。 */
    DWORD launch_error = ERROR_SUCCESS;
    if (!capture_worker_exe_identity(worker_path,
                                     &mount->worker_exe_final_path,
                                     &mount->worker_exe_volume_serial,
                                     &mount->worker_exe_file_index_high,
                                     &mount->worker_exe_file_index_low,
                                     &launch_error)) {
        last_error_.store(launch_error);
        fail_bootstrap(FASTFS_STATUS_NOT_FOUND, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    if (!launch_mount_worker(worker_path,
                             mount->plan_path,
                             mount->control_pipe_name,
                             service_pipe_name_,
                             &mount->process,
                             &launch_error)) {
        last_error_.store(launch_error);
        fail_bootstrap(FASTFS_STATUS_IO, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    mount->worker_process_id = mount->process.dwProcessId;
    mount->worker_creation_time =
        process_creation_time_from_handle(mount->process.hProcess);
    /* P0-5：核对实际进程映像与启动前捕获的最终路径一致。 */
    if (mount->worker_creation_time == 0 ||
        !verify_process_image(mount->process.hProcess,
                              mount->worker_exe_final_path)) {
        fail_bootstrap(FASTFS_STATUS_ACCESS_DENIED, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    if (!accept_mount_control(mount->control_pipe,
                              mount->process.hProcess,
                              stop_event_,
                              10000,
                              mount->worker_process_id)) {
        fail_bootstrap(worker_exit_status(mount->process.hProcess),
                       FASTFS_MOUNT_STATE_FAILED);
        return true;
    }
    try {
        mount->control_owner = std::make_shared<WorkerControlOwner>(
            mount->control_pipe,
            mount->worker_stop_event,
            mount->worker_process_id);
    } catch (...) {
        fail_bootstrap(FASTFS_STATUS_OUT_OF_MEMORY,
                       FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    fastfs_worker_status_init(&mount->last_status);
    try {
        mount->monitor = std::thread(
            &ManagerHost::monitor_mount_worker, this, mount);
    } catch (...) {
        fail_bootstrap(FASTFS_STATUS_OUT_OF_MEMORY, FASTFS_MOUNT_STATE_FAILED);
        return true;
    }

    /*
     * FA05-I02B-6B P1-2 定案：MOUNT 是短控制事务。Worker 已启动并通过
     * pipe peer 身份绑定，public pipe 不再被同步等待阻塞；Ready/claim
     * 由 monitor 线程后台推进，客户端用相同 request key 重发 MOUNT 或
     * STATUS 观察最新事实。mount_id 是本次已分配的真实身份，STARTING
     * 不是伪造成功；bootstrap 失败时 monitor 会回收 Worker 并把事实
     * 投影为 FAILED。
     */
    reply->status = FASTFS_STATUS_OK;
    reply->mount_state = FASTFS_MOUNT_STATE_STARTING;
    reply->mount_id = mount->mount_id;
    reply->view_id_valid = 0;
    reply->generation_id_valid = 0;
    fastfs_runtime_id_init(&reply->view_id);
    fastfs_runtime_id_init(&reply->generation_id);
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        mount->reply.status = reply->status;
        mount->reply.mount_state = reply->mount_state;
        mount->reply.view_id_valid = 0;
        mount->reply.generation_id_valid = 0;
    }
    return true;
}

/*
 * P1-2：由 monitor 线程在收到 READY status 后执行 inspection、claim、
 * EXE 身份复核和 plan 清理，把 mount->reply 推进为最终事实。
 */
bool ManagerHost::promote_ready_mount(
    const std::shared_ptr<MountRuntime> &mount,
    const fastfs_worker_status &status)
{
    /* UNMOUNT/Manager stop 一旦排队，Ready 推进必须 fail closed，不能
     * 在停止事务之后重新把同一记录写回 READY。 */
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->stop_phase != MountStopPhase::None ||
            mount->stopping || mount->terminal) {
            return false;
        }
    }
    fastfs::worker::WorkerSessionPaths session_paths;
    fastfs::worker::WorkerSessionInspection inspection;
    fastfs_status_t inspect_status = FASTFS_STATUS_INTERNAL;
    std::string inspect_error;
    const std::string expected_sid = sid_ascii(
        instance_.identity().user_sid_text);
    const bool inspected =
        fastfs::worker::resolve_worker_session_paths(
            mount->mount_id,
            &session_paths,
            &inspect_status,
            &inspect_error) &&
        fastfs::worker::inspect_worker_session(
            session_paths,
            mount->mount_id,
            expected_sid,
            instance_.identity().session_id,
            &inspection,
            &inspect_status,
            &inspect_error);
    fastfs_status_t claim_status = FASTFS_STATUS_INTERNAL;
    std::string claim_error;
    bool claimed = false;
    bool stop_interrupted = false;
    bool descriptor_verified = false;
    if (inspected && inspection.snapshot.is_valid() &&
        status.view_id_valid == status.generation_id_valid) {
        const bool legacy_descriptor =
            status.view_id_valid == 0 &&
            fastfs_runtime_id_is_zero(&status.view_id) &&
            fastfs_runtime_id_is_zero(&status.generation_id) &&
            fastfs_worker_descriptor_ref_is_zero(&status.descriptor) &&
            !inspection.snapshot.view_id_valid &&
            !inspection.snapshot.generation_id_valid &&
            fastfs_worker_descriptor_ref_is_zero(&inspection.snapshot.descriptor);
        const bool complete_descriptor =
            status.view_id_valid != 0 && status.generation_id_valid != 0 &&
            fastfs_worker_descriptor_ref_is_valid(&status.descriptor) &&
            fastfs_worker_descriptor_ref_equal(&status.descriptor,
                                               &inspection.snapshot.descriptor) &&
            fastfs_runtime_id_equal(&status.view_id,
                                    &inspection.snapshot.view_id) &&
            fastfs_runtime_id_equal(&status.generation_id,
                                    &inspection.snapshot.generation_id);
        if (legacy_descriptor) {
            descriptor_verified = true;
        } else if (complete_descriptor) {
            fastfs_status_t descriptor_status = FASTFS_STATUS_INTERNAL;
            std::string descriptor_error;
            descriptor_verified =
                fastfs::worker::verify_worker_descriptor_reference(
                    session_paths,
                    inspection.snapshot,
                    &descriptor_status,
                    &descriptor_error);
        }
    }
    if (inspected &&
        inspection.disposition ==
            fastfs::worker::WorkerSessionDisposition::Running &&
        inspection.process_identity_match &&
        inspection.snapshot.is_valid() &&
        /* P0-4：session 文件事实必须与本次启动的 OS 快照同源。 */
        inspection.snapshot.process_id == mount->worker_process_id &&
        inspection.snapshot.process_creation_time ==
            mount->worker_creation_time &&
        fastfs_runtime_id_equal(&inspection.snapshot.worker_id,
                                &mount->worker_id) &&
        inspection.snapshot.state == FASTFS_WORKER_STATE_READY &&
        inspection.snapshot.registration_valid && descriptor_verified) {
        /* claim 是 MountRuntime 的可变 ownership 事实，必须和 stop/reply
         * 共用 state_mutex；否则 public UNMOUNT 的 marker 复核可能与
         * monitor 的 acquire 并发读写同一个 HANDLE/path/record。 */
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        stop_interrupted = mount->stop_phase != MountStopPhase::None ||
            mount->stopping || mount->terminal || mount->reclaimed.load();
        if (!stop_interrupted) {
            claimed = mount->claim.acquire(
                session_paths.session_root,
                instance_.identity(),
                instance_.manager_id(),
                mount->mount_id,
                mount->worker_id,
                status.process_id,
                status.process_creation_time,
                status.service_epoch,
                &claim_status,
                &claim_error);
        }
    }
    if (stop_interrupted) {
        return false;
    }
    if (!claimed) {
        if (claim_status == FASTFS_STATUS_INTERNAL) {
            claim_status = FASTFS_STATUS_ACCESS_DENIED;
        }
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            if (mount->stop_phase != MountStopPhase::None ||
                mount->stopping || mount->terminal || mount->reclaimed.load()) {
                return false;
            }
            mount->reply.status = claim_status;
            mount->reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
            mount->bootstrap_failed = true;
        }
        return false;
    }
    /* P0-5：Ready 后复核 EXE 文件身份未被替换（volume/file ID 同源）。 */
    {
        std::wstring exe_path_now;
        DWORD volume_now = 0;
        DWORD index_high_now = 0;
        DWORD index_low_now = 0;
        DWORD identity_error = ERROR_SUCCESS;
        if (!capture_worker_exe_identity(
                worker_executable_path(),
                &exe_path_now,
                &volume_now,
                &index_high_now,
                &index_low_now,
                &identity_error) ||
            volume_now != mount->worker_exe_volume_serial ||
            index_high_now != mount->worker_exe_file_index_high ||
            index_low_now != mount->worker_exe_file_index_low) {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->reply.status = FASTFS_STATUS_ACCESS_DENIED;
            mount->reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
            mount->bootstrap_failed = true;
            return false;
        }
    }

    /* Worker Ready、session 身份、registration、descriptor proof（或
     * 明确的 legacy zero reference）和 claim 全部成立后才投影 OK。
     * Manager 只保存已验证的 immutable reference，不生成或改写 ID。 */
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->stop_phase != MountStopPhase::None ||
            mount->stopping || mount->terminal) {
            /* claim 可能恰好在 stop 入队前完成；此处在同一把 state 锁下
             * 释放，避免把已排队的卸载变成一个残留 claim。 */
            mount->claim.release();
            return false;
        }
        mount->reply.status = FASTFS_STATUS_OK;
        mount->reply.mount_state = FASTFS_MOUNT_STATE_READY;
        mount->reply.view_id_valid = 0;
        mount->reply.generation_id_valid = 0;
        fastfs_runtime_id_init(&mount->reply.view_id);
        fastfs_runtime_id_init(&mount->reply.generation_id);
        mount->descriptor = status.view_id_valid != 0
            ? inspection.snapshot.descriptor
            : fastfs_worker_descriptor_ref{};
        if ((mount->required_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0 &&
            status.view_id_valid != 0 && status.generation_id_valid != 0 &&
            descriptor_verified) {
            /* Worker 已发布并由 Manager 复核同一 descriptor 后，才把 staged
             * Process Plane 能力投影给 public RUN admission。 */
            mount->worker_supported_capabilities |=
                FASTFS_RUNTIME_CAP_PROCESS_PLAN;
        }
    }
    update_mount_metadata_state(mount->mount_id, FASTFS_MOUNT_STATE_READY);
    write_active_mounts_snapshot(nullptr);
    /* P02：保留已验证的 immutable plan 作为 Manager 重启后的控制面恢复
     * 锚点。它不携带 registration token，停止回收仍由后续显式清理策略负责；
     * 不能在 Ready 晋级时删除，否则新 Manager 无法重建 RUN/STOP/UNMOUNT
     * 所需的请求事实。 */
    return true;
}

/*
 * FA05-I02B-6C：停止序列只由 lifecycle executor 调用。STOP 写入、合法
 * STOPPED status 和进程自行退出共享一个 3 秒 grace deadline；terminal event
 * 本身不能证明是优雅停止。
 */
ManagerHost::MountStopResult ManagerHost::shutdown_worker_process(
    const std::shared_ptr<MountRuntime> &mount)
{
    MountStopResult result;
    if (!mount) {
        result.outcome = MountStopOutcome::Failed;
        return result;
    }

    const ULONGLONG deadline = GetTickCount64() + 3000;
    const bool process_was_alive =
        mount->process.hProcess != nullptr &&
        WaitForSingleObject(mount->process.hProcess, 0) != WAIT_OBJECT_0;
    if (process_was_alive) {
        std::unique_lock<std::mutex> lock(mount->state_mutex);
        while (mount->run_in_flight != 0 || mount->reconnect_in_flight) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            const ULONGLONG remaining = deadline - now;
            mount->run_cv.wait_for(
                lock,
                std::chrono::milliseconds(static_cast<long long>(
                    std::min<ULONGLONG>(remaining, 100))));
        }
    }
    bool stop_sent = false;
    if (process_was_alive && mount->control_owner != nullptr) {
        stop_sent = mount->control_owner->enqueue_stop_until(deadline);
    }

    bool graceful = false;
    bool naturally_exited = !process_was_alive;
    if (stop_sent) {
        for (;;) {
            bool terminal = false;
            bool stopped_status = false;
            if (mount->terminal_event != nullptr &&
                WaitForSingleObject(mount->terminal_event, 0) == WAIT_OBJECT_0) {
                std::lock_guard<std::mutex> lock(mount->state_mutex);
                terminal = mount->terminal;
                stopped_status =
                    mount->last_status.state == FASTFS_WORKER_STATE_STOPPED &&
                    mount->last_status.status == FASTFS_STATUS_OK &&
                    mount->terminal_status == FASTFS_STATUS_OK;
            }
            naturally_exited = mount->process.hProcess != nullptr &&
                WaitForSingleObject(mount->process.hProcess, 0) == WAIT_OBJECT_0;
            if (terminal && !stopped_status) break;
            if (stopped_status && naturally_exited) {
                graceful = true;
                break;
            }
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            const DWORD remaining = static_cast<DWORD>(
                std::min<ULONGLONG>(deadline - now, MAXDWORD));
            HANDLE waits[2] = {mount->terminal_event, mount->process.hProcess};
            DWORD count = 0;
            if (mount->terminal_event != nullptr) waits[count++] = mount->terminal_event;
            if (mount->process.hProcess != nullptr) waits[count++] = mount->process.hProcess;
            if (count == 0) break;
            (void)WaitForMultipleObjects(count, waits, FALSE, remaining);
        }
    }

    if (graceful) {
        result.outcome = MountStopOutcome::GracefulStopped;
        result.status = FASTFS_STATUS_OK;
        result.process_exited = true;
        return result;
    }

    if (mount->worker_stop_event != nullptr) {
        SetEvent(mount->worker_stop_event);
    }
    if (mount->control_pipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(mount->control_pipe, nullptr);
    }

    bool terminated = false;
    if (mount->process.hProcess != nullptr &&
        WaitForSingleObject(mount->process.hProcess, 0) != WAIT_OBJECT_0) {
        terminated = TerminateProcess(mount->process.hProcess, 1) != FALSE;
        (void)WaitForSingleObject(mount->process.hProcess, 3000);
    }
    const bool process_exited = mount->process.hProcess == nullptr ||
        WaitForSingleObject(mount->process.hProcess, 0) == WAIT_OBJECT_0;
    result.process_exited = process_exited;
    result.status = FASTFS_STATUS_IO;
    if (!process_was_alive) {
        result.outcome = MountStopOutcome::AlreadyDead;
    } else if (terminated && process_exited) {
        result.outcome = MountStopOutcome::ForcedTerminated;
    } else {
        result.outcome = MountStopOutcome::Failed;
    }
    return result;
}

void ManagerHost::perform_mount_stop(
    const std::shared_ptr<MountRuntime> &mount)
{
    if (!mount) return;
    const MountStopResult result = shutdown_worker_process(mount);
    if (mount->monitor.joinable() &&
        mount->monitor.get_id() != std::this_thread::get_id()) {
        mount->monitor.join();
    }
    if (result.process_exited) {
        reclaim_mount_worker(mount);
    }
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        mount->stop_outcome = result.outcome;
        const bool prior_failed_terminal =
            mount->terminal && mount->terminal_status != FASTFS_STATUS_OK;
        mount->terminal = true;
        mount->terminal_status = result.status;
        const bool graceful_unmount =
            result.outcome == MountStopOutcome::GracefulStopped &&
            !mount->bootstrap_failed &&
            !prior_failed_terminal &&
            mount->stop_reason != MountStopReason::BootstrapFailure &&
            mount->stop_reason != MountStopReason::MonitorFailure;
        if (graceful_unmount) {
            mount->reply.status = FASTFS_STATUS_OK;
            mount->reply.mount_state = FASTFS_MOUNT_STATE_STOPPED;
        } else {
            mount->reply.status = result.status == FASTFS_STATUS_OK
                ? FASTFS_STATUS_IO
                : result.status;
            mount->reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
        }
        if (mount->terminal_sequence == 0) {
            mount->terminal_sequence =
                terminal_sequence_.fetch_add(1) + 1;
        }
    }
}

/*
 * FA05-I02B-6C：只有 lifecycle executor 在 monitor join 后回收全部句柄与
 * claim。reclaim_mutex 保留为最后一道幂等保护，不能替代 owner/join 顺序。
 */
void ManagerHost::reclaim_mount_worker(
    const std::shared_ptr<MountRuntime> &mount)
{
    if (!mount) return;
    std::lock_guard<std::mutex> lock(mount->reclaim_mutex);
    if (mount->reclaimed.exchange(true)) return;
    mount->control_owner.reset();
    if (mount->control_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(mount->control_pipe);
        mount->control_pipe = INVALID_HANDLE_VALUE;
    }
    if (mount->process.hThread != nullptr) {
        CloseHandle(mount->process.hThread);
        mount->process.hThread = nullptr;
    }
    if (mount->process.hProcess != nullptr) {
        CloseHandle(mount->process.hProcess);
        mount->process.hProcess = nullptr;
    }
    if (mount->worker_stop_event != nullptr) {
        CloseHandle(mount->worker_stop_event);
        mount->worker_stop_event = nullptr;
    }
    if (mount->reconnect_stop_event != nullptr) {
        CloseHandle(mount->reconnect_stop_event);
        mount->reconnect_stop_event = nullptr;
    }
    if (mount->ready_event != nullptr) {
        CloseHandle(mount->ready_event);
        mount->ready_event = nullptr;
    }
    if (mount->terminal_event != nullptr) {
        CloseHandle(mount->terminal_event);
        mount->terminal_event = nullptr;
    }
    {
        std::lock_guard<std::mutex> state_lock(mount->state_mutex);
        mount->claim.release();
    }
    if (!mount->user_mount_dir.empty()) {
        {
            std::lock_guard<std::mutex> req_lock(mount_request_mutex_);
            mount_request_records_.erase(std::remove_if(
                mount_request_records_.begin(), mount_request_records_.end(),
                [&mount](const auto &item) {
                    return fastfs_request_key_equal(
                        &item.lease.request_key, &mount->request_key);
                }), mount_request_records_.end());
            admitted_mount_operations_.erase(std::remove_if(
                admitted_mount_operations_.begin(), admitted_mount_operations_.end(),
                [&mount](const auto &item) {
                    return fastfs_request_key_equal(
                        &item.request_key, &mount->request_key);
                }), admitted_mount_operations_.end());
        }
        (void)remove_plyfs_temp_mount_dir(
            runtime_paths_.root + L"\\user-mounts", mount->user_mount_dir);
    }
    remove_mount_metadata(mount->mount_id);
    write_active_mounts_snapshot(nullptr);
    if (mount->temporary_session) {
        if (!mount->plan_path.empty()) {
            (void)DeleteFileW(mount->plan_path.c_str());
        }
        fastfs::worker::WorkerSessionPaths session_paths;
        fastfs_status_t retire_status = FASTFS_STATUS_INTERNAL;
        std::string retire_error;
        if (fastfs::worker::resolve_worker_session_paths(
                mount->mount_id, &session_paths, &retire_status, &retire_error)) {
            (void)fastfs::worker::retire_worker_session_after_exact_death(
                session_paths, &retire_status, &retire_error);
        }
    }
}

/*
 * FA10D 2-P0.4：active MountRuntime 的 reconnect 必须回到原 owner。
 * reconnect server 只负责新 pipe 的 proof/初始 STATUS 消费，成功后把同一
 * HANDLE 交还给 owner；因此不会出现 watcher 与 monitor 争读同一管道。
 */
bool ManagerHost::reconnect_mount_worker(
    const std::shared_ptr<MountRuntime> &mount)
{
    if (!mount) return false;
    const ManagerRegistrationLease registration = registration_snapshot();
    if (!registration.valid || registration.service_epoch == 0) return false;

    std::shared_ptr<WorkerControlOwner> owner;
    HANDLE old_pipe = INVALID_HANDLE_VALUE;
    fastfs_worker_status previous_status{};
    fastfs_worker_descriptor_ref cached_descriptor{};
    fastfs_runtime_id private_request_id{};
    std::vector<uint8_t> retry_payload;
    bool retry_run = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->reconnect_in_flight || mount->stop_phase != MountStopPhase::None ||
            mount->stopping || mount->terminal || mount->reclaimed.load() ||
            mount->reply.mount_state != FASTFS_MOUNT_STATE_READY ||
            mount->control_owner == nullptr ||
            mount->control_pipe == INVALID_HANDLE_VALUE ||
            mount->worker_process_id == 0 || mount->worker_creation_time == 0) {
            return false;
        }
        mount->reconnect_in_flight = true;
        owner = mount->control_owner;
        old_pipe = mount->control_pipe;
        mount->control_pipe = INVALID_HANDLE_VALUE;
        previous_status = mount->last_status;
        cached_descriptor = mount->descriptor;
        if (mount->run_ledger.state() == ManagerRunLedgerState::InFlight &&
            !fastfs_runtime_id_is_zero(&mount->run_ledger.private_request_id())) {
            private_request_id = mount->run_ledger.private_request_id();
            retry_payload = mount->run_ledger.worker_payload();
            retry_run = true;
        }
    }

    /* 旧 server instance 必须先释放，named pipe 的最大实例为 1。 */
    if (old_pipe != INVALID_HANDLE_VALUE) CloseHandle(old_pipe);

    HANDLE accepted_pipe = INVALID_HANDLE_VALUE;
    auto fail = [&]() {
        if (accepted_pipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(accepted_pipe);
            CloseHandle(accepted_pipe);
            accepted_pipe = INVALID_HANDLE_VALUE;
        }
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->reconnect_in_flight = false;
        }
        mount->run_cv.notify_all();
        mount->stop_cv.notify_all();
        return false;
    };

    if (mount->reconnect_stop_event == nullptr ||
        stop_requested(mount->reconnect_stop_event)) {
        return fail();
    }

    fastfs::worker::WorkerSessionPaths session_paths;
    fastfs::worker::WorkerSessionInspection inspection;
    fastfs_status_t inspect_status = FASTFS_STATUS_INTERNAL;
    std::string inspect_error;
    const std::string expected_sid = sid_ascii(
        instance_.identity().user_sid_text);
    if (expected_sid.empty() ||
        !fastfs::worker::resolve_worker_session_paths(
            mount->mount_id,
            &session_paths,
            &inspect_status,
            &inspect_error) ||
        !fastfs::worker::inspect_worker_session(
            session_paths,
            mount->mount_id,
            expected_sid,
            instance_.identity().session_id,
            &inspection,
            &inspect_status,
            &inspect_error) ||
        inspection.disposition !=
            fastfs::worker::WorkerSessionDisposition::Running ||
        !inspection.process_identity_match || !inspection.snapshot.is_valid()) {
        return fail();
    }

    const auto &snapshot = inspection.snapshot;
    if (!fastfs_runtime_id_equal(&snapshot.mount_id, &mount->mount_id) ||
        !fastfs_runtime_id_equal(&snapshot.worker_id, &mount->worker_id) ||
        snapshot.process_id != mount->worker_process_id ||
        snapshot.process_creation_time != mount->worker_creation_time ||
        snapshot.control_pipe != mount->control_pipe_name ||
        snapshot.state != FASTFS_WORKER_STATE_READY ||
        !snapshot.registration_valid ||
        snapshot.service_epoch != registration.service_epoch) {
        return fail();
    }

    const bool snapshot_legacy_descriptor =
        !snapshot.view_id_valid && !snapshot.generation_id_valid &&
        fastfs_worker_descriptor_ref_is_zero(&snapshot.descriptor);
    const bool snapshot_matches_cache =
        (snapshot_legacy_descriptor &&
         fastfs_worker_descriptor_ref_is_zero(&cached_descriptor)) ||
        (!snapshot_legacy_descriptor &&
         fastfs_worker_descriptor_ref_equal(&snapshot.descriptor,
                                            &cached_descriptor));
    if (!snapshot_matches_cache) return fail();
    if (!snapshot_legacy_descriptor) {
        fastfs_status_t descriptor_status = FASTFS_STATUS_INTERNAL;
        std::string descriptor_error;
        if (!fastfs::worker::verify_worker_descriptor_reference(
                session_paths,
                snapshot,
                &descriptor_status,
                &descriptor_error)) {
            return fail();
        }
    }

    WorkerReconnectServerResult reconnect_result;
    std::string reconnect_error;
    if (!run_worker_reconnect_server(
            snapshot,
            instance_.identity(),
            mount->reconnect_stop_event,
            nullptr,
            &reconnect_result,
            &reconnect_error,
            nullptr,
            &accepted_pipe) ||
        accepted_pipe == INVALID_HANDLE_VALUE ||
        reconnect_result.status != FASTFS_STATUS_OK ||
        !reconnect_result.handshake_completed ||
        reconnect_result.process_id != mount->worker_process_id) {
        return fail();
    }

    const fastfs_worker_status &recovered = reconnect_result.final_status;
    const bool descriptor_same =
        (fastfs_worker_descriptor_ref_is_zero(&recovered.descriptor) &&
         fastfs_worker_descriptor_ref_is_zero(&previous_status.descriptor)) ||
         fastfs_worker_descriptor_ref_equal(&recovered.descriptor,
                                           &previous_status.descriptor);
    const bool cached_descriptor_same =
        (fastfs_worker_descriptor_ref_is_zero(&recovered.descriptor) &&
         fastfs_worker_descriptor_ref_is_zero(&cached_descriptor)) ||
        fastfs_worker_descriptor_ref_equal(&recovered.descriptor,
                                           &cached_descriptor);
    const bool descriptor_unchanged =
        recovered.view_id_valid == previous_status.view_id_valid &&
        recovered.generation_id_valid == previous_status.generation_id_valid &&
        (!previous_status.view_id_valid ||
         fastfs_runtime_id_equal(&recovered.view_id, &previous_status.view_id)) &&
        (!previous_status.generation_id_valid ||
         fastfs_runtime_id_equal(&recovered.generation_id,
                                 &previous_status.generation_id)) &&
        descriptor_same;
    if (stop_requested(mount->reconnect_stop_event) ||
        recovered.state != FASTFS_WORKER_STATE_READY ||
        recovered.ready == 0 || recovered.registration_valid == 0 ||
        recovered.status != FASTFS_STATUS_OK || recovered.service_epoch == 0 ||
        recovered.service_epoch != registration.service_epoch ||
        !fastfs_runtime_id_equal(&recovered.worker_id, &mount->worker_id) ||
        recovered.process_id != mount->worker_process_id ||
        recovered.process_creation_time != mount->worker_creation_time ||
        !descriptor_unchanged || !cached_descriptor_same ||
        !claim_is_current(mount)) {
        return fail();
    }

    bool rebound = false;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->stop_phase == MountStopPhase::None && !mount->stopping &&
            !mount->terminal && !mount->reclaimed.load() &&
            !stop_requested(mount->reconnect_stop_event)) {
            rebound = owner->rebind_control_pipe(
                accepted_pipe, mount->worker_process_id);
            if (rebound) {
                mount->control_pipe = accepted_pipe;
                accepted_pipe = INVALID_HANDLE_VALUE;
                mount->last_status = recovered;
                mount->ready = true;
            }
        }
    }
    if (!rebound) return fail();

    if (retry_run &&
        !owner->retry_run_until(private_request_id,
                                retry_payload,
                                GetTickCount64() + k_manager_run_timeout_ms)) {
        return fail();
    }
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        mount->reconnect_in_flight = false;
    }
    mount->run_cv.notify_all();
    mount->stop_cv.notify_all();
    return true;
}

void ManagerHost::monitor_mount_worker(
    const std::shared_ptr<MountRuntime> &mount)
{
    if (!mount || mount->control_owner == nullptr) return;
    bool ready_promoted = false;
    for (;;) {
        WorkerControlFrame frame;
        const WorkerControlReadResult read_result =
            mount->control_owner->read_next(&frame);
        if (read_result != WorkerControlReadResult::FrameReceived) {
            if (read_result == WorkerControlReadResult::Disconnected &&
                reconnect_mount_worker(mount)) {
                continue;
            }
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->terminal = true;
            mount->terminal_status =
                read_result == WorkerControlReadResult::ProtocolError
                    ? FASTFS_STATUS_PROTOCOL
                    : worker_exit_status(mount->process.hProcess);
            SetEvent(mount->terminal_event);
            break;
        }
        /* owner 已经完成 RUN/reconnect response 的 request-id demux；这些
         * 帧不再由 monitor 当作 STATUS 解析，等待者会从 owner ticket 取走。
         * 当前 bootstrap monitor 仍只处理异步 STATUS。 */
        if (frame.header.message_type != FASTFS_WORKER_MESSAGE_STATUS) {
            if (frame.header.message_type == FASTFS_WORKER_MESSAGE_RUN ||
                frame.header.message_type ==
                    FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
                frame.header.message_type ==
                    FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE) {
                continue;
            }
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->terminal = true;
            mount->terminal_status = FASTFS_STATUS_PROTOCOL;
            SetEvent(mount->terminal_event);
            break;
        }
        if (frame.payload.size() != sizeof(fastfs_worker_status)) {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->terminal = true;
            mount->terminal_status = FASTFS_STATUS_PROTOCOL;
            SetEvent(mount->terminal_event);
            break;
        }
        fastfs_worker_status status{};
        std::memcpy(&status, frame.payload.data(), sizeof(status));
        bool status_ok = fastfs_worker_status_is_valid(&status) &&
                         fastfs_runtime_id_equal(&status.worker_id,
                                                 &mount->worker_id) &&
                         /* P0-4：status 自报 PID/创建时间必须与 OS 快照一致。 */
                         status.process_id == mount->worker_process_id &&
                         status.process_creation_time ==
                             mount->worker_creation_time;
        if (!status_ok) {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->terminal = true;
            mount->terminal_status = FASTFS_STATUS_PROTOCOL;
            SetEvent(mount->terminal_event);
            break;
        }
        {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->last_status = status;
        }
        /*
         * P1-2：READY 事实由 monitor 后台推进为最终 mount reply。
         * 只推进一次；claim/EXE 复核失败时把事实投影为 FAILED 并退出，
         * 由循环后的统一清理回收 Worker，不留活动挂载。
         */
        if (!ready_promoted &&
            status.state == FASTFS_WORKER_STATE_READY &&
            status.ready != 0 && status.registration_valid != 0) {
            ready_promoted = promote_ready_mount(mount, status);
            if (!ready_promoted) {
                SetEvent(mount->terminal_event);
                break;
            }
        }
        if (status.state == FASTFS_WORKER_STATE_FAILED ||
            status.state == FASTFS_WORKER_STATE_STOPPED) {
            std::lock_guard<std::mutex> lock(mount->state_mutex);
            mount->terminal = true;
            mount->terminal_status = status.status;
            SetEvent(mount->terminal_event);
            break;
        }
    }

    /* monitor 只发布事实；停止、join、reclaim 统一交给 lifecycle executor。 */
    MountStopReason reason = MountStopReason::MonitorFailure;
    {
        std::lock_guard<std::mutex> lock(mount->state_mutex);
        if (mount->bootstrap_failed) {
            reason = MountStopReason::BootstrapFailure;
        }
    }
    (void)submit_mount_stop(mount, reason, false);
}

void ManagerHost::stop_mount_workers()
{
    std::vector<std::shared_ptr<MountRuntime>> mounts;
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        mounts = mount_workers_;
    }
    for (const auto &mount : mounts) {
        if (!submit_mount_stop(mount, MountStopReason::ManagerStop, true)) {
            /* lifecycle 尚未启动时只会出现在启动回滚；此时没有 monitor
             * 线程可以并发访问，直接执行一次有界清理。 */
            perform_mount_stop(mount);
            {
                std::lock_guard<std::mutex> lock(mount->state_mutex);
                mount->stop_phase = MountStopPhase::Complete;
            }
            mount->stop_cv.notify_all();
        }
    }
}

bool ManagerHost::read_exact(HANDLE pipe,
                             HANDLE stop_event,
                             void *buffer,
                             size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t completed = 0;
    while (completed < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - completed, MAXDWORD));
        const BOOL result = ReadFile(pipe,
                                     bytes + completed,
                                     requested,
                                     nullptr,
                                     &overlapped);
        bool ok = result != FALSE;
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe, stop_event, &overlapped, &received);
        } else if (ok) {
            ok = GetOverlappedResult(pipe, &overlapped, &received, TRUE) != FALSE;
        }
        CloseHandle(event);
        if (!ok || received == 0) return false;
        completed += received;
    }
    return true;
}

bool ManagerHost::write_exact(HANDLE pipe,
                              HANDLE stop_event,
                              const void *buffer,
                              size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t completed = 0;
    while (completed < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - completed, MAXDWORD));
        const BOOL result = WriteFile(pipe,
                                      bytes + completed,
                                      requested,
                                      nullptr,
                                      &overlapped);
        bool ok = result != FALSE;
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe, stop_event, &overlapped, &written);
        } else if (ok) {
            ok = GetOverlappedResult(pipe, &overlapped, &written, TRUE) != FALSE;
        }
        CloseHandle(event);
        if (!ok || written == 0) return false;
        completed += written;
    }
    return true;
}

bool ManagerHost::write_exact_until(HANDLE pipe,
                                    const void *buffer,
                                    size_t size,
                                    ULONGLONG deadline_ms)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t completed = 0;
    while (completed < size) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline_ms) return false;
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - completed, MAXDWORD));
        const BOOL result = WriteFile(pipe,
                                      bytes + completed,
                                      requested,
                                      nullptr,
                                      &overlapped);
        bool ok = result != FALSE;
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            const ULONGLONG remaining = deadline_ms - now;
            const DWORD timeout = remaining > MAXDWORD
                ? MAXDWORD
                : static_cast<DWORD>(remaining);
            const DWORD wait_result = WaitForSingleObject(event, timeout);
            if (wait_result == WAIT_OBJECT_0) {
                ok = GetOverlappedResult(pipe,
                                         &overlapped,
                                         &written,
                                         TRUE) != FALSE;
            } else {
                /* OVERLAPPED/event 必须保持有效直到取消完成。 */
                CancelIoEx(pipe, &overlapped);
                WaitForSingleObject(event, INFINITE);
                (void)GetOverlappedResult(pipe, &overlapped, &written, TRUE);
                ok = false;
            }
        } else if (ok) {
            ok = GetOverlappedResult(pipe, &overlapped, &written, TRUE) != FALSE;
        }
        CloseHandle(event);
        if (!ok || written == 0) return false;
        completed += written;
    }
    return true;
}

void ManagerHost::record_mount_metadata(const fastfs_mount_id &mount_id,
                                        const fastfs_request_key &key,
                                        const std::string &source_utf8,
                                        const std::string &mount_point_utf8,
                                        bool persistent,
                                        uint32_t state)
{
    if (!fastfs_runtime_id_is_valid(&mount_id) || fastfs_runtime_id_is_zero(&mount_id)) return;
    const std::string id_hex = mount_id_hex_utf8(mount_id);
    const std::string key_hex = request_key_hex_utf8(key);
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    for (auto &entry : mount_metadata_) {
        if (entry.mount_id_hex == id_hex) {
            if (!key_hex.empty()) entry.request_key_hex = key_hex;
            if (!source_utf8.empty()) entry.source_utf8 = sanitize_tsv_field(source_utf8);
            if (!mount_point_utf8.empty()) entry.mount_point_utf8 = sanitize_tsv_field(mount_point_utf8);
            entry.lifetime = persistent ? "persistent" : "temporary";
            entry.state = state;
            save_mount_metadata_store_locked();
            return;
        }
    }
    MountMetadataEntry entry;
    entry.mount_id_hex = id_hex;
    entry.request_key_hex = key_hex;
    entry.source_utf8 = sanitize_tsv_field(source_utf8);
    entry.mount_point_utf8 = sanitize_tsv_field(mount_point_utf8);
    entry.lifetime = persistent ? "persistent" : "temporary";
    entry.state = state;
    mount_metadata_.push_back(std::move(entry));
    save_mount_metadata_store_locked();
}

void ManagerHost::update_mount_metadata_state(const fastfs_mount_id &mount_id,
                                              uint32_t state)
{
    if (!fastfs_runtime_id_is_valid(&mount_id) || fastfs_runtime_id_is_zero(&mount_id)) return;
    const std::string id_hex = mount_id_hex_utf8(mount_id);
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    for (auto &entry : mount_metadata_) {
        if (entry.mount_id_hex == id_hex) {
            entry.state = state;
            save_mount_metadata_store_locked();
            return;
        }
    }
}

void ManagerHost::remove_mount_metadata(const fastfs_mount_id &mount_id)
{
    if (!fastfs_runtime_id_is_valid(&mount_id) || fastfs_runtime_id_is_zero(&mount_id)) return;
    const std::string id_hex = mount_id_hex_utf8(mount_id);
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    const auto old_size = mount_metadata_.size();
    mount_metadata_.erase(
        std::remove_if(mount_metadata_.begin(), mount_metadata_.end(),
                       [&](const MountMetadataEntry &e) { return e.mount_id_hex == id_hex; }),
        mount_metadata_.end());
    open_key_aliases_.erase(
        std::remove_if(open_key_aliases_.begin(), open_key_aliases_.end(),
                       [&](const OpenKeyAlias &a) {
                           return fastfs_runtime_id_equal(&a.target_mount_id, &mount_id);
                       }),
        open_key_aliases_.end());
    if (mount_metadata_.size() != old_size) {
        save_mount_metadata_store_locked();
    }
}

void ManagerHost::load_mount_metadata_store()
{
    if (runtime_paths_.root.empty()) return;
    std::string content;
    if (!read_text_file_utf8(runtime_paths_.root + L"\\mount-meta.v1.tsv", &content)) {
        return;
    }
    std::vector<MountMetadataEntry> loaded;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        std::string line = content.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = end + 1;
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_tsv_line(line);
        if (cols.size() < 6) continue;
        MountMetadataEntry e;
        e.mount_id_hex = cols[0];
        e.request_key_hex = cols[1];
        e.state = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
        e.lifetime = cols[3].empty() ? "temporary" : cols[3];
        e.source_utf8 = cols[4];
        e.mount_point_utf8 = cols[5];
        loaded.push_back(std::move(e));
    }
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    mount_metadata_ = std::move(loaded);
}

void ManagerHost::save_mount_metadata_store_locked() const
{
    if (runtime_paths_.root.empty()) return;
    std::string out = "# plyfs-mount-meta-v1\n";
    for (const auto &e : mount_metadata_) {
        out += e.mount_id_hex;
        out.push_back('\t');
        out += e.request_key_hex;
        out.push_back('\t');
        out += std::to_string(e.state);
        out.push_back('\t');
        out += e.lifetime;
        out.push_back('\t');
        out += sanitize_tsv_field(e.source_utf8);
        out.push_back('\t');
        out += sanitize_tsv_field(e.mount_point_utf8);
        out.push_back('\n');
    }
    (void)write_text_file_atomic(runtime_paths_.root + L"\\mount-meta.v1.tsv", out);
}

void ManagerHost::write_active_mounts_snapshot(
    const std::vector<fastfs_manager_mount_record> *authoritative_records)
{
    if (runtime_paths_.root.empty()) return;
    std::string out = "# plyfs-active-mounts-v1\n";
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    auto is_active_state = [](uint32_t st) -> bool {
        return st == FASTFS_MOUNT_STATE_CREATED ||
               st == FASTFS_MOUNT_STATE_STARTING ||
               st == FASTFS_MOUNT_STATE_READY ||
               st == FASTFS_MOUNT_STATE_DRAINING;
    };
    if (authoritative_records != nullptr) {
        std::vector<std::string> live_ids;
        live_ids.reserve(authoritative_records->size());
        for (const auto &rec : *authoritative_records) {
            if (!rec.mount_id_valid || !is_active_state(rec.mount_state)) continue;
            const std::string id_hex = mount_id_hex_utf8(rec.mount_id);
            live_ids.push_back(id_hex);
            const MountMetadataEntry *meta = nullptr;
            for (auto &e : mount_metadata_) {
                if (e.mount_id_hex == id_hex) {
                    e.state = rec.mount_state;
                    meta = &e;
                    break;
                }
            }
            out += id_hex;
            out.push_back('\t');
            out += meta ? meta->request_key_hex : "";
            out.push_back('\t');
            out += std::to_string(rec.mount_state);
            out.push_back('\t');
            out += meta ? meta->lifetime : "temporary";
            out.push_back('\t');
            out += meta ? sanitize_tsv_field(meta->source_utf8) : "";
            out.push_back('\t');
            out += meta ? sanitize_tsv_field(meta->mount_point_utf8) : "";
            out.push_back('\n');
        }
        // 清理已不在 live 列表中的非持久元数据条目
        const auto old_sz = mount_metadata_.size();
        mount_metadata_.erase(
            std::remove_if(mount_metadata_.begin(), mount_metadata_.end(),
                           [&](const MountMetadataEntry &e) {
                               if (e.lifetime == "persistent") return false;
                               return std::find(live_ids.begin(), live_ids.end(), e.mount_id_hex) == live_ids.end();
                           }),
            mount_metadata_.end());
        if (mount_metadata_.size() != old_sz) {
            save_mount_metadata_store_locked();
        }
    } else {
        for (const auto &e : mount_metadata_) {
            if (!is_active_state(e.state)) continue;
            out += e.mount_id_hex;
            out.push_back('\t');
            out += e.request_key_hex;
            out.push_back('\t');
            out += std::to_string(e.state);
            out.push_back('\t');
            out += e.lifetime;
            out.push_back('\t');
            out += sanitize_tsv_field(e.source_utf8);
            out.push_back('\t');
            out += sanitize_tsv_field(e.mount_point_utf8);
            out.push_back('\n');
        }
    }
    (void)write_text_file_atomic(runtime_paths_.root + L"\\active-mounts.v1.tsv", out);
}

void ManagerHost::sweep_orphan_user_mount_dirs()
{
    if (runtime_paths_.root.empty()) return;
    const std::wstring user_mounts_root = runtime_paths_.root + L"\\user-mounts";
    if (!is_safe_regular_directory(user_mounts_root)) return;
    std::vector<std::wstring> active_id_tokens;
    for (const auto &rec : mount_records_) {
        if (!rec.mount_id_valid) continue;
        if (rec.inspection.disposition != fastfs::worker::WorkerSessionDisposition::Running) continue;
        const std::wstring hex = runtime_id_hex(rec.mount_id);
        if (!hex.empty()) {
            active_id_tokens.push_back(hex);
            if (hex.size() >= 8) active_id_tokens.push_back(hex.substr(0, 8));
        }
    }
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileExW(
        (user_mounts_root + L"\\*").c_str(),
        FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 ||
            std::wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        const std::wstring name(fd.cFileName);
        bool keep = false;
        for (const auto &tok : active_id_tokens) {
            if (name.find(tok) != std::wstring::npos) {
                keep = true;
                break;
            }
        }
        if (!keep) {
            (void)remove_plyfs_temp_mount_dir(
                user_mounts_root, user_mounts_root + L"\\" + name);
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

void ManagerHost::queue_pending_retired_leaf_cleanup(
    const std::wstring &expected_parent,
    const std::wstring &leaf_path)
{
    if (expected_parent.empty() || leaf_path.empty()) return;
    std::lock_guard<std::mutex> lock(pending_leaf_cleanup_mutex_);
    for (const auto &item : pending_retired_leaf_cleanups_) {
        if (_wcsicmp(item.leaf_path.c_str(), leaf_path.c_str()) == 0) return;
    }
    if (pending_retired_leaf_cleanups_.size() >= 128) return;
    pending_retired_leaf_cleanups_.push_back(PendingLeafCleanup{expected_parent, leaf_path});
}

void ManagerHost::flush_pending_retired_leaf_cleanups(bool require_exclusive_probe)
{
    std::vector<PendingLeafCleanup> batch;
    {
        std::lock_guard<std::mutex> lock(pending_leaf_cleanup_mutex_);
        if (pending_retired_leaf_cleanups_.empty()) return;
        batch.swap(pending_retired_leaf_cleanups_);
    }
    std::vector<PendingLeafCleanup> remaining;
    for (auto &item : batch) {
        if (!remove_plyfs_temp_mount_dir(
                item.expected_parent, item.leaf_path, true, require_exclusive_probe)) {
            remaining.push_back(std::move(item));
        }
    }
    if (!remaining.empty()) {
        std::lock_guard<std::mutex> lock(pending_leaf_cleanup_mutex_);
        for (auto &item : remaining) {
            bool dup = false;
            for (const auto &existing : pending_retired_leaf_cleanups_) {
                if (_wcsicmp(existing.leaf_path.c_str(), item.leaf_path.c_str()) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup && pending_retired_leaf_cleanups_.size() < 128) {
                pending_retired_leaf_cleanups_.push_back(std::move(item));
            }
        }
    }
}

void ManagerHost::sweep_orphan_carrier_mount_dirs()
{
    const std::wstring &user_sid = instance_.identity().user_sid_text;
    if (user_sid.empty()) return;
    std::wstring base_root;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (!test_carrier_fixture_root_.empty()) {
        base_root = test_carrier_fixture_root_;
    } else
#endif
    {
        if (!resolve_program_data_root_local(&base_root)) return;
    }
    while (!base_root.empty() && (base_root.back() == L'\\' || base_root.back() == L'/')) {
        base_root.pop_back();
    }
    if (base_root.empty()) return;

    const std::wstring carriers_dir = base_root + L"\\PlyFS-MountCarriers";
    const std::wstring v2_dir = carriers_dir + L"\\v2";
    const std::wstring user_dir = v2_dir + L"\\" + user_sid;
    const std::wstring mounts_dir = user_dir + L"\\mounts";
    if (!is_safe_regular_directory(carriers_dir) ||
        !is_safe_regular_directory(v2_dir) ||
        !is_safe_regular_directory(user_dir) ||
        !is_safe_regular_directory(mounts_dir)) {
        return;
    }

    std::vector<std::wstring> protected_ids;
    auto protect_hex = [&](const std::wstring &hex) {
        if (hex.empty()) return;
        std::wstring lower = hex;
        for (wchar_t &c : lower) c = static_cast<wchar_t>(std::towlower(c));
        protected_ids.push_back(std::move(lower));
    };
    for (const auto &rec : mount_records_) {
        if (!rec.mount_id_valid) continue;
        if (rec.inspection.disposition != fastfs::worker::WorkerSessionDisposition::Running) continue;
        protect_hex(runtime_id_hex(rec.mount_id));
    }
    {
        std::lock_guard<std::mutex> lock(mount_request_mutex_);
        for (const auto &b : bound_temporary_operations_) {
            protect_hex(runtime_id_hex(b.ref.mount_id));
        }
        for (const auto &req : mount_request_records_) {
            bool retired = false;
            for (const auto &ret : mount_request_retirements_) {
                if (fastfs_request_key_equal(&ret.request_key, &req.lease.request_key)) {
                    retired = true;
                    break;
                }
            }
            if (!retired && !fastfs_runtime_id_is_zero(&req.lease.mount_id)) {
                protect_hex(runtime_id_hex(req.lease.mount_id));
            }
        }
    }
    {
        std::lock_guard<std::mutex> lock(metadata_mutex_);
        for (const auto &meta : mount_metadata_) {
            if (meta.state == FASTFS_MOUNT_STATE_STARTING ||
                meta.state == FASTFS_MOUNT_STATE_READY ||
                meta.state == FASTFS_MOUNT_STATE_DRAINING) {
                std::wstring wid(meta.mount_id_hex.begin(), meta.mount_id_hex.end());
                protect_hex(wid);
            }
        }
    }

    WIN32_FIND_DATAW fd{};
    const std::wstring pattern = to_extended_path_local(mounts_dir) + L"\\*";
    HANDLE find = FindFirstFileExW(
        pattern.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 ||
            std::wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        const std::wstring name(fd.cFileName);
        if (!is_strict_32hex_mount_id_local(name)) continue;
        bool keep = false;
        for (const auto &pid : protected_ids) {
            if (name == pid) {
                keep = true;
                break;
            }
        }
        if (keep) continue;
        const std::wstring leaf_path = mounts_dir + L"\\" + name;
        if (!remove_plyfs_temp_mount_dir(mounts_dir, leaf_path, true, true)) {
            queue_pending_retired_leaf_cleanup(mounts_dir, leaf_path);
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

bool remove_retired_carrier_mount_dir(const std::wstring &expected_parent,
                                      const std::wstring &target_dir,
                                      bool allow_acl_unlock,
                                      bool require_exclusive_probe)
{
    return remove_plyfs_temp_mount_dir(
        expected_parent, target_dir, allow_acl_unlock, require_exclusive_probe);
}

bool ManagerHost::try_reuse_active_temporary_open(
    const std::wstring &wide_source,
    const fastfs_request_key &caller_key,
    OpenMountReply *reply)
{
    if (reply == nullptr) return false;
    const CanonicalSourceIdentity wanted = capture_canonical_source_identity(wide_source);
    if (!wanted.valid) return false;

    fastfs_mount_id matched_mount_id{};
    fastfs_request_key matched_key{};
    std::string matched_mount_point;
    uint32_t matched_state = FASTFS_MOUNT_STATE_FAILED;
    bool found = false;

    // 1. 检查活跃的用户会话临时 Worker
    {
        std::lock_guard<std::mutex> lock(mount_mutex_);
        for (const auto &worker : mount_workers_) {
            if (!worker || !worker->temporary_session || worker->user_mount_dir.empty()) {
                continue;
            }
            uint32_t st = FASTFS_MOUNT_STATE_FAILED;
            bool active = false;
            {
                std::lock_guard<std::mutex> slock(worker->state_mutex);
                st = worker->reply.mount_state;
                active = !worker->stopping && !worker->terminal &&
                         worker->stop_phase == MountStopPhase::None &&
                         (st == FASTFS_MOUNT_STATE_STARTING || st == FASTFS_MOUNT_STATE_READY);
            }
            if (!active) continue;
            if (GetFileAttributesW(worker->user_mount_dir.c_str()) == INVALID_FILE_ATTRIBUTES) {
                continue;
            }
            if (!canonical_source_identity_equal(wanted, worker->source_identity)) {
                continue;
            }
            std::string mnt_utf8;
            if (!utf8_text(worker->user_mount_dir, &mnt_utf8) || mnt_utf8.empty()) continue;
            matched_mount_id = worker->mount_id;
            matched_key = worker->request_key;
            matched_mount_point = std::move(mnt_utf8);
            matched_state = st;
            found = true;
            break;
        }
    }

    // 2. 检查活跃的 Service Bound Temporary 挂载
    if (!found) {
        std::vector<BoundTemporaryOperationRecord> bound_copy;
        {
            std::lock_guard<std::mutex> lock(mount_request_mutex_);
            bound_copy = bound_temporary_operations_;
        }
        std::lock_guard<std::mutex> mlock(metadata_mutex_);
        for (const auto &b : bound_copy) {
            if (b.leaf_path.empty() ||
                GetFileAttributesW(b.leaf_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                continue;
            }
            if (!canonical_source_identity_equal(wanted, b.source_identity)) {
                continue;
            }
            const std::string id_hex = mount_id_hex_utf8(b.ref.mount_id);
            for (const auto &meta : mount_metadata_) {
                if (meta.mount_id_hex != id_hex || meta.lifetime != "temporary") continue;
                if (meta.state != FASTFS_MOUNT_STATE_STARTING &&
                    meta.state != FASTFS_MOUNT_STATE_READY) {
                    continue;
                }
                std::string leaf_utf8;
                if (!utf8_text(b.leaf_path, &leaf_utf8) || leaf_utf8.empty()) continue;
                matched_mount_id = b.ref.mount_id;
                matched_key = b.ref.request_key;
                matched_mount_point = std::move(leaf_utf8);
                matched_state = meta.state;
                found = true;
                break;
            }
            if (found) break;
        }
    }

    if (!found) return false;
    {
        std::lock_guard<std::mutex> lock(metadata_mutex_);
        if (open_key_aliases_.size() >= 128) {
            open_key_aliases_.erase(open_key_aliases_.begin());
        }
        open_key_aliases_.push_back(OpenKeyAlias{caller_key, matched_key, matched_mount_id});
    }
    reply->facts.status = FASTFS_STATUS_OK;
    reply->facts.mount_state = matched_state;
    reply->facts.disposition = FASTFS_MANAGER_OPEN_MOUNT_REPLAYED;
    reply->facts.mount_id = matched_mount_id;
    reply->facts.request_key = caller_key;
    reply->mount_point = matched_mount_point;
    fastfs_wire_span_init(&reply->facts.mount_point, sizeof(reply->facts),
                          reply->mount_point.size());
    return true;
}

void ManagerHost::save_user_persistent_mount(const fastfs_mount_id &mount_id,
                                             const fastfs_request_key &key,
                                             const std::string &source_utf8,
                                             const std::string &mount_point_utf8,
                                             uint32_t frontend,
                                             uint64_t flags)
{
    if (runtime_paths_.root.empty()) return;
    const std::wstring store_path = runtime_paths_.root + L"\\user-persistent-mounts.v1.tsv";
    const std::string id_hex = mount_id_hex_utf8(mount_id);
    const std::string key_hex = request_key_hex_utf8(key);
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    std::string content;
    (void)read_text_file_utf8(store_path, &content);
    std::string out = "# plyfs-user-persistent-mounts-v1\n";
    size_t pos = 0;
    while (pos < content.size()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        std::string line = content.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = end + 1;
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_tsv_line(line);
        if (cols.size() >= 6 && cols[0] == id_hex) continue;
        out += line;
        out.push_back('\n');
    }
    out += id_hex + "\t" + key_hex + "\t" + std::to_string(frontend) + "\t" +
           std::to_string(static_cast<unsigned long long>(flags)) + "\t" +
           sanitize_tsv_field(source_utf8) + "\t" +
           sanitize_tsv_field(mount_point_utf8) + "\n";
    (void)write_text_file_atomic(store_path, out);
}

void ManagerHost::remove_user_persistent_mount(const fastfs_mount_id &mount_id)
{
    if (runtime_paths_.root.empty()) return;
    const std::wstring store_path = runtime_paths_.root + L"\\user-persistent-mounts.v1.tsv";
    const std::string id_hex = mount_id_hex_utf8(mount_id);
    std::lock_guard<std::mutex> lock(metadata_mutex_);
    std::string content;
    if (!read_text_file_utf8(store_path, &content)) return;
    std::string out = "# plyfs-user-persistent-mounts-v1\n";
    size_t remaining = 0;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        std::string line = content.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = end + 1;
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_tsv_line(line);
        if (cols.size() >= 6 && cols[0] == id_hex) continue;
        out += line;
        out.push_back('\n');
        ++remaining;
    }
    (void)write_text_file_atomic(store_path, out);
    if (remaining == 0 && instance_namespace_suffix_.empty() &&
        service_pipe_name_ == FASTFS_SERVICE_PIPE_NAME) {
        HKEY run_key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                          L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                          0, KEY_SET_VALUE, &run_key) == ERROR_SUCCESS) {
            (void)RegDeleteValueW(run_key, L"PlyFSManager");
            RegCloseKey(run_key);
        }
    }
}

void ManagerHost::ensure_manager_autostart_registered()
{
    if (!instance_namespace_suffix_.empty() ||
        service_pipe_name_ != FASTFS_SERVICE_PIPE_NAME) {
        return;
    }
    wchar_t exe_buf[MAX_PATH * 4]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_buf, static_cast<DWORD>(std::size(exe_buf)));
    if (len == 0 || len >= std::size(exe_buf)) return;
    const std::wstring exe_path(exe_buf, len);
    const size_t slash = exe_path.find_last_of(L"\\/");
    const std::wstring base = (slash == std::wstring::npos) ? exe_path : exe_path.substr(slash + 1);
    if (_wcsicmp(base.c_str(), L"plyfs-manager.exe") != 0) return;

    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return;
    }
    const std::wstring cmd = L"\"" + exe_path + L"\"";
    (void)RegSetValueExW(key, L"PlyFSManager", 0, REG_SZ,
                         reinterpret_cast<const BYTE *>(cmd.c_str()),
                         static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
}

void ManagerHost::restore_user_persistent_mounts()
{
    if (runtime_paths_.root.empty()) return;

    // 蓝屏/异常重启熔断检查：扫描 dokan-sessions/*.session，若上次开机活跃的 Dokany 挂载
    // 跨越系统重启仍残留，则触发熔断，避免登录后自动恢复立即再次引发蓝屏循环。
    const std::filesystem::path dokan_sessions_dir =
        std::filesystem::path(runtime_paths_.root) / L"dokan-sessions";
    const std::filesystem::path dokan_quarantine_file =
        std::filesystem::path(runtime_paths_.root) / L"dokan-quarantine.v1.txt";
    const auto boot_now = fastfs::security::capture_dokan_boot_snapshot();
    {
        std::error_code ec;
        if (std::filesystem::is_directory(dokan_sessions_dir, ec)) {
            for (const auto &it : std::filesystem::directory_iterator(dokan_sessions_dir, ec)) {
                if (ec) break;
                if (!it.is_regular_file(ec)) continue;
                (void)fastfs::security::inspect_dokan_active_session_and_trip(
                    it.path(), dokan_quarantine_file, boot_now);
            }
        }
    }
    const auto dokan_quarantine =
        fastfs::security::read_dokan_quarantine(dokan_quarantine_file);

    auto probe_winfsp_present_local = []() -> bool {
        return fastfs::security::probe_trusted_winfsp_runtime();
    };

    auto cleanup_dangling_dokan_mp_local = [](const std::wstring &mp) {
        if (mp.empty() || ((mp.size() == 2 || mp.size() == 3) && mp[1] == L':')) return;
        HANDLE rh = CreateFileW(
            mp.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (rh == INVALID_HANDLE_VALUE) return;
        const bool is_dokan = fastfs::security::is_dokan_volume_mount_point_handle(rh);
        CloseHandle(rh);
        if (!is_dokan) return;
        HANDLE live = CreateFileW(
            mp.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr);
        if (live != INVALID_HANDLE_VALUE) {
            CloseHandle(live);
            return;
        }
        if (RemoveDirectoryW(mp.c_str()) != FALSE) {
            (void)CreateDirectoryW(mp.c_str(), nullptr);
        }
    };

    auto probe_projfs_present_local = []() -> bool {
        wchar_t sys_dir[MAX_PATH + 1]{};
        const UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return false;
        const std::wstring dll = std::wstring(sys_dir) + L"\\ProjectedFSLib.dll";
        const std::wstring drv = std::wstring(sys_dir) + L"\\drivers\\prjflt.sys";
        const DWORD da = GetFileAttributesW(dll.c_str());
        const DWORD sa = GetFileAttributesW(drv.c_str());
        if (da == INVALID_FILE_ATTRIBUTES || (da & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
        if (sa == INVALID_FILE_ATTRIBUTES || (sa & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return true;
        SC_HANDLE svc = OpenServiceW(scm, L"prjflt", SERVICE_QUERY_CONFIG);
        bool ok = false;
        if (svc) {
            DWORD needed = 0;
            (void)QueryServiceConfigW(svc, nullptr, 0, &needed);
            if (needed > 0) {
                std::vector<BYTE> buf(needed);
                auto *cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buf.data());
                if (QueryServiceConfigW(svc, cfg, needed, &needed) != FALSE) {
                    ok = (cfg->dwStartType != SERVICE_DISABLED);
                }
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        return ok;
    };

    const bool winfsp_ready = probe_winfsp_present_local();
    const bool projfs_ready = probe_projfs_present_local();

    const std::wstring store_path = runtime_paths_.root + L"\\user-persistent-mounts.v1.tsv";
    std::string content;
    if (!read_text_file_utf8(store_path, &content)) return;

    // 登录后最多等待 5 秒让 Service registration 就绪
    for (int i = 0; i < 25; ++i) {
        if (!running_.load()) return;
        if (registration_snapshot().valid) break;
        if (stop_event_ != nullptr &&
            WaitForSingleObject(stop_event_, 200) == WAIT_OBJECT_0) {
            return;
        }
    }
    if (!running_.load() || !registration_snapshot().valid) return;

    size_t dokan_restored_count = 0;
    size_t pos = 0;
    while (pos < content.size() && running_.load()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        std::string line = content.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = end + 1;
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_tsv_line(line);
        if (cols.size() < 6) continue;
        fastfs_mount_id mid{};
        fastfs_request_key key{};
        if (!parse_mount_id_hex_utf8(cols[0], &mid) ||
            !parse_request_key_hex_utf8(cols[1], &key)) {
            continue;
        }
        const uint32_t frontend = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
        const uint64_t flags = static_cast<uint64_t>(std::strtoull(cols[3].c_str(), nullptr, 10));
        const std::string &src_utf8 = cols[4];
        const std::string &mnt_utf8 = cols[5];
        std::wstring wide_src, wide_mnt;
        if (!fastfs::worker::utf8_to_wide(src_utf8, &wide_src) ||
            !fastfs::worker::utf8_to_wide(mnt_utf8, &wide_mnt) ||
            wide_src.empty() || wide_mnt.empty()) {
            continue;
        }
        if (GetFileAttributesW(wide_src.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (GetFileAttributesW(wide_mnt.c_str()) == INVALID_FILE_ATTRIBUTES) {
            (void)CreateDirectoryW(wide_mnt.c_str(), nullptr);
        }
        // 已在运行则跳过
        bool already_active = false;
        {
            std::lock_guard<std::mutex> lock(mount_mutex_);
            for (const auto &w : mount_workers_) {
                if (w && fastfs_runtime_id_equal(&w->mount_id, &mid)) {
                    already_active = true;
                    break;
                }
            }
        }
        if (already_active) continue;

        const uint64_t effective_flags = flags == 0 ? FASTFS_MOUNT_FLAG_READ_ONLY : flags;
        const bool is_read_only = (effective_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0;
        uint32_t effective_frontend = frontend == 0
            ? fastfs::worker::resolve_configured_default_frontend_id(true)
            : frontend;
        const bool targets_dokan =
            effective_frontend == FASTFS_FRONTEND_DOKAN ||
            (effective_frontend == FASTFS_FRONTEND_AUTO && !winfsp_ready);

        if (dokan_quarantine.tripped && targets_dokan) {
            cleanup_dangling_dokan_mp_local(wide_mnt);
            if (winfsp_ready) {
                effective_frontend = FASTFS_FRONTEND_WINFSP;
            } else if (is_read_only && projfs_ready) {
                effective_frontend = FASTFS_FRONTEND_PROJFS;
                std::fprintf(
                    stderr,
                    "fastfs-manager: Dokany unclean-reboot quarantine active (%s); "
                    "temporarily falling back read-only mount '%s' to built-in ProjFS.\n"
                    "  Recommended: install WinFsp (https://winfsp.dev/rel/ or `winget install WinFsp.WinFsp`) "
                    "or update Dokany 2 (https://github.com/dokan-dev/dokany/releases).\n",
                    dokan_quarantine.reason.c_str(), mnt_utf8.c_str());
            } else {
                const std::string notice =
                    "PlyFS skipped auto-restoring Dokany persistent mount '" + mnt_utf8 + "' at login.\n"
                    "Reason: detected an unclean OS reboot / BSOD while a Dokany mount was active (" +
                    dokan_quarantine.reason + "). Skipping auto-mount prevents a reboot BSOD loop.\n"
                    "Any dangling Dokany mountpoint junction was safely cleaned.\n\n"
                    "Recommended next steps:\n"
                    "  1. Install WinFsp (recommended primary engine): https://winfsp.dev/rel/  (or: winget install WinFsp.WinFsp)\n"
                    "  2. Or update Dokany 2 to the latest release:    https://github.com/dokan-dev/dokany/releases  (or: winget install Dokan-dev.Dokany)\n"
                    "  3. To manually clear quarantine and retry Dokany after boot settles, remove:\n"
                    "     " + dokan_quarantine_file.string() + "\n";
                const std::filesystem::path notice_file =
                    std::filesystem::path(runtime_paths_.root) / L"dokan-quarantine-notice.txt";
                (void)fastfs::security::write_kv_file_atomic(notice_file, notice);
                std::fprintf(stderr, "fastfs-manager: %s", notice.c_str());
                continue;
            }
        }

        if (effective_frontend == FASTFS_FRONTEND_DOKAN && dokan_restored_count > 0) {
            if (stop_event_ != nullptr &&
                WaitForSingleObject(stop_event_, 500) == WAIT_OBJECT_0) {
                return;
            }
        }

        fastfs_mount_directory_identity_v1 dir_id{};
        fastfs_mount_directory_identity_v1_init(&dir_id);
        const fastfs_mount_directory_identity_v1 *dir_id_ptr = nullptr;
        HANDLE dh = CreateFileW(
            wide_mnt.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (dh != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION info{};
            if (GetFileInformationByHandle(dh, &info) != FALSE &&
                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                fastfs::contracts::capture_mount_directory_identity_from_handle(dh, &dir_id, nullptr)) {
                dir_id_ptr = &dir_id;
            }
            CloseHandle(dh);
        }
        fastfs_manager_mount_request req{};
        fastfs_manager_mount_request_init(&req);
        req.request_key = key;
        req.frontend = effective_frontend;
        req.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        req.flags = effective_flags;
        req.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
        const size_t base = sizeof(req);
        const size_t src_off = base;
        const size_t mnt_off = src_off + src_utf8.size();
        fastfs_wire_span_init(&req.source, src_off, src_utf8.size());
        fastfs_wire_span_init(&req.mount_point, mnt_off, mnt_utf8.size());
        std::vector<uint8_t> payload(mnt_off + mnt_utf8.size(), 0);
        std::memcpy(payload.data(), &req, sizeof(req));
        std::memcpy(payload.data() + src_off, src_utf8.data(), src_utf8.size());
        std::memcpy(payload.data() + mnt_off, mnt_utf8.data(), mnt_utf8.size());

        fastfs_manager_mount_reply reply{};
        fastfs_manager_mount_reply_init(&reply);
        if (start_local_mount_worker(nullptr, req, payload, &mid, dir_id_ptr,
                                     std::wstring(), false, &reply, true) &&
            reply.status == FASTFS_STATUS_OK) {
            if (effective_frontend == FASTFS_FRONTEND_DOKAN) {
                ++dokan_restored_count;
            }
            record_mount_metadata(mid, key, src_utf8, mnt_utf8, true, reply.mount_state);
            write_active_mounts_snapshot(nullptr);
        }
    }
}

} // namespace fastfs::manager
