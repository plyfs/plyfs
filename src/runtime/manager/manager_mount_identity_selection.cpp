/**
 * @file manager_mount_identity_selection.cpp
 *
 * FA06.11 §6.1：identity 选择规则实现（纯读取，不创建目录、不改 ACL）。
 */

#include "manager_mount_identity_selection.h"

#include <cstring>

namespace fastfs::manager {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

} // namespace

fastfs_status_t select_mount_directory_identity(
    const MountPointLeaseRegistry *leases,
    const fastfs_mount_id &mount,
    const fastfs_request_key &key,
    const std::wstring &mount_path,
    fastfs_mount_directory_identity_v1 *out,
    std::string *error)
{
    if (out == nullptr) {
        set_error(error, "identity 输出为空");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    fastfs_mount_directory_identity_v1_clear(out);
    if (error != nullptr) error->clear();

    if (leases != nullptr) {
        MountPointLeaseSnapshot snapshot{};
        const auto status = leases->snapshot(mount, key, &snapshot);
        if (status == FASTFS_STATUS_OK) {
            fastfs_mount_directory_identity_v1 identity{};
            fastfs_mount_directory_identity_v1_init(&identity);
            identity.volume_serial = snapshot.directory.volume_serial;
            std::memcpy(identity.file_id, snapshot.directory.file_id.data(),
                        sizeof(identity.file_id));
            if (!fastfs_mount_directory_identity_v1_is_valid(&identity)) {
                set_error(error, "租约捕获的目录 identity 不可用");
                return FASTFS_STATUS_INVALID_DATA;
            }
            *out = identity;
            return FASTFS_STATUS_OK;
        }
        if (status != FASTFS_STATUS_NOT_FOUND) {
            set_error(error, "租约查询失败");
            return status;
        }
    }

    if (mount_path.empty()) {
        set_error(error, "挂载点路径为空；不猜 identity");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    fastfs_mount_directory_identity_v1 captured{};
    std::string capture_error;
    if (!fastfs::contracts::capture_mount_directory_identity(
            mount_path, &captured, &capture_error)) {
        /*
         * 目录不存在 / 不可打开 / 是 reparse：显式 absent。
         * 不猜、不填零值伪装成"已校验"。
         */
        set_error(error, capture_error.c_str());
        return FASTFS_STATUS_OK;
    }
    *out = captured;
    return FASTFS_STATUS_OK;
}

} // namespace fastfs::manager
