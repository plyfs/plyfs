/**
 * @file mount_directory_identity.cpp
 *
 * FA06.11 §6.1：目录 identity 的捕获与比对实现。
 *
 * 只读 Win32 调用：CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)、
 * GetFileInformationByHandle(拒绝 reparse)、GetFileInformationByHandleEx(
 * FileIdInfo)。不写文件、不改 ACL、不创建目录。
 */

#include "mount_directory_identity.h"
#include "../security/volume_mount_reparse.h"

#include <cstring>

namespace fastfs::contracts {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

} // namespace

bool capture_mount_directory_identity_from_handle(
    HANDLE directory,
    fastfs_mount_directory_identity_v1 *out,
    std::string *error,
    bool allow_managed_mount_root)
{
    if (out == nullptr) return false;
    fastfs_mount_directory_identity_v1_clear(out);
    if (directory == nullptr || directory == INVALID_HANDLE_VALUE) {
        set_error(error, "directory handle is invalid");
        return false;
    }

    BY_HANDLE_FILE_INFORMATION attributes{};
    if (GetFileInformationByHandle(directory, &attributes) == FALSE) {
        set_error(error, "cannot read directory attributes");
        return false;
    }
    if ((attributes.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        /* 挂载前一律拒绝 reparse/junction；仅挂载后复核受管挂载根时，
         * 允许 ProjFS 虚拟化根或已校验的 Dokan 卷联接（底层 NTFS 目录
         * 128-bit FileIdInfo 在挂载期间保持不变）。 */
        if (!allow_managed_mount_root ||
            !fastfs::security::is_managed_mount_root_reparse_handle(directory)) {
            set_error(error, "mount point is a reparse point");
            return false;
        }
    }
    if ((attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        set_error(error, "mount point is not a directory");
        return false;
    }

    FILE_ID_INFO file_id{};
    if (GetFileInformationByHandleEx(directory, FileIdInfo, &file_id,
                                     sizeof(file_id)) == FALSE) {
        set_error(error, "cannot read 128-bit FileIdInfo");
        return false;
    }

    fastfs_mount_directory_identity_v1 captured{};
    fastfs_mount_directory_identity_v1_init(&captured);
    captured.volume_serial = file_id.VolumeSerialNumber;
    std::memcpy(captured.file_id, file_id.FileId.Identifier,
                sizeof(captured.file_id));
    if (!fastfs_mount_directory_identity_v1_is_valid(&captured)) {
        fastfs_mount_directory_identity_v1_clear(out);
        set_error(error, "captured directory identity is empty");
        return false;
    }
    *out = captured;
    set_error(error, "");
    return true;
}

bool capture_mount_directory_identity(const std::wstring &path,
                                      fastfs_mount_directory_identity_v1 *out,
                                      std::string *error)
{
    if (out == nullptr) return false;
    fastfs_mount_directory_identity_v1_clear(out);
    if (path.empty()) {
        set_error(error, "mount point path is empty");
        return false;
    }
    HANDLE directory = CreateFileW(
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        set_error(error, "cannot open mount point directory");
        return false;
    }
    const bool captured = capture_mount_directory_identity_from_handle(
        directory, out, error);
    CloseHandle(directory);
    return captured;
}

bool verify_mount_directory_identity(
    const std::wstring &path,
    const fastfs_mount_directory_identity_v1 &expected,
    std::string *error)
{
    if (!fastfs_mount_directory_identity_v1_is_valid(&expected)) {
        /* 没有 identity 事实时必须显式拒绝，不得当作校验通过。 */
        set_error(error, "mount plan does not carry a directory identity");
        return false;
    }
    if (path.empty()) {
        set_error(error, "mount point path is empty");
        return false;
    }
    /*
     * 不带 FILE_SHARE_DELETE 打开：持有句柄期间目录不能被删除或替换，
     * 比对与随后的挂载落在同一个目录对象上。
     */
    HANDLE directory = CreateFileW(
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        set_error(error, "cannot open mount point for identity verification");
        return false;
    }
    fastfs_mount_directory_identity_v1 observed{};
    const bool captured = capture_mount_directory_identity_from_handle(
        directory, &observed, error);
    CloseHandle(directory);
    if (!captured) return false;
    if (!fastfs_mount_directory_identity_v1_equal(&expected, &observed)) {
        set_error(error, "mount point identity does not match the plan");
        return false;
    }
    set_error(error, "");
    return true;
}

} // namespace fastfs::contracts
