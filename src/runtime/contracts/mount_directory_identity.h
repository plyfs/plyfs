/**
 * @file mount_directory_identity.h
 *
 * FA06.11 §6.1：挂载点目录 identity 的捕获与比对。
 *
 * 本模块只负责三件事：
 *   1. 按 128-bit FileIdInfo 形状捕获目录 identity（volume serial u64 +
 *      128-bit file id）；
 *   2. 在打开目录时拒绝 reparse point，避免把链接目标当成挂载点本身；
 *   3. 比对"计划里带的 identity"与"当前目录的 identity"。
 *
 * 它不做 ACL 判定、不创建目录、不修改目录，也不放宽任何权限判定；ACL 与
 * provider 语义属于 readonly provider 合同（FA06.11 §6.3）。capture 与 verify
 * 都只读，不产生持久状态。
 */

#ifndef FASTFS_MOUNT_DIRECTORY_IDENTITY_H
#define FASTFS_MOUNT_DIRECTORY_IDENTITY_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <windows.h>

#include <string>

namespace fastfs::contracts {

/*
 * 捕获目录 identity。
 *
 * - 目录必须已存在且可打开（FILE_FLAG_BACKUP_SEMANTICS）；
 * - reparse point 一律拒绝：挂载点不能是链接/junction 的落点；
 * - 文件 id 必须非零；volume serial 为 0 视为捕获失败（不是"合法 identity"）。
 *
 * 失败时 out 被清空为"无 identity"形状，error 只用于本地诊断。
 */
bool capture_mount_directory_identity(const std::wstring &path,
                                      fastfs_mount_directory_identity_v1 *out,
                                      std::string *error);

/*
 * 在已打开的目录句柄上捕获 identity；调用方负责句柄生命周期。
 * 供"需要同时持有目录句柄以阻止替换"的调用点使用。
 *
 * allow_managed_mount_root 默认 false（fail-closed）：挂载前所有路径均严格拒绝
 * 任何 reparse point；仅挂载后对受管挂载根复核时允许传 true，此时也仅放行
 * ProjFS 虚拟化根与经过校验的 Dokan 卷联接（仍拒绝任意用户目录联接/符号链接）。
 */
bool capture_mount_directory_identity_from_handle(
    HANDLE directory,
    fastfs_mount_directory_identity_v1 *out,
    std::string *error,
    bool allow_managed_mount_root = false);

/*
 * 重开目录并比对 identity：目录被替换、变成 reparse 或 identity 不一致时
 * 返回 false。这是 Worker 在 frontend mount 前的唯一判定入口。
 */
bool verify_mount_directory_identity(const std::wstring &path,
                                     const fastfs_mount_directory_identity_v1 &expected,
                                     std::string *error);

} // namespace fastfs::contracts

#endif /* FASTFS_MOUNT_DIRECTORY_IDENTITY_H */
