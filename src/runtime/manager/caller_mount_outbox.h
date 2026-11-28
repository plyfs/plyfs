/**
 * @file caller_mount_outbox.h
 *
 * Caller-owned immutable intent store for persistent Manager MOUNT requests.
 * The outbox is the caller-side source of truth for persistent MOUNT replay.
 * It records intent and identity only; Service acceptance/READY/REMOVE facts
 * are obtained through authenticated Manager/Service status/control paths.
 */

#ifndef FASTFS_CALLER_MOUNT_OUTBOX_H
#define FASTFS_CALLER_MOUNT_OUTBOX_H

#include "manager_instance.h"
#include "manager_runtime.h"

#include <string>
#include <vector>

namespace fastfs::manager {

struct CallerMountOutboxEntry final {
    fastfs_runtime_id operation_id{};
    fastfs_request_key request_key{};
    /* Stable Service/catalog resource identity; independent of operation ID. */
    fastfs_mount_id persistent_mount_id{};
    /* Initial persistent MOUNT creates a new mount; updates need another API. */
    uint64_t expected_catalog_revision = 0;
    /* Intent is the exact MOUNT payload with request-key IDs and generated mount ID zeroed. */
    std::vector<uint8_t> immutable_intent;
    /* Exact public MOUNT payload to replay after caller process recovery. */
    std::vector<uint8_t> mount_payload;
};

enum class CallerMountOutboxPrepareStatus {
    Created,
    Replayed,
    Conflict,
    Failed
};

/* operation_id is 32 hexadecimal digits; upper and lower case are accepted. */
bool parse_caller_mount_operation_id(const std::string &text,
                                    fastfs_runtime_id *operation_id,
                                    std::string *error);
std::string caller_mount_operation_id_hex(
    const fastfs_runtime_id &operation_id);

/*
 * Atomically create or load one immutable operation. A replay with the same
 * operation ID and intent returns the originally published request key and
 * exact payload; a different intent is a conflict. Callers must not send the
 * request until this function reports Created or Replayed.
 */
CallerMountOutboxPrepareStatus prepare_caller_mount_outbox(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_runtime_id &operation_id,
    const fastfs_request_key &proposed_request_key,
    const std::vector<uint8_t> &immutable_intent,
    const std::vector<uint8_t> &mount_payload,
    CallerMountOutboxEntry *entry,
    std::string *error);

/*
 * Build the product's readonly ProjFS persistent MOUNT candidate, atomically
 * store it, and return the previously stored exact payload on replay. The
 * caller supplies its per-process Manager client ID; request ID and persistent
 * mount ID are generated/retained by the outbox.
 */
CallerMountOutboxPrepareStatus prepare_caller_persistent_mount_outbox(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_runtime_id &operation_id,
    const fastfs_runtime_id &client_id,
    const std::string &source_utf8,
    const std::string &mount_point_utf8,
    fastfs_runtime_capabilities_t required_capabilities,
    CallerMountOutboxEntry *entry,
    std::string *error,
    /* FA10 第 2 票：per-mount reparse 策略覆盖位（只允许策略位）。 */
    uint64_t extra_mount_flags = 0);

/* Load an already-published entry without changing or retiring it. */
bool load_caller_mount_outbox(const ManagerRuntimePaths &paths,
                              const UserSessionIdentity &identity,
                              const fastfs_runtime_id &operation_id,
                              CallerMountOutboxEntry *entry,
                              std::string *error);

/*
 * 按稳定 persistent mount ID 查找 caller 自己的 outbox。该路径只读、
 * 只遍历已经通过 owner/protected-DACL 校验的 outbox 目录；发现多个
 * operation 同时指向同一 mount ID 时 fail closed。
 */
bool load_caller_mount_outbox_by_mount_id(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_mount_id &persistent_mount_id,
    CallerMountOutboxEntry *entry,
    std::string *error);

/* 只读 LIST 索引：无 outbox 返回空；不创建目录或修复 owner/DACL。
 * 本地身份不代表 Service 已受理或 READY，不向公开 LIST 泄露请求 key。 */
struct CallerMountControl final {
    fastfs_mount_id mount_id{};
    fastfs_request_key request_key{};
};
bool scan_caller_mount_controls(
    const ManagerRuntimePaths &paths, const UserSessionIdentity &identity,
    std::vector<CallerMountControl> *out, std::string *error,
    size_t limit = FASTFS_MANAGER_MAX_MOUNTS);

} // namespace fastfs::manager

#endif /* FASTFS_CALLER_MOUNT_OUTBOX_H */
