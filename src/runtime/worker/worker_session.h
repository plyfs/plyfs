/**
 * @file worker_session.h
 *
 * FA05-I02A Worker session 目录和 worker.json 事实状态。
 *
 * 本模块只负责当前 Worker 的身份快照和原子状态发布，不执行恢复、orphan 清理或 Manager 控制。
 * registration token 永远不落盘；view/generation 只记录 Worker 已 pin 的 verified descriptor。
 */

#ifndef FASTFS_WORKER_SESSION_H
#define FASTFS_WORKER_SESSION_H

#include "mount_worker_protocol.h"

#include <cstdint>
#include <string>

namespace fastfs::worker {

struct WorkerSessionPaths final {
    std::wstring runtime_root;
    std::wstring sessions_root;
    std::wstring session_root;
    std::wstring worker_state_path;

    bool is_valid() const noexcept;
};

struct WorkerViewIdentity final {
    bool valid = false;
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    fastfs_worker_descriptor_ref descriptor{};
};

/* 与 Manager 共用 FASTFS_MANAGER_RUNTIME_ROOT 和默认 LOCALAPPDATA 根。 */
bool resolve_worker_session_paths(const fastfs_mount_id &mount_id,
                                  WorkerSessionPaths *out,
                                  fastfs_status_t *status,
                                  std::string *error);

/* Service-owned Worker 可显式使用受保护的机器级 runtime root，不依赖用户环境变量。 */
bool resolve_worker_session_paths(const std::wstring &runtime_root,
                                  const fastfs_mount_id &mount_id,
                                  WorkerSessionPaths *out,
                                  fastfs_status_t *status,
                                  std::string *error);

/* 首次创建 session 目录；已存在的 mount_id 必须交给后续恢复流程处理。 */
bool ensure_worker_session_paths(const WorkerSessionPaths &paths,
                                 fastfs_status_t *status,
                                 std::string *error);

/*
 * 在 Service 已经以旧 PID/create-time 证明 ExactDead、并完成 durable
 * owner fence 后，退休该 mount 的旧 session 目录，允许 replacement
 * Worker 使用同一 runtime root 创建新 session。目录树中任何 reparse
 * point 或无法删除的对象都会 fail closed；本函数不负责判断进程是否
 * 已死亡，调用方必须先完成该证明。
 */
bool retire_worker_session_after_exact_death(
    const WorkerSessionPaths &paths,
    fastfs_status_t *status,
    std::string *error);

/* 写入当前 Worker 的可恢复事实；不写 registration token 或秘密。 */
bool write_worker_session_state(const WorkerSessionPaths &paths,
                                const fastfs_mount_id &mount_id,
                                const fastfs_worker_id &worker_id,
                                const std::wstring &control_pipe_name,
                                uint32_t state,
                                uint32_t phase,
                                fastfs_status_t status,
                                bool registration_valid,
                                uint64_t service_epoch,
                                const WorkerViewIdentity *view_identity,
                                std::string *error);

/* 旧的 session 测试/调用保持零 descriptor 语义；新 Worker 调用上面的显式重载。 */
inline bool write_worker_session_state(const WorkerSessionPaths &paths,
                                       const fastfs_mount_id &mount_id,
                                       const fastfs_worker_id &worker_id,
                                       const std::wstring &control_pipe_name,
                                       uint32_t state,
                                       uint32_t phase,
                                       fastfs_status_t status,
                                       bool registration_valid,
                                       uint64_t service_epoch,
                                       std::string *error)
{
    return write_worker_session_state(paths, mount_id, worker_id,
                                      control_pipe_name, state, phase, status,
                                      registration_valid, service_epoch,
                                      nullptr, error);
}

} // namespace fastfs::worker

#endif /* FASTFS_WORKER_SESSION_H */
