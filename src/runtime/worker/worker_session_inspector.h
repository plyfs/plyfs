/**
 * @file worker_session_inspector.h
 *
 * FA05-I02B Worker session 事实读取和保守身份检查。
 *
 * 本模块只验证已经发布的 worker.json 及其对应进程，不执行 reconnect、claim 或删除。
 * 无法证明身份时必须保留现场，由上层把结果当作 orphan/untrusted 处理。
 */

#ifndef FASTFS_WORKER_SESSION_INSPECTOR_H
#define FASTFS_WORKER_SESSION_INSPECTOR_H

#include "worker_session.h"

#include <windows.h>

#include <cstdint>
#include <string>

namespace fastfs::worker {

struct WorkerSessionSnapshot final {
    uint32_t schema_version = 0;
    uint32_t layout_version = 0;
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    DWORD process_id = 0;
    uint64_t process_creation_time = 0;
    std::string user_sid;
    DWORD session_id = static_cast<DWORD>(-1);
    std::wstring executable_path;
    DWORD executable_volume_serial = 0;
    uint64_t executable_file_id = 0;
    std::wstring control_pipe;
    uint32_t protocol_version = 0;
    uint32_t state = 0;
    uint32_t phase = 0;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    bool registration_valid = false;
    uint64_t service_epoch = 0;
    bool view_id_valid = false;
    bool generation_id_valid = false;
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    fastfs_worker_descriptor_ref descriptor{};

    bool is_valid() const noexcept;
};

enum class WorkerSessionDisposition : uint32_t {
    Untrusted = 1,
    Running = 2,
    Dead = 3,
    Terminal = 4,
    Orphaned = 5
};

struct WorkerSessionInspection final {
    WorkerSessionSnapshot snapshot;
    WorkerSessionDisposition disposition = WorkerSessionDisposition::Untrusted;
    bool process_identity_match = false;
};

/* 只读取 bounded worker.json；expected_mount_id 必须与目录和文件同时匹配。 */
bool read_worker_session_state(const WorkerSessionPaths &paths,
                               const fastfs_mount_id &expected_mount_id,
                               WorkerSessionSnapshot *out,
                               fastfs_status_t *status,
                               std::string *error);

/*
 * 在当前进程之外发布的 worker.json 事实上重开固定 view/generation 路径，
 * 并核对完整 immutable artifact 的 descriptor reference；不执行 claim/reconnect。
 */
bool verify_worker_descriptor_reference(const WorkerSessionPaths &paths,
                                        const WorkerSessionSnapshot &snapshot,
                                        fastfs_status_t *status,
                                        std::string *error);

/*
 * expected_user_sid/session_id 由 Manager 从自身 OS token 捕获；空 SID 或 -1 只适合
 * 单元测试。返回 true 表示检查过程完成；Orphaned/Dead 不是函数失败，而是可处理事实。
 */
bool inspect_worker_session(const WorkerSessionPaths &paths,
                            const fastfs_mount_id &expected_mount_id,
                            const std::string &expected_user_sid,
                            DWORD expected_session_id,
                            WorkerSessionInspection *out,
                            fastfs_status_t *status,
                            std::string *error);

const char *worker_session_disposition_name(
    WorkerSessionDisposition disposition) noexcept;

} // namespace fastfs::worker

#endif /* FASTFS_WORKER_SESSION_INSPECTOR_H */
