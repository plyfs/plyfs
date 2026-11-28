/**
 * @file worker_reconnect_server.h
 *
 * FA05-I02B Manager 侧 Worker private pipe reconnect server。
 */

#ifndef FASTFS_WORKER_RECONNECT_SERVER_H
#define FASTFS_WORKER_RECONNECT_SERVER_H

#include "manager_instance.h"
#include "../worker/worker_session_inspector.h"

#include <windows.h>

#include <cstdint>
#include <string>

namespace fastfs::manager {

struct WorkerReconnectServerResult final {
    bool pipe_connected = false;
    bool handshake_completed = false;
    uint32_t process_id = 0;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    fastfs_worker_status final_status{};
};

/*
 * 创建并持有一个 Worker private pipe，直到 stop_event 被置位或客户端断开。函数只处理
 * reconnect proof 和一个 RECONNECT 命令，不读取文件、不执行 claim、不续用旧 token。
 */
bool run_worker_reconnect_server(
    const fastfs::worker::WorkerSessionSnapshot &snapshot,
    const UserSessionIdentity &identity,
    HANDLE stop_event,
    HANDLE handshake_event,
    WorkerReconnectServerResult *out,
    std::string *error,
    HANDLE completion_event = nullptr,
    /* 非空时把完成 proof 后的 pipe 句柄移交给 active owner；调用方负责 close。 */
    HANDLE *accepted_control_pipe = nullptr);

} // namespace fastfs::manager

#endif /* FASTFS_WORKER_RECONNECT_SERVER_H */
