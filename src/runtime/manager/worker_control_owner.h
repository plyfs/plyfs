/**
 * @file worker_control_owner.h
 *
 * FA10D 2-P0.2/P0.3：per-mount Worker control pipe 的单一读写 owner。
 *
 * owner 线程独占 Worker->Manager frame reader 和 outbound command writer。
 * public handler/lifecycle executor 只能把有界命令提交到 owner，不能直接
 * ReadFile/WriteFile 同一条 control pipe。
 */

#ifndef FASTFS_WORKER_CONTROL_OWNER_H
#define FASTFS_WORKER_CONTROL_OWNER_H

#include "../worker/mount_worker_protocol.h"

#include <windows.h>

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

namespace fastfs::manager {

enum class WorkerControlReadResult : uint32_t {
    FrameReceived = 0,
    Disconnected = 1,
    ProtocolError = 2,
    Stopped = 3
};

struct WorkerControlFrame final {
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;
};

/*
 * 一个 MountRuntime 一个 owner。该类不拥有 control_pipe；句柄的创建、
 * close 和最终 reclaim 仍由 MountRuntime 生命周期 executor 管理。
 */
class WorkerControlOwner final {
public:
    WorkerControlOwner(HANDLE control_pipe,
                       HANDLE cancel_event,
                       DWORD expected_worker_pid);
    ~WorkerControlOwner();

    WorkerControlOwner(const WorkerControlOwner &) = delete;
    WorkerControlOwner &operator=(const WorkerControlOwner &) = delete;

    /*
     * 登记一个未来 response 的 request_id。当前 Manager 尚未打开 public
     * RUN，但 owner 先冻结 request-correlated demux 合同。
     */
    bool expect_response(uint32_t message_type,
                         const fastfs_runtime_id &request_id);

    /* 由 public RUN 调用；返回前只表示完整命令已进入 owner 队列。 */
    bool submit_run_until(const std::vector<uint8_t> &payload,
                          ULONGLONG deadline_ms,
                          fastfs_runtime_id *private_request_id);

    /*
     * 断线后由同一个 owner 交接替代管道；pending response 不被清空。
     * 调用方负责在交接前关闭旧句柄，并保证 replacement_pipe 已完成
     * reconnect proof。
     */
    bool rebind_control_pipe(HANDLE replacement_pipe,
                             DWORD expected_worker_pid);

    /*
     * 使用原 private request id 重发仍处于 InFlight 的 RUN。该入口只允许
     * reconnect recovery 调用，避免生成第二个 Manager ledger ticket。
     */
    bool retry_run_until(const fastfs_runtime_id &private_request_id,
                         const std::vector<uint8_t> &payload,
                         ULONGLONG deadline_ms);

    /* 由 public RUN 等待对应 response；不会在 public handler 中直接读 pipe。 */
    bool wait_run_until(const fastfs_runtime_id &private_request_id,
                        ULONGLONG deadline_ms,
                        WorkerControlFrame *response);

    /*
     * lifecycle executor 只调用此入口；STOP 通过 owner 的有界 outbound
     * queue 发送，返回值表示完整 frame 是否已在 deadline 前写出。
     */
    bool enqueue_stop_until(ULONGLONG deadline_ms,
                            fastfs_runtime_id *request_id = nullptr);

    /* 只有 owner monitor 线程调用；该函数也是 Worker pipe 的唯一 reader。 */
    WorkerControlReadResult read_next(WorkerControlFrame *out);

private:
    enum class IoResult : uint32_t {
        Ok = 0,
        Disconnected = 1,
        Failed = 2,
        Stopped = 3
    };

    struct PendingResponse final {
        uint32_t message_type = 0;
        fastfs_runtime_id request_id{};
        std::mutex mutex;
        std::condition_variable condition;
        bool waitable = false;
        bool command_completed = false;
        bool command_succeeded = false;
        bool response_completed = false;
        WorkerControlFrame frame{};
    };

    struct OutboundCommand final {
        fastfs_ipc_frame_header header{};
        std::vector<uint8_t> payload;
        ULONGLONG deadline_ms = 0;
        std::shared_ptr<PendingResponse> response;
        std::mutex mutex;
        std::condition_variable condition;
        bool completed = false;
        bool succeeded = false;
        bool cancelled = false;
    };

    static bool is_disconnected_error(DWORD error) noexcept;
    static bool is_response_message(uint32_t message_type) noexcept;
    static bool random_request_id(fastfs_runtime_id *out);

    IoResult read_bytes(void *buffer, size_t size);
    bool write_bytes_until(const void *buffer,
                           size_t size,
                           ULONGLONG deadline_ms);
    bool write_frame_until(const OutboundCommand &command);
    bool flush_outbound();
    void complete_command(const std::shared_ptr<OutboundCommand> &command,
                          bool succeeded);
    bool register_pending_response(
        const std::shared_ptr<PendingResponse> &pending);
    void remove_pending_response(
        const std::shared_ptr<PendingResponse> &pending);
    bool consume_expected_response(const WorkerControlFrame &frame);
    void fail_pending_responses();
    WorkerControlReadResult classify_frame(
        const WorkerControlFrame &frame);

    HANDLE control_pipe_ = INVALID_HANDLE_VALUE;
    HANDLE cancel_event_ = nullptr;
    DWORD expected_worker_pid_ = 0;
    HANDLE command_event_ = nullptr;
    std::mutex command_mutex_;
    std::deque<std::shared_ptr<OutboundCommand>> commands_;
    std::shared_ptr<OutboundCommand> stop_command_;
    std::mutex pending_mutex_;
    std::vector<std::shared_ptr<PendingResponse>> pending_responses_;
    std::mutex write_mutex_;
};

} // namespace fastfs::manager

#endif /* FASTFS_WORKER_CONTROL_OWNER_H */
