#include "worker_control_owner.h"

#include <bcrypt.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace fastfs::manager {
namespace {

constexpr size_t k_max_pending_responses = 64;
constexpr size_t k_max_outbound_commands = 8;

bool response_flags_are_valid(const fastfs_ipc_frame_header &header,
                              bool allow_error)
{
    const uint32_t allowed = FASTFS_IPC_FRAME_FLAG_RESPONSE |
        (allow_error ? FASTFS_IPC_FRAME_FLAG_ERROR : 0u);
    return (header.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 &&
           (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 &&
           (header.flags & ~allowed) == 0;
}

} // namespace

WorkerControlOwner::WorkerControlOwner(HANDLE control_pipe,
                                       HANDLE cancel_event,
                                       DWORD expected_worker_pid)
    : control_pipe_(control_pipe),
      cancel_event_(cancel_event),
      expected_worker_pid_(expected_worker_pid)
{
    command_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (command_event_ == nullptr) {
        throw std::runtime_error("Worker control owner command event creation failed");
    }
}

WorkerControlOwner::~WorkerControlOwner()
{
    fail_pending_responses();
    if (command_event_ != nullptr) {
        CloseHandle(command_event_);
        command_event_ = nullptr;
    }
}

bool WorkerControlOwner::is_disconnected_error(DWORD error) noexcept
{
    return error == ERROR_BROKEN_PIPE ||
           error == ERROR_PIPE_NOT_CONNECTED ||
           error == ERROR_NO_DATA ||
           error == ERROR_HANDLE_EOF;
}

bool WorkerControlOwner::is_response_message(uint32_t message_type) noexcept
{
    return message_type == FASTFS_WORKER_MESSAGE_RUN ||
           message_type == FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
           message_type == FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE;
}

bool WorkerControlOwner::random_request_id(fastfs_runtime_id *out)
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

bool WorkerControlOwner::expect_response(
    uint32_t message_type,
    const fastfs_runtime_id &request_id)
{
    if (!is_response_message(message_type) ||
        !fastfs_runtime_id_is_valid(&request_id) ||
        fastfs_runtime_id_is_zero(&request_id)) {
        return false;
    }
    std::shared_ptr<PendingResponse> pending;
    try {
        pending = std::make_shared<PendingResponse>();
    } catch (...) {
        return false;
    }
    pending->message_type = message_type;
    pending->request_id = request_id;
    return register_pending_response(pending);
}

bool WorkerControlOwner::register_pending_response(
    const std::shared_ptr<PendingResponse> &pending)
{
    if (pending == nullptr) return false;
    std::lock_guard<std::mutex> lock(pending_mutex_);
    if (pending_responses_.size() >= k_max_pending_responses) return false;
    for (const auto &existing : pending_responses_) {
        if (existing != nullptr &&
            fastfs_runtime_id_equal(&existing->request_id,
                                    &pending->request_id)) {
            return false;
        }
    }
    pending_responses_.push_back(pending);
    return true;
}

void WorkerControlOwner::remove_pending_response(
    const std::shared_ptr<PendingResponse> &pending)
{
    if (pending == nullptr) return;
    std::lock_guard<std::mutex> lock(pending_mutex_);
    for (auto it = pending_responses_.begin();
         it != pending_responses_.end(); ++it) {
        if (*it == pending) {
            pending_responses_.erase(it);
            return;
        }
    }
}

bool WorkerControlOwner::submit_run_until(
    const std::vector<uint8_t> &payload,
    ULONGLONG deadline_ms,
    fastfs_runtime_id *private_request_id)
{
    if (private_request_id == nullptr ||
        payload.size() < sizeof(fastfs_worker_run_request) ||
        payload.size() > FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES ||
        control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        command_event_ == nullptr || GetTickCount64() >= deadline_ms) {
        return false;
    }

    std::shared_ptr<PendingResponse> pending;
    std::shared_ptr<OutboundCommand> command;
    try {
        pending = std::make_shared<PendingResponse>();
        command = std::make_shared<OutboundCommand>();
        pending->message_type = FASTFS_WORKER_MESSAGE_RUN;
        if (!random_request_id(&pending->request_id)) return false;
        fastfs_ipc_frame_header_init(&command->header);
        command->header.message_type = FASTFS_WORKER_MESSAGE_RUN;
        command->header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        command->header.request_id = pending->request_id;
        command->header.payload_size = payload.size();
        command->payload = payload;
        command->deadline_ms = deadline_ms;
        command->response = pending;
        pending->waitable = true;
    } catch (...) {
        return false;
    }

    if (!register_pending_response(pending)) return false;
    {
        std::lock_guard<std::mutex> lock(command_mutex_);
        if (commands_.size() >= k_max_outbound_commands) {
            remove_pending_response(pending);
            return false;
        }
        commands_.push_back(command);
        SetEvent(command_event_);
    }
    *private_request_id = pending->request_id;
    return true;
}

bool WorkerControlOwner::rebind_control_pipe(
    HANDLE replacement_pipe,
    DWORD expected_worker_pid)
{
    if (replacement_pipe == nullptr ||
        replacement_pipe == INVALID_HANDLE_VALUE ||
        expected_worker_pid == 0) {
        return false;
    }
    control_pipe_ = replacement_pipe;
    expected_worker_pid_ = expected_worker_pid;
    return true;
}

bool WorkerControlOwner::retry_run_until(
    const fastfs_runtime_id &private_request_id,
    const std::vector<uint8_t> &payload,
    ULONGLONG deadline_ms)
{
    if (!fastfs_runtime_id_is_valid(&private_request_id) ||
        fastfs_runtime_id_is_zero(&private_request_id) ||
        payload.size() < sizeof(fastfs_worker_run_request) ||
        payload.size() > FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES ||
        control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        command_event_ == nullptr || GetTickCount64() >= deadline_ms) {
        return false;
    }

    std::shared_ptr<PendingResponse> pending;
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        for (const auto &candidate : pending_responses_) {
            if (candidate != nullptr && candidate->waitable &&
                fastfs_runtime_id_equal(&candidate->request_id,
                                        &private_request_id)) {
                pending = candidate;
                break;
            }
        }
    }
    if (pending == nullptr) return false;

    std::shared_ptr<OutboundCommand> command;
    try {
        command = std::make_shared<OutboundCommand>();
        fastfs_ipc_frame_header_init(&command->header);
        command->header.message_type = FASTFS_WORKER_MESSAGE_RUN;
        command->header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        command->header.request_id = private_request_id;
        command->header.payload_size = payload.size();
        command->payload = payload;
        command->deadline_ms = deadline_ms;
        command->response = pending;
    } catch (...) {
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(pending->mutex);
        if (pending->response_completed) return false;
        pending->command_completed = false;
        pending->command_succeeded = false;
    }
    {
        std::lock_guard<std::mutex> lock(command_mutex_);
        if (stop_command_ != nullptr || commands_.size() >= k_max_outbound_commands) {
            return false;
        }
        for (const auto &queued : commands_) {
            if (queued != nullptr && queued->response == pending) return true;
        }
        commands_.push_back(command);
        SetEvent(command_event_);
    }
    return true;
}

bool WorkerControlOwner::wait_run_until(
    const fastfs_runtime_id &private_request_id,
    ULONGLONG deadline_ms,
    WorkerControlFrame *response)
{
    if (response == nullptr ||
        !fastfs_runtime_id_is_valid(&private_request_id) ||
        fastfs_runtime_id_is_zero(&private_request_id) ||
        GetTickCount64() >= deadline_ms) {
        return false;
    }

    std::shared_ptr<PendingResponse> pending;
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        for (const auto &candidate : pending_responses_) {
            if (candidate != nullptr && candidate->waitable &&
                fastfs_runtime_id_equal(&candidate->request_id,
                                        &private_request_id)) {
                pending = candidate;
                break;
            }
        }
    }
    if (pending == nullptr) return false;

    std::unique_lock<std::mutex> lock(pending->mutex);
    /* command 写入失败可能只是旧 control pipe 已断开；reconnect owner
     * 会在同一个 pending ticket 上重发。只有 response、显式 cancel 或
     * deadline 才结束此等待，避免把“已受理 RUN”误报为已取消。 */
    while (!pending->response_completed) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline_ms) {
            lock.unlock();
            remove_pending_response(pending);
            return false;
        }
        const ULONGLONG remaining = deadline_ms - now;
        const auto wait_for = std::chrono::milliseconds(
            static_cast<long long>(std::min<ULONGLONG>(remaining, 1000)));
        if (pending->condition.wait_for(lock, wait_for) ==
                std::cv_status::timeout &&
            GetTickCount64() >= deadline_ms) {
            lock.unlock();
            remove_pending_response(pending);
            return false;
        }
    }
    if (!pending->response_completed) {
        lock.unlock();
        remove_pending_response(pending);
        return false;
    }
    *response = pending->frame;
    lock.unlock();
    remove_pending_response(pending);
    return true;
}

bool WorkerControlOwner::enqueue_stop_until(ULONGLONG deadline_ms,
                                            fastfs_runtime_id *request_id)
{
    if (control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        command_event_ == nullptr || GetTickCount64() >= deadline_ms) {
        return false;
    }

    std::shared_ptr<OutboundCommand> command;
    {
        std::lock_guard<std::mutex> lock(command_mutex_);
        command = stop_command_;
        if (command == nullptr) {
            if (commands_.size() >= k_max_outbound_commands) return false;
            try {
                command = std::make_shared<OutboundCommand>();
            } catch (...) {
                return false;
            }
            fastfs_ipc_frame_header_init(&command->header);
            command->header.message_type = FASTFS_WORKER_MESSAGE_STOP;
            command->header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
            if (!random_request_id(&command->header.request_id)) return false;
            command->deadline_ms = deadline_ms;
            stop_command_ = command;
            commands_.push_back(command);
            SetEvent(command_event_);
        }
    }

    if (request_id != nullptr) *request_id = command->header.request_id;
    std::unique_lock<std::mutex> command_lock(command->mutex);
    while (!command->completed) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline_ms) {
            command->cancelled = true;
            return false;
        }
        const ULONGLONG remaining = deadline_ms - now;
        const auto wait_for = std::chrono::milliseconds(
            static_cast<long long>(std::min<ULONGLONG>(remaining, 1000)));
        if (command->condition.wait_for(command_lock, wait_for) ==
                std::cv_status::timeout &&
            GetTickCount64() >= deadline_ms) {
            command->cancelled = true;
            return false;
        }
    }
    return command->succeeded;
}

WorkerControlOwner::IoResult WorkerControlOwner::read_bytes(void *buffer,
                                                             size_t size)
{
    if (control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) {
        return IoResult::Failed;
    }
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t completed = 0;
    while (completed < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return IoResult::Failed;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - completed, MAXDWORD));
        const BOOL result = ReadFile(control_pipe_,
                                     bytes + completed,
                                     requested,
                                     nullptr,
                                     &overlapped);
        bool completed_read = false;
        IoResult failure = IoResult::Failed;
        if (result != FALSE) {
            completed_read = GetOverlappedResult(
                control_pipe_, &overlapped, &received, TRUE) != FALSE;
        } else {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                failure = is_disconnected_error(error)
                    ? IoResult::Disconnected : IoResult::Failed;
            } else {
                for (;;) {
                    HANDLE waits[3] = {};
                    DWORD count = 0;
                    DWORD cancel_index = MAXDWORD;
                    DWORD command_index = MAXDWORD;
                    if (cancel_event_ != nullptr) {
                        cancel_index = count;
                        waits[count++] = cancel_event_;
                    }
                    if (command_event_ != nullptr) {
                        command_index = count;
                        waits[count++] = command_event_;
                    }
                    const DWORD read_index = count;
                    waits[count++] = event;
                    const DWORD wait_result = WaitForMultipleObjects(
                        count, waits, FALSE, INFINITE);
                    if (cancel_index != MAXDWORD &&
                        wait_result == WAIT_OBJECT_0 + cancel_index) {
                        CancelIoEx(control_pipe_, &overlapped);
                        WaitForSingleObject(event, INFINITE);
                        return IoResult::Stopped;
                    }
                    if (command_index != MAXDWORD &&
                        wait_result == WAIT_OBJECT_0 + command_index) {
                        (void)flush_outbound();
                        continue;
                    }
                    if (wait_result != WAIT_OBJECT_0 + read_index) {
                        CancelIoEx(control_pipe_, &overlapped);
                        WaitForSingleObject(event, INFINITE);
                        failure = IoResult::Failed;
                        break;
                    }
                    completed_read = GetOverlappedResult(
                        control_pipe_, &overlapped, &received, FALSE) != FALSE;
                    if (!completed_read) {
                        const DWORD read_error = GetLastError();
                        failure = is_disconnected_error(read_error)
                            ? IoResult::Disconnected : IoResult::Failed;
                    }
                    break;
                }
            }
        }
        CloseHandle(event);
        if (!completed_read) return failure;
        if (received == 0) return IoResult::Disconnected;
        completed += received;
    }
    return IoResult::Ok;
}

bool WorkerControlOwner::write_bytes_until(const void *buffer,
                                           size_t size,
                                           ULONGLONG deadline_ms)
{
    if (control_pipe_ == nullptr || control_pipe_ == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) {
        return false;
    }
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
        const BOOL result = WriteFile(control_pipe_,
                                      bytes + completed,
                                      requested,
                                      nullptr,
                                      &overlapped);
        bool completed_write = false;
        if (result != FALSE) {
            completed_write = GetOverlappedResult(
                control_pipe_, &overlapped, &written, TRUE) != FALSE;
        } else if (GetLastError() == ERROR_IO_PENDING) {
            const ULONGLONG remaining = deadline_ms - now;
            const DWORD timeout = static_cast<DWORD>(
                std::min<ULONGLONG>(remaining, MAXDWORD));
            HANDLE waits[2] = {cancel_event_, event};
            const DWORD count = cancel_event_ == nullptr ? 1 : 2;
            const DWORD wait_result = WaitForMultipleObjects(
                count,
                cancel_event_ == nullptr ? waits + 1 : waits,
                FALSE,
                timeout);
            const DWORD event_index = cancel_event_ == nullptr
                ? WAIT_OBJECT_0 : WAIT_OBJECT_0 + 1;
            if (wait_result == event_index) {
                completed_write = GetOverlappedResult(
                    control_pipe_, &overlapped, &written, TRUE) != FALSE;
            } else {
                CancelIoEx(control_pipe_, &overlapped);
                WaitForSingleObject(event, INFINITE);
                (void)GetOverlappedResult(
                    control_pipe_, &overlapped, &written, TRUE);
            }
        }
        CloseHandle(event);
        if (!completed_write || written == 0) return false;
        completed += written;
    }
    return true;
}

bool WorkerControlOwner::write_frame_until(const OutboundCommand &command)
{
    std::lock_guard<std::mutex> lock(write_mutex_);
    return write_bytes_until(&command.header,
                             sizeof(command.header),
                             command.deadline_ms) &&
           write_bytes_until(command.payload.data(),
                             command.payload.size(),
                             command.deadline_ms);
}

bool WorkerControlOwner::flush_outbound()
{
    for (;;) {
        std::shared_ptr<OutboundCommand> command;
        {
            std::lock_guard<std::mutex> lock(command_mutex_);
            if (commands_.empty()) {
                ResetEvent(command_event_);
                return true;
            }
            command = std::move(commands_.front());
            commands_.pop_front();
        }
        bool cancelled = false;
        {
            std::lock_guard<std::mutex> lock(command->mutex);
            cancelled = command->cancelled;
        }
        const bool succeeded = !cancelled && write_frame_until(*command);
        complete_command(command, succeeded);
    }
}

void WorkerControlOwner::complete_command(
    const std::shared_ptr<OutboundCommand> &command,
    bool succeeded)
{
    if (!command) return;
    {
        std::lock_guard<std::mutex> lock(command->mutex);
        command->succeeded = succeeded;
        command->completed = true;
    }
    command->condition.notify_all();
    if (command->response != nullptr) {
        {
            std::lock_guard<std::mutex> response_lock(
                command->response->mutex);
            command->response->command_completed = true;
            command->response->command_succeeded = succeeded;
        }
        command->response->condition.notify_all();
    }
}

bool WorkerControlOwner::consume_expected_response(
    const WorkerControlFrame &frame)
{
    std::shared_ptr<PendingResponse> matched;
    bool waitable = false;
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        for (auto it = pending_responses_.begin();
             it != pending_responses_.end(); ++it) {
            if (*it != nullptr &&
                fastfs_runtime_id_equal(&(*it)->request_id,
                                        &frame.header.request_id)) {
                if ((*it)->message_type != frame.header.message_type) {
                    return false;
                }
                matched = *it;
                waitable = matched->waitable;
                if (!waitable) pending_responses_.erase(it);
                break;
            }
        }
    }
    if (matched == nullptr) return false;
    {
        std::lock_guard<std::mutex> response_lock(matched->mutex);
        matched->frame = frame;
        matched->response_completed = true;
    }
    matched->condition.notify_all();
    return true;
}

void WorkerControlOwner::fail_pending_responses()
{
    std::vector<std::shared_ptr<PendingResponse>> pending;
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        pending = pending_responses_;
        pending_responses_.clear();
    }
    for (const auto &response : pending) {
        if (response == nullptr) continue;
        {
            std::lock_guard<std::mutex> lock(response->mutex);
            response->command_completed = true;
            response->command_succeeded = false;
        }
        response->condition.notify_all();
    }
}

WorkerControlReadResult WorkerControlOwner::classify_frame(
    const WorkerControlFrame &frame)
{
    const fastfs_ipc_frame_header &header = frame.header;
    if (header.message_type == FASTFS_WORKER_MESSAGE_STATUS) {
        if (!response_flags_are_valid(header, false) ||
            (header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0 ||
            frame.payload.size() != sizeof(fastfs_worker_status)) {
            return WorkerControlReadResult::ProtocolError;
        }
        fastfs_worker_status status{};
        std::memcpy(&status, frame.payload.data(), sizeof(status));
        return fastfs_worker_status_is_valid(&status)
            ? WorkerControlReadResult::FrameReceived
            : WorkerControlReadResult::ProtocolError;
    }

    if (!is_response_message(header.message_type) ||
        !response_flags_are_valid(
            header, header.message_type == FASTFS_WORKER_MESSAGE_RUN)) {
        return WorkerControlReadResult::ProtocolError;
    }
    if (header.message_type == FASTFS_WORKER_MESSAGE_RUN) {
        if (frame.payload.size() != sizeof(fastfs_worker_run_reply)) {
            return WorkerControlReadResult::ProtocolError;
        }
        fastfs_worker_run_reply reply{};
        std::memcpy(&reply, frame.payload.data(), sizeof(reply));
        if (!fastfs_worker_run_reply_is_valid(&reply) ||
            ((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) !=
                (reply.status != FASTFS_STATUS_OK)) {
            return WorkerControlReadResult::ProtocolError;
        }
    } else if (header.message_type == FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE) {
        if ((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0 ||
            frame.payload.size() != sizeof(fastfs_worker_reconnect_challenge)) {
            return WorkerControlReadResult::ProtocolError;
        }
        fastfs_worker_reconnect_challenge challenge{};
        std::memcpy(&challenge, frame.payload.data(), sizeof(challenge));
        if (!fastfs_worker_reconnect_challenge_is_valid(&challenge)) {
            return WorkerControlReadResult::ProtocolError;
        }
    } else {
        if ((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0 ||
            frame.payload.size() != sizeof(fastfs_worker_reconnect_complete)) {
            return WorkerControlReadResult::ProtocolError;
        }
        fastfs_worker_reconnect_complete complete{};
        std::memcpy(&complete, frame.payload.data(), sizeof(complete));
        if (!fastfs_worker_reconnect_complete_is_valid(&complete)) {
            return WorkerControlReadResult::ProtocolError;
        }
    }
    return consume_expected_response(frame)
        ? WorkerControlReadResult::FrameReceived
        : WorkerControlReadResult::ProtocolError;
}

WorkerControlReadResult WorkerControlOwner::read_next(WorkerControlFrame *out)
{
    if (out == nullptr || control_pipe_ == nullptr ||
        control_pipe_ == INVALID_HANDLE_VALUE || expected_worker_pid_ == 0) {
        return WorkerControlReadResult::ProtocolError;
    }
    (void)flush_outbound();
    fastfs_ipc_frame_header header{};
    const IoResult header_result = read_bytes(&header, sizeof(header));
    if (header_result == IoResult::Disconnected) {
        /* 正常断线进入同一 owner 的 reconnect handoff；保留 pending
         * RUN/response，直到 recovery、stop 或 deadline 作出最终结论。 */
        return WorkerControlReadResult::Disconnected;
    }
    if (header_result == IoResult::Stopped) {
        fail_pending_responses();
        return WorkerControlReadResult::Stopped;
    }
    if (header_result != IoResult::Ok ||
        header.header_size != sizeof(header) ||
        header.payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            &header,
            sizeof(header) + header.payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) {
        fail_pending_responses();
        return WorkerControlReadResult::ProtocolError;
    }

    const bool status_frame = header.message_type == FASTFS_WORKER_MESSAGE_STATUS;
    const bool run_frame = header.message_type == FASTFS_WORKER_MESSAGE_RUN;
    const bool challenge_frame =
        header.message_type == FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE;
    const bool complete_frame =
        header.message_type == FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE;
    if ((!status_frame && !run_frame && !challenge_frame && !complete_frame) ||
        !response_flags_are_valid(
            header, header.message_type == FASTFS_WORKER_MESSAGE_RUN) ||
        (status_frame && header.payload_size != sizeof(fastfs_worker_status)) ||
        (run_frame && header.payload_size != sizeof(fastfs_worker_run_reply)) ||
        (challenge_frame &&
         header.payload_size != sizeof(fastfs_worker_reconnect_challenge)) ||
        (complete_frame &&
         header.payload_size != sizeof(fastfs_worker_reconnect_complete))) {
        fail_pending_responses();
        return WorkerControlReadResult::ProtocolError;
    }

    std::vector<uint8_t> payload;
    try {
        payload.resize(static_cast<size_t>(header.payload_size));
    } catch (...) {
        return WorkerControlReadResult::ProtocolError;
    }
    const IoResult payload_result = read_bytes(payload.data(), payload.size());
    if (payload_result == IoResult::Stopped) {
        fail_pending_responses();
        return WorkerControlReadResult::Stopped;
    }
    /* header 已经承诺了完整 frame；body 读失败是截断/协议错误，不能
     * 把它降级为可重连的正常断线。 */
    if (payload_result != IoResult::Ok) {
        fail_pending_responses();
        return WorkerControlReadResult::ProtocolError;
    }

    ULONG client_pid = 0;
    if (GetNamedPipeClientProcessId(control_pipe_, &client_pid) == FALSE ||
        client_pid != expected_worker_pid_) {
        fail_pending_responses();
        return WorkerControlReadResult::ProtocolError;
    }
    out->header = header;
    out->payload = std::move(payload);
    const WorkerControlReadResult result = classify_frame(*out);
    if (result == WorkerControlReadResult::ProtocolError) {
        fail_pending_responses();
    }
    return result;
}

} // namespace fastfs::manager
