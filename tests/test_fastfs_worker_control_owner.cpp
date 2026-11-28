/**
 * FA10D 2-P0.2/P0.3/P0.4 Worker control owner/demux 专项。
 *
 * 使用同一进程内的 named pipe peer 验证：STATUS 异步事实不占用 pending
 * response；RUN response 按 frame request_id 消费且允许乱序；重复 response
 * fail-closed；lifecycle STOP 通过 owner queue 写出完整 control frame；断线
 * 后同一 owner 保留 RUN pending 并在替代 pipe 上使用原 private request id
 * 重发。
 */

#include "runtime/manager/worker_control_owner.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
    std::fflush(stdout);                                                  \
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            size - offset > MAXDWORD ? MAXDWORD : size - offset);
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) ==
                FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            size - offset > MAXDWORD ? MAXDWORD : size - offset);
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) ==
                FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool send_frame(HANDLE pipe,
                uint32_t message_type,
                uint32_t flags,
                const fastfs_runtime_id &request_id,
                const void *payload,
                size_t payload_size)
{
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.request_id = request_id;
    header.payload_size = payload_size;
    return write_all(pipe, &header, sizeof(header)) &&
           write_all(pipe, payload, payload_size);
}

struct PipePair final {
    HANDLE server = INVALID_HANDLE_VALUE;
    HANDLE client = INVALID_HANDLE_VALUE;
};

bool create_pipe_pair(PipePair *out, const wchar_t *suffix)
{
    if (out == nullptr || suffix == nullptr) return false;
    const std::wstring name =
        L"\\\\.\\pipe\\fastfs-control-owner-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" + suffix;
    out->server = CreateNamedPipeW(
        name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1,
        64 * 1024,
        64 * 1024,
        0,
        nullptr);
    if (out->server == INVALID_HANDLE_VALUE) return false;
    out->client = CreateFileW(name.c_str(),
                              GENERIC_READ | GENERIC_WRITE,
                              0,
                              nullptr,
                              OPEN_EXISTING,
                              0,
                              nullptr);
    if (out->client == INVALID_HANDLE_VALUE) {
        CloseHandle(out->server);
        out->server = INVALID_HANDLE_VALUE;
        return false;
    }

    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) {
        CloseHandle(out->client);
        CloseHandle(out->server);
        out->client = INVALID_HANDLE_VALUE;
        out->server = INVALID_HANDLE_VALUE;
        return false;
    }
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL connected = ConnectNamedPipe(out->server, &overlapped);
    bool ok = connected != FALSE || GetLastError() == ERROR_PIPE_CONNECTED;
    if (!connected && !ok && GetLastError() == ERROR_IO_PENDING) {
        ok = WaitForSingleObject(event, 3000) == WAIT_OBJECT_0 &&
             GetOverlappedResult(out->server, &overlapped, nullptr, FALSE) !=
                 FALSE;
    }
    if (!ok) CancelIoEx(out->server, &overlapped);
    CloseHandle(event);
    if (!ok) {
        CloseHandle(out->client);
        CloseHandle(out->server);
        out->client = INVALID_HANDLE_VALUE;
        out->server = INVALID_HANDLE_VALUE;
    }
    return ok;
}

void close_pipe_pair(PipePair *pair)
{
    if (pair == nullptr) return;
    if (pair->client != INVALID_HANDLE_VALUE) {
        CloseHandle(pair->client);
        pair->client = INVALID_HANDLE_VALUE;
    }
    if (pair->server != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(pair->server);
        CloseHandle(pair->server);
        pair->server = INVALID_HANDLE_VALUE;
    }
}

fastfs_worker_status make_status(uint8_t seed)
{
    fastfs_worker_status status;
    fastfs_worker_status_init(&status);
    status.state = FASTFS_WORKER_STATE_READY;
    status.phase = FASTFS_WORKER_PHASE_CONTROL;
    status.worker_id.bytes[0] = seed;
    make_id(&status.worker_id, seed);
    status.service_epoch = 123;
    make_id(&status.registration_token, static_cast<uint8_t>(seed + 1));
    status.registration_valid = 1;
    status.ready = 1;
    status.process_id = GetCurrentProcessId();
    return status;
}

fastfs_worker_run_reply make_run_reply(
    const fastfs_runtime_id &request_id,
    uint8_t seed)
{
    fastfs_worker_run_reply reply;
    fastfs_worker_run_reply_init(&reply);
    reply.status = FASTFS_STATUS_UNSUPPORTED;
    reply.worker_state = FASTFS_WORKER_STATE_READY;
    reply.process_state = FASTFS_WORKER_RUN_STATE_FAILED;
    reply.request_key.struct_size = sizeof(reply.request_key);
    reply.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&reply.request_key.client_id, 41);
    reply.request_key.request_id = request_id;
    make_id(&reply.mount_id, static_cast<uint8_t>(seed + 1));
    make_id(&reply.worker_id, seed);
    make_id(&reply.view_id, static_cast<uint8_t>(seed + 2));
    make_id(&reply.generation_id, static_cast<uint8_t>(seed + 3));
    reply.service_epoch = 123;
    return reply;
}

std::vector<uint8_t> make_run_payload(const fastfs_request_key &request_key)
{
    fastfs_worker_run_request request;
    fastfs_worker_run_request_init(&request);
    request.request_key = request_key;
    make_id(&request.mount_id, 161);
    make_id(&request.worker_id, 171);
    make_id(&request.view_id, 181);
    make_id(&request.generation_id, 191);
    request.service_epoch = 123;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                    FASTFS_PROCESS_FLAG_NO_FALLBACK;
    const std::string executable = "C:/Windows/System32/cmd.exe";
    const std::string arguments = "/c";
    const size_t executable_offset = sizeof(request);
    const size_t argument_offset = executable_offset + executable.size();
    const size_t payload_size = argument_offset + arguments.size();
    fastfs_wire_span_init(&request.executable_path,
                          executable_offset,
                          executable.size());
    fastfs_wire_span_init(&request.working_directory, 0, 0);
    fastfs_wire_span_init(&request.argument_blob,
                          argument_offset,
                          arguments.size());
    std::vector<uint8_t> payload;
    payload.reserve(payload_size);
    payload.resize(sizeof(request));
    payload.insert(payload.end(), executable.begin(), executable.end());
    payload.insert(payload.end(), arguments.begin(), arguments.end());
    std::memcpy(payload.data(), &request, sizeof(request));
    return payload;
}

} // namespace

int main()
{
    std::printf("==== FA10D 2-P0.2/P0.3 Worker control owner/demux ====\n");

    PipePair pair;
    CHECK("control owner 测试 pipe 可建立",
          create_pipe_pair(&pair, L"demux"));
    if (pair.server != INVALID_HANDLE_VALUE &&
        pair.client != INVALID_HANDLE_VALUE) {
        fastfs::manager::WorkerControlOwner owner(
            pair.server, nullptr, GetCurrentProcessId());
        const fastfs_runtime_id status_id = [] {
            fastfs_runtime_id value;
            make_id(&value, 10);
            return value;
        }();
        const fastfs_worker_status status = make_status(11);
        CHECK("STATUS 异步事实可被 owner 接收",
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_STATUS,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                         status_id,
                         &status,
                         sizeof(status)) &&
              [&] {
                  fastfs::manager::WorkerControlFrame frame;
                  return owner.read_next(&frame) ==
                             fastfs::manager::WorkerControlReadResult::FrameReceived &&
                         frame.header.message_type == FASTFS_WORKER_MESSAGE_STATUS &&
                         frame.payload.size() == sizeof(status);
              }());

        fastfs_runtime_id first_id;
        fastfs_runtime_id second_id;
        make_id(&first_id, 20);
        make_id(&second_id, 30);
        const fastfs_worker_run_reply first_reply =
            make_run_reply(first_id, 51);
        const fastfs_worker_run_reply second_reply =
            make_run_reply(second_id, 61);
        CHECK("RUN response 可登记两个 pending request",
              owner.expect_response(FASTFS_WORKER_MESSAGE_RUN, first_id) &&
              owner.expect_response(FASTFS_WORKER_MESSAGE_RUN, second_id));
        fastfs::manager::WorkerControlFrame frame;
        CHECK("RUN response 按 request_id demux 且允许乱序",
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RUN,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE |
                             FASTFS_IPC_FRAME_FLAG_ERROR,
                         second_id,
                         &second_reply,
                         sizeof(second_reply)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              fastfs_runtime_id_equal(&frame.header.request_id, &second_id) &&
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RUN,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE |
                             FASTFS_IPC_FRAME_FLAG_ERROR,
                         first_id,
                         &first_reply,
                         sizeof(first_reply)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              fastfs_runtime_id_equal(&frame.header.request_id, &first_id));
        CHECK("重复 RUN response fail-closed",
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RUN,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE |
                             FASTFS_IPC_FRAME_FLAG_ERROR,
                         first_id,
                         &first_reply,
                         sizeof(first_reply)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::ProtocolError);

        fastfs_worker_reconnect_challenge challenge;
        fastfs_worker_reconnect_challenge_init(&challenge);
        make_id(&challenge.mount_id, 81);
        make_id(&challenge.worker_id, 91);
        make_id(&challenge.nonce, 101);
        make_id(&challenge.challenge, 111);
        fastfs_runtime_id wrong_type_id;
        make_id(&wrong_type_id, 120);
        CHECK("错误 response 类型 fail-closed",
              owner.expect_response(FASTFS_WORKER_MESSAGE_RUN,
                                    wrong_type_id) &&
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                         wrong_type_id,
                         &challenge,
                         sizeof(challenge)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::ProtocolError);

        fastfs_runtime_id invalid_flags_id;
        make_id(&invalid_flags_id, 130);
        const fastfs_worker_run_reply invalid_flags_reply =
            make_run_reply(invalid_flags_id, 141);
        CHECK("非法 response flags fail-closed",
              owner.expect_response(FASTFS_WORKER_MESSAGE_RUN,
                                    invalid_flags_id) &&
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RUN,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                         invalid_flags_id,
                         &invalid_flags_reply,
                         sizeof(invalid_flags_reply)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::ProtocolError);

        fastfs_runtime_id unknown_id;
        make_id(&unknown_id, 150);
        CHECK("未知 Worker message fail-closed",
              send_frame(pair.client,
                         0xFFFFFFFFu,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                         unknown_id,
                         nullptr,
                         0) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::ProtocolError);

        fastfs_runtime_id reconnect_id;
        make_id(&reconnect_id, 40);
        CHECK("reconnect response 按 request_id 严格消费",
              owner.expect_response(
                  FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE,
                  reconnect_id) &&
              send_frame(pair.client,
                         FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE,
                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                         reconnect_id,
                         &challenge,
                         sizeof(challenge)) &&
              owner.read_next(&frame) ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              frame.header.message_type ==
                  FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE &&
              fastfs_runtime_id_equal(&frame.header.request_id,
                                      &reconnect_id));
    }
    close_pipe_pair(&pair);

    PipePair run_pair;
    CHECK("RUN owner transaction 测试 pipe 可建立",
          create_pipe_pair(&run_pair, L"run"));
    if (run_pair.server != INVALID_HANDLE_VALUE &&
        run_pair.client != INVALID_HANDLE_VALUE) {
        fastfs::manager::WorkerControlOwner owner(
            run_pair.server, nullptr, GetCurrentProcessId());
        fastfs_request_key public_key;
        public_key.struct_size = sizeof(public_key);
        public_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&public_key.client_id, 201);
        make_id(&public_key.request_id, 211);
        const std::vector<uint8_t> run_payload =
            make_run_payload(public_key);
        fastfs::manager::WorkerControlReadResult read_result =
            fastfs::manager::WorkerControlReadResult::ProtocolError;
        fastfs::manager::WorkerControlFrame monitor_frame;
        std::thread monitor([&] {
            read_result = owner.read_next(&monitor_frame);
        });
        fastfs_ipc_frame_header worker_request{};
        std::vector<uint8_t> worker_payload;
        fastfs_worker_run_reply worker_reply;
        bool peer_ok = false;
        std::thread worker([&] {
            peer_ok = read_all(run_pair.client,
                               &worker_request,
                               sizeof(worker_request));
            if (!peer_ok || worker_request.message_type !=
                                FASTFS_WORKER_MESSAGE_RUN) {
                return;
            }
            worker_payload.assign(worker_request.payload_size, 0);
            peer_ok = read_all(run_pair.client,
                               worker_payload.data(),
                               worker_payload.size());
            if (!peer_ok || worker_payload.size() <
                                sizeof(fastfs_worker_run_request)) {
                return;
            }
            fastfs_worker_run_request request{};
            std::memcpy(&request, worker_payload.data(), sizeof(request));
            worker_reply = make_run_reply(request.request_key.request_id, 221);
            worker_reply.request_key = request.request_key;
            worker_reply.mount_id = request.mount_id;
            worker_reply.worker_id = request.worker_id;
            worker_reply.view_id = request.view_id;
            worker_reply.generation_id = request.generation_id;
            worker_reply.service_epoch = request.service_epoch;
            peer_ok = send_frame(
                run_pair.client,
                FASTFS_WORKER_MESSAGE_RUN,
                FASTFS_IPC_FRAME_FLAG_RESPONSE |
                    FASTFS_IPC_FRAME_FLAG_ERROR,
                worker_request.request_id,
                &worker_reply,
                sizeof(worker_reply));
        });
        fastfs_runtime_id private_id;
        const bool submitted = owner.submit_run_until(
            run_payload, GetTickCount64() + 3000, &private_id);
        fastfs::manager::WorkerControlFrame run_response;
        const bool waited = submitted && owner.wait_run_until(
            private_id, GetTickCount64() + 3000, &run_response);
        worker.join();
        monitor.join();
        fastfs_worker_run_reply received_reply{};
        if (run_response.payload.size() == sizeof(received_reply)) {
            std::memcpy(&received_reply,
                        run_response.payload.data(),
                        sizeof(received_reply));
        }
        CHECK("RUN owner 原子提交并等待私有 response",
              submitted && waited && peer_ok &&
              read_result ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              !fastfs_runtime_id_equal(&private_id,
                                       &public_key.request_id) &&
              fastfs_runtime_id_equal(&run_response.header.request_id,
                                      &private_id) &&
              run_response.payload.size() == sizeof(worker_reply) &&
              fastfs_runtime_id_equal(&received_reply.request_key.request_id,
                                      &public_key.request_id));
    }
    close_pipe_pair(&run_pair);

    PipePair reconnect_old;
    CHECK("reconnect owner 旧 pipe 可建立",
          create_pipe_pair(&reconnect_old, L"rebind-old"));
    if (reconnect_old.server != INVALID_HANDLE_VALUE &&
        reconnect_old.client != INVALID_HANDLE_VALUE) {
        fastfs::manager::WorkerControlOwner owner(
            reconnect_old.server, nullptr, GetCurrentProcessId());
        fastfs_request_key public_key;
        public_key.struct_size = sizeof(public_key);
        public_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&public_key.client_id, 241);
        make_id(&public_key.request_id, 251);
        const std::vector<uint8_t> run_payload = make_run_payload(public_key);
        fastfs::manager::WorkerControlReadResult old_read_result =
            fastfs::manager::WorkerControlReadResult::ProtocolError;
        std::thread old_monitor([&] {
            fastfs::manager::WorkerControlFrame frame;
            old_read_result = owner.read_next(&frame);
        });
        fastfs_runtime_id private_id;
        const bool submitted = owner.submit_run_until(
            run_payload, GetTickCount64() + 3000, &private_id);
        fastfs_ipc_frame_header old_header{};
        std::vector<uint8_t> old_payload;
        bool old_request_observed = false;
        if (submitted) {
            old_request_observed =
                read_all(reconnect_old.client,
                         &old_header,
                         sizeof(old_header));
            if (old_request_observed) {
                old_payload.resize(old_header.payload_size);
                old_request_observed = read_all(
                    reconnect_old.client,
                    old_payload.data(),
                    old_payload.size());
            }
        }
        if (reconnect_old.client != INVALID_HANDLE_VALUE) {
            CloseHandle(reconnect_old.client);
            reconnect_old.client = INVALID_HANDLE_VALUE;
        }
        old_monitor.join();

        PipePair replacement;
        const bool replacement_created =
            create_pipe_pair(&replacement, L"rebind-new");
        const bool rebound = replacement_created &&
            owner.rebind_control_pipe(replacement.server,
                                      GetCurrentProcessId());
        fastfs::manager::WorkerControlReadResult new_read_result =
            fastfs::manager::WorkerControlReadResult::ProtocolError;
        std::thread new_monitor;
        if (rebound) {
            new_monitor = std::thread([&] {
                fastfs::manager::WorkerControlFrame frame;
                new_read_result = owner.read_next(&frame);
            });
        }
        const bool retried = rebound && owner.retry_run_until(
            private_id,
            run_payload,
            GetTickCount64() + 3000);
        fastfs_ipc_frame_header retry_header{};
        std::vector<uint8_t> retry_wire_payload;
        bool retry_observed = false;
        fastfs_request_key recovered_public_key{};
        if (retried) {
            retry_observed = read_all(replacement.client,
                                      &retry_header,
                                      sizeof(retry_header));
            if (retry_observed) {
                retry_wire_payload.resize(retry_header.payload_size);
                retry_observed = read_all(replacement.client,
                                          retry_wire_payload.data(),
                                          retry_wire_payload.size());
            }
            if (retry_observed && retry_wire_payload.size() >=
                                     sizeof(fastfs_worker_run_request)) {
                fastfs_worker_run_request recovered_request{};
                std::memcpy(&recovered_request,
                            retry_wire_payload.data(),
                            sizeof(recovered_request));
                recovered_public_key = recovered_request.request_key;
                const fastfs_worker_run_reply retry_reply =
                    make_run_reply(private_id, 61);
                retry_observed = send_frame(
                    replacement.client,
                    FASTFS_WORKER_MESSAGE_RUN,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE |
                        FASTFS_IPC_FRAME_FLAG_ERROR,
                    retry_header.request_id,
                    &retry_reply,
                    sizeof(retry_reply));
            }
        }
        fastfs::manager::WorkerControlFrame retry_response;
        const bool waited = retried && owner.wait_run_until(
            private_id,
            GetTickCount64() + 3000,
            &retry_response);
        if (new_monitor.joinable()) new_monitor.join();
        CHECK("断线保留 RUN pending 并以原 private request id 重发",
              submitted && old_request_observed &&
              old_header.message_type == FASTFS_WORKER_MESSAGE_RUN &&
              old_read_result ==
                  fastfs::manager::WorkerControlReadResult::Disconnected &&
              replacement_created && rebound && retried && retry_observed &&
              retry_header.message_type == FASTFS_WORKER_MESSAGE_RUN &&
              fastfs_runtime_id_equal(&retry_header.request_id, &private_id) &&
              retry_wire_payload == run_payload &&
              fastfs_request_key_equal(&recovered_public_key, &public_key) &&
              waited && new_read_result ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              fastfs_runtime_id_equal(&retry_response.header.request_id,
                                      &private_id));
    }
    close_pipe_pair(&reconnect_old);

    PipePair stop_pair;
    HANDLE cancel_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK("STOP owner 测试 pipe 和取消事件可建立",
          create_pipe_pair(&stop_pair, L"stop") && cancel_event != nullptr);
    if (stop_pair.server != INVALID_HANDLE_VALUE &&
        stop_pair.client != INVALID_HANDLE_VALUE && cancel_event != nullptr) {
        fastfs::manager::WorkerControlOwner owner(
            stop_pair.server, cancel_event, GetCurrentProcessId());
        fastfs::manager::WorkerControlReadResult read_result =
            fastfs::manager::WorkerControlReadResult::ProtocolError;
        fastfs::manager::WorkerControlFrame frame;
        std::thread reader([&] {
            read_result = owner.read_next(&frame);
        });
        fastfs_runtime_id stop_id;
        const bool stop_queued = owner.enqueue_stop_until(
            GetTickCount64() + 3000, &stop_id);
        fastfs_ipc_frame_header stop_header{};
        const bool stop_frame_read =
            read_all(stop_pair.client, &stop_header, sizeof(stop_header));
        fastfs_worker_status draining = make_status(71);
        draining.state = FASTFS_WORKER_STATE_DRAINING;
        draining.ready = 0;
        draining.registration_valid = 0;
        draining.service_epoch = 0;
        fastfs_runtime_id_init(&draining.registration_token);
        const bool status_sent = send_frame(
            stop_pair.client,
            FASTFS_WORKER_MESSAGE_STATUS,
            FASTFS_IPC_FRAME_FLAG_RESPONSE,
            [] {
                fastfs_runtime_id value;
                make_id(&value, 72);
                return value;
            }(),
            &draining,
            sizeof(draining));
        reader.join();
        CHECK("lifecycle STOP 通过 owner queue 写出完整 frame",
              stop_queued && stop_frame_read &&
              stop_header.message_type == FASTFS_WORKER_MESSAGE_STOP &&
              stop_header.flags == FASTFS_IPC_FRAME_FLAG_REQUEST &&
              stop_header.payload_size == 0 &&
              fastfs_runtime_id_equal(&stop_header.request_id, &stop_id));
        CHECK("owner 发送 STOP 后仍由同一 reader 接收 STATUS",
              status_sent &&
              read_result ==
                  fastfs::manager::WorkerControlReadResult::FrameReceived &&
              frame.header.message_type == FASTFS_WORKER_MESSAGE_STATUS);
    }
    if (cancel_event != nullptr) CloseHandle(cancel_event);
    close_pipe_pair(&stop_pair);

    std::printf("==== FA10D 2-P0.2/P0.3/P0.4 Worker control owner: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
