/** FA10 S2：Service-owned Worker 启动、精确 pipe peer 与失败回滚。 */

#include "runtime/service/service_worker_supervisor.h"

#include <aclapi.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s (error=%lu)\n", label, \
                    static_cast<unsigned long>(GetLastError())); \
    } \
} while (0)

class ScopedHandle final {
public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE value) : value_(value) {}
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    ScopedHandle(ScopedHandle &&other) noexcept
        : value_(other.value_) { other.value_ = nullptr; }
    ScopedHandle &operator=(ScopedHandle &&other) noexcept
    {
        if (this != &other) {
            reset();
            value_ = other.value_;
            other.value_ = nullptr;
        }
        return *this;
    }
    ~ScopedHandle()
    {
        reset();
    }
    HANDLE get() const noexcept { return value_; }
    void reset(HANDLE value = nullptr) noexcept
    {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE)
            CloseHandle(value_);
        value_ = value;
    }

private:
    HANDLE value_ = nullptr;
};

bool anonymous_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    DWORD length = 0;
    CreateWellKnownSid(WinAnonymousSid, nullptr, nullptr, &length);
    if (length == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;
    out->resize(length);
    return CreateWellKnownSid(WinAnonymousSid, nullptr, out->data(), &length) !=
           FALSE;
}

constexpr uint64_t k_test_reconnect_service_epoch = UINT64_C(0x5a610001);

fastfs_runtime_id test_runtime_id(uint8_t seed)
{
    fastfs_runtime_id value;
    fastfs_runtime_id_init(&value);
    for (size_t index = 0; index < sizeof(value.bytes); ++index) {
        value.bytes[index] = static_cast<uint8_t>(seed + index);
    }
    return value;
}

fastfs_mount_id test_reconnect_mount_id()
{
    return test_runtime_id(0x21);
}

fastfs_worker_id test_reconnect_worker_id()
{
    return test_runtime_id(0x41);
}

fastfs_worker_descriptor_ref test_reconnect_descriptor()
{
    fastfs_worker_descriptor_ref descriptor;
    fastfs_worker_descriptor_ref_init(&descriptor);
    descriptor.source_generation = 7;
    descriptor.entry_count = 1;
    descriptor.payload_size = FASTFS_WORKER_DESCRIPTOR_MIN_ENTRY_BYTES;
    descriptor.view_id = test_runtime_id(0x11);
    descriptor.generation_id = test_runtime_id(0x31);
    descriptor.snapshot_id = test_runtime_id(0x51);
    fastfs_object_digest *digests[] = {
        &descriptor.source_digest, &descriptor.backend_digest,
        &descriptor.layer_digest, &descriptor.policy_digest,
        &descriptor.manifest_digest, &descriptor.artifact_digest
    };
    for (size_t digest_index = 0;
         digest_index < sizeof(digests) / sizeof(digests[0]);
         ++digest_index) {
        fastfs_object_digest *digest = digests[digest_index];
        digest->algorithm = FASTFS_DIGEST_SHA256;
        digest->length = 32;
        for (size_t byte = 0; byte < digest->length; ++byte) {
            digest->bytes[byte] = static_cast<uint8_t>(
                0x10 + digest_index * 0x10 + byte);
        }
    }
    return descriptor;
}

std::wstring pre_ready_listener_event_name(const std::wstring &pipe_name)
{
    if (pipe_name.size() < 32) return {};
    return L"Local\\FastFS.Test.PreReady." +
        pipe_name.substr(pipe_name.size() - 32);
}

bool current_process_creation_time(uint64_t *out)
{
    if (out == nullptr) return false;
    *out = 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited,
                        &kernel, &user) == FALSE) {
        return false;
    }
    ULARGE_INTEGER value{};
    value.LowPart = created.dwLowDateTime;
    value.HighPart = created.dwHighDateTime;
    *out = value.QuadPart;
    return *out != 0;
}

bool child_read_exact(HANDLE pipe, void *buffer, size_t size)
{
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(std::min<size_t>(
            size - offset, static_cast<size_t>(MAXDWORD)));
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) ==
                FALSE ||
            received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

bool child_write_exact(HANDLE pipe, const void *buffer, size_t size)
{
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(std::min<size_t>(
            size - offset, static_cast<size_t>(MAXDWORD)));
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) ==
                FALSE ||
            written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

bool child_read_frame(HANDLE pipe,
                      fastfs_ipc_frame_header *header,
                      std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !child_read_exact(pipe, header, sizeof(*header)) ||
        header->header_size != sizeof(*header) ||
        header->payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            header, sizeof(*header) + header->payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    try {
        payload->assign(static_cast<size_t>(header->payload_size), 0);
    } catch (...) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    return payload->empty() ||
           child_read_exact(pipe, payload->data(), payload->size());
}

bool child_write_frame(HANDLE pipe,
                       uint32_t message_type,
                       uint32_t flags,
                       const fastfs_request_id &request_id,
                       const void *payload,
                       size_t payload_size)
{
    if ((payload == nullptr && payload_size != 0) ||
        payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    return child_write_exact(pipe, &header, sizeof(header)) &&
           (payload_size == 0 ||
            child_write_exact(pipe, payload, payload_size));
}

bool child_complete_reconnect_protocol(HANDLE pipe, bool with_descriptor)
{
    uint64_t creation_time = 0;
    if (!current_process_creation_time(&creation_time)) return false;

    const fastfs_mount_id mount_id = test_reconnect_mount_id();
    const fastfs_worker_id worker_id = test_reconnect_worker_id();
    fastfs_worker_reconnect_hello hello;
    fastfs_worker_reconnect_hello_init(&hello);
    hello.mount_id = mount_id;
    hello.worker_id = worker_id;
    hello.process_creation_time = creation_time;
    hello.nonce = test_runtime_id(0x61);
    const fastfs_request_id hello_request_id = test_runtime_id(0x71);
    if (!child_write_frame(
            pipe, FASTFS_WORKER_MESSAGE_RECONNECT_HELLO,
            FASTFS_IPC_FRAME_FLAG_REQUEST, hello_request_id, &hello,
            sizeof(hello))) {
        return false;
    }

    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;
    if (!child_read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
        header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
        !fastfs_runtime_id_equal(&header.request_id, &hello_request_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_challenge)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    fastfs_worker_reconnect_challenge challenge{};
    std::memcpy(&challenge, payload.data(), sizeof(challenge));
    if (!fastfs_worker_reconnect_challenge_is_valid(&challenge) ||
        challenge.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&challenge.mount_id, &mount_id) ||
        !fastfs_runtime_id_equal(&challenge.worker_id, &worker_id) ||
        !fastfs_runtime_id_equal(&challenge.nonce, &hello.nonce)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }

    fastfs_worker_reconnect_complete complete;
    fastfs_worker_reconnect_complete_init(&complete);
    complete.mount_id = mount_id;
    complete.worker_id = worker_id;
    complete.nonce = hello.nonce;
    complete.challenge = challenge.challenge;
    const fastfs_request_id complete_request_id = test_runtime_id(0x81);
    if (!child_write_frame(
            pipe, FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
            FASTFS_IPC_FRAME_FLAG_REQUEST, complete_request_id, &complete,
            sizeof(complete)) ||
        !child_read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE ||
        !fastfs_runtime_id_equal(&header.request_id, &complete_request_id) ||
        payload.size() != sizeof(fastfs_worker_reconnect_challenge)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    fastfs_worker_reconnect_challenge acknowledgement{};
    std::memcpy(&acknowledgement, payload.data(), sizeof(acknowledgement));
    if (!fastfs_worker_reconnect_challenge_is_valid(&acknowledgement) ||
        acknowledgement.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&acknowledgement.mount_id, &mount_id) ||
        !fastfs_runtime_id_equal(&acknowledgement.worker_id, &worker_id) ||
        !fastfs_runtime_id_equal(&acknowledgement.nonce, &hello.nonce) ||
        !fastfs_runtime_id_equal(&acknowledgement.challenge,
                                 &challenge.challenge)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }

    if (!child_read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT ||
        header.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
        !payload.empty()) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    for (size_t index = 0; index != 3; ++index) {
        fastfs_worker_status status;
        fastfs_worker_status_init(&status);
        status.phase = FASTFS_WORKER_PHASE_SERVICE;
        status.worker_id = worker_id;
        status.process_id = GetCurrentProcessId();
        status.process_creation_time = creation_time;
        if (index < 2) {
            status.state = FASTFS_WORKER_STATE_REGISTERING;
        } else {
            status.state = FASTFS_WORKER_STATE_READY;
            status.service_epoch = k_test_reconnect_service_epoch;
            status.registration_token = test_runtime_id(0x91);
            status.registration_valid = 1;
            status.ready = 1;
            if (with_descriptor) {
                const fastfs_worker_descriptor_ref descriptor =
                    test_reconnect_descriptor();
                status.view_id_valid = 1;
                status.generation_id_valid = 1;
                status.view_id = descriptor.view_id;
                status.generation_id = descriptor.generation_id;
                status.descriptor = descriptor;
            }
        }
        if (!fastfs_worker_status_is_valid(&status) ||
            !child_write_frame(
                pipe, FASTFS_WORKER_MESSAGE_STATUS,
                FASTFS_IPC_FRAME_FLAG_RESPONSE,
                test_runtime_id(static_cast<uint8_t>(0xa1 + index)),
                &status, sizeof(status))) {
            return false;
        }
    }
    return true;
}

bool child_complete_initial_ready_protocol(HANDLE pipe,
                                           bool wrong_final_epoch,
                                           bool with_descriptor)
{
    uint64_t creation_time = 0;
    if (!current_process_creation_time(&creation_time)) return false;

    for (size_t index = 0; index != 6; ++index) {
        fastfs_worker_status status;
        fastfs_worker_status_init(&status);
        status.worker_id = test_reconnect_worker_id();
        status.process_id = GetCurrentProcessId();
        status.process_creation_time = creation_time;
        switch (index) {
        case 0:
            status.state = FASTFS_WORKER_STATE_PLAN_ACCEPTED;
            status.phase = FASTFS_WORKER_PHASE_PLAN;
            break;
        case 1:
            status.state = FASTFS_WORKER_STATE_REGISTERING;
            status.phase = FASTFS_WORKER_PHASE_SERVICE;
            break;
        case 2:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_SERVICE;
            break;
        case 3:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_BACKEND;
            break;
        case 4:
            status.state = FASTFS_WORKER_STATE_REGISTERED;
            status.phase = FASTFS_WORKER_PHASE_FRONTEND;
            break;
        default: {
            status.state = FASTFS_WORKER_STATE_READY;
            status.phase = FASTFS_WORKER_PHASE_FRONTEND;
            status.ready = 1;
            if (with_descriptor) {
                const fastfs_worker_descriptor_ref descriptor =
                    test_reconnect_descriptor();
                status.view_id_valid = 1;
                status.generation_id_valid = 1;
                status.view_id = descriptor.view_id;
                status.generation_id = descriptor.generation_id;
                status.descriptor = descriptor;
            }
            break;
        }
        }
        if (index >= 2) {
            status.registration_valid = 1;
            status.service_epoch = k_test_reconnect_service_epoch;
            status.registration_token = test_runtime_id(0x91);
            if (wrong_final_epoch && index == 5)
                ++status.service_epoch;
        }
        if (!fastfs_worker_status_is_valid(&status) ||
            !child_write_frame(
                pipe, FASTFS_WORKER_MESSAGE_STATUS,
                FASTFS_IPC_FRAME_FLAG_RESPONSE,
                test_runtime_id(static_cast<uint8_t>(0xc1 + index)),
                &status, sizeof(status))) {
            return false;
        }
    }
    return true;
}

bool child_complete_stop_protocol(
    HANDLE pipe,
    const fastfs_ipc_frame_header &header,
    const std::vector<uint8_t> &payload,
    bool with_descriptor)
{
    uint64_t creation_time = 0;
    if (!current_process_creation_time(&creation_time)) return false;
    if (header.message_type != FASTFS_WORKER_MESSAGE_STOP ||
        header.flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
        fastfs_runtime_id_is_zero(&header.request_id) || !payload.empty()) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }

    for (size_t index = 0; index != 2; ++index) {
        fastfs_worker_status status;
        fastfs_worker_status_init(&status);
        status.state = index == 0 ? FASTFS_WORKER_STATE_DRAINING
                                  : FASTFS_WORKER_STATE_STOPPED;
        status.phase = FASTFS_WORKER_PHASE_CONTROL;
        status.worker_id = test_reconnect_worker_id();
        status.process_id = GetCurrentProcessId();
        status.process_creation_time = creation_time;
        if (index == 0) {
            status.service_epoch = k_test_reconnect_service_epoch;
            status.registration_token = test_runtime_id(0x91);
            status.registration_valid = 1;
            if (with_descriptor) {
                const fastfs_worker_descriptor_ref descriptor =
                    test_reconnect_descriptor();
                status.view_id_valid = 1;
                status.generation_id_valid = 1;
                status.view_id = descriptor.view_id;
                status.generation_id = descriptor.generation_id;
                status.descriptor = descriptor;
            }
        }
        if (!fastfs_worker_status_is_valid(&status) ||
            !child_write_frame(
                pipe, FASTFS_WORKER_MESSAGE_STATUS,
                FASTFS_IPC_FRAME_FLAG_RESPONSE,
                test_runtime_id(static_cast<uint8_t>(0xb1 + index)),
                &status, sizeof(status))) {
            return false;
        }
    }
    return true;
}

bool parse_inherited_handle(const wchar_t *value, HANDLE *out)
{
    if (value == nullptr || out == nullptr || *value == L'\0') return false;
    uintptr_t parsed = 0;
    for (const wchar_t *cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') return false;
        const uintptr_t digit = static_cast<uintptr_t>(*cursor - L'0');
        if (parsed > (UINTPTR_MAX - digit) / static_cast<uintptr_t>(10))
            return false;
        parsed = parsed * static_cast<uintptr_t>(10) + digit;
    }
    if (parsed == 0) return false;
    *out = reinterpret_cast<HANDLE>(parsed);
    DWORD flags = 0;
    return GetHandleInformation(*out, &flags) != FALSE &&
           SetHandleInformation(*out, HANDLE_FLAG_INHERIT, 0) != FALSE;
}

int child_mode(int argc, wchar_t **argv)
{
    std::wstring control_pipe;
    bool child_should_exit = false;
    bool child_should_hold = false;
    bool child_should_reconnect = false;
    bool child_reconnect_with_descriptor = false;
    bool child_should_stop = false;
    bool child_initial_ready = false;
    bool child_initial_ready_after_listener_loss = false;
    bool child_initial_ready_wrong_epoch = false;
    bool child_initial_ready_zero_descriptor = false;
    bool service_owned_launch = false;
    HANDLE start_gate = nullptr;
    HANDLE job_pin = nullptr;
    for (int index = 1; index < argc; ++index) {
        if (std::wcscmp(argv[index], L"--supervisor-child-probe") == 0) {
            continue;
        }
        if (std::wcscmp(argv[index], L"--supervisor-child-exit") == 0) {
            child_should_exit = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--supervisor-child-hold") == 0) {
            child_should_hold = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--supervisor-child-reconnect") == 0) {
            child_should_reconnect = true;
            continue;
        }
        if (std::wcscmp(argv[index],
                        L"--supervisor-child-reconnect-shared") == 0) {
            child_should_reconnect = true;
            child_reconnect_with_descriptor = true;
            continue;
        }
        if (std::wcscmp(argv[index],
                        L"--supervisor-child-stop-shared") == 0) {
            child_should_reconnect = true;
            child_reconnect_with_descriptor = true;
            child_should_stop = true;
            continue;
        }
        if (std::wcscmp(argv[index],
                        L"--supervisor-child-initial-ready-shared") == 0) {
            child_initial_ready = true;
            child_should_stop = true;
            continue;
        }
        if (std::wcscmp(argv[index],
                        L"--supervisor-child-initial-ready-after-listener-loss") == 0) {
            child_initial_ready = true;
            child_should_stop = true;
            child_initial_ready_after_listener_loss = true;
            continue;
        }
        if (std::wcscmp(argv[index],
                        L"--supervisor-child-initial-ready-legacy") == 0) {
            child_initial_ready = true;
            child_initial_ready_zero_descriptor = true;
            child_should_stop = true;
            continue;
        }
        if (std::wcscmp(
                argv[index],
                L"--supervisor-child-initial-ready-wrong-epoch-shared") == 0) {
            child_initial_ready = true;
            child_initial_ready_wrong_epoch = true;
            child_should_stop = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--service-owned") == 0) {
            service_owned_launch = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--start-gate-handle") == 0 &&
            index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index], &start_gate)) return 90;
            continue;
        }
        if (std::wcscmp(argv[index], L"--job-pin-handle") == 0 &&
            index + 1 < argc) {
            if (!parse_inherited_handle(argv[++index], &job_pin)) return 90;
            continue;
        }
        if (std::wcscmp(argv[index], L"--timeout-ms") == 0 &&
            index + 1 < argc) {
            ++index;
            continue;
        }
        if (std::wcscmp(argv[index], L"--control-pipe") == 0 &&
            index + 1 < argc) {
            control_pipe = argv[++index];
            continue;
        }
        return 90;
    }
    if (!service_owned_launch || (start_gate == nullptr) != (job_pin == nullptr))
        return 94;
    ScopedHandle start_gate_guard(start_gate);
    ScopedHandle job_pin_guard(job_pin);
    std::array<wchar_t, 32768> child_path{};
    std::array<wchar_t, 32768> system_path{};
    const DWORD child_path_length = GetEnvironmentVariableW(
        L"PATH", child_path.data(), static_cast<DWORD>(child_path.size()));
    const UINT system_path_length = GetSystemDirectoryW(
        system_path.data(), static_cast<UINT>(system_path.size()));
    if (child_path_length == 0 || child_path_length >= child_path.size() ||
        system_path_length == 0 || system_path_length >= system_path.size() ||
        CompareStringOrdinal(child_path.data(), -1, system_path.data(), -1,
                             TRUE) != CSTR_EQUAL) return 95;
    if (child_should_exit) return 0;
    if (child_should_hold) {
        Sleep(10000);
        return 0;
    }
    if (start_gate != nullptr) {
        if (WaitForSingleObject(start_gate, 15000) != WAIT_OBJECT_0)
            return 100;
        start_gate_guard = ScopedHandle{};
    }
    if (control_pipe.empty()) return 91;
    if (child_initial_ready_after_listener_loss) {
        ScopedHandle listener_event(OpenEventW(
            SYNCHRONIZE, FALSE,
            pre_ready_listener_event_name(control_pipe).c_str()));
        if (listener_event.get() == nullptr ||
            WaitForSingleObject(listener_event.get(), 15000) != WAIT_OBJECT_0)
            return 101;
        /* Child 尚未开始发送初次 STATUS；仅模拟首个 listener 丢失。
         * 允许短暂窗口里重建同名 listener，不接受半截 STATUS 重播。 */
        const ULONGLONG deadline = GetTickCount64() + 15000;
        while (GetTickCount64() < deadline) {
            ScopedHandle reopened_pipe(CreateFileW(
                control_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (reopened_pipe.get() != INVALID_HANDLE_VALUE) {
                if (!child_complete_initial_ready_protocol(
                        reopened_pipe.get(), false, true)) return 102;
                fastfs_ipc_frame_header stop_header{};
                std::vector<uint8_t> stop_payload;
                if (!child_read_frame(reopened_pipe.get(), &stop_header,
                                      &stop_payload)) return 103;
                return child_complete_stop_protocol(
                    reopened_pipe.get(), stop_header, stop_payload, true)
                    ? 0 : 104;
            }
            const DWORD detail = GetLastError();
            if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY)
                return 105;
            Sleep(25);
        }
        return 106;
    }
    if (child_should_reconnect) {
        /* launch_worker 已建立第一代 pipe；先等旧 Service 关闭它，
         * 再连接重启后的同名 instance 并执行真实的 protocol 回合。 */
        ScopedHandle original_pipe(CreateFileW(
            control_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (original_pipe.get() == INVALID_HANDLE_VALUE) return 97;
        uint8_t original_signal = 0;
        DWORD original_received = 0;
        if (ReadFile(original_pipe.get(), &original_signal,
                     sizeof(original_signal), &original_received, nullptr) !=
                FALSE &&
            original_received == sizeof(original_signal)) {
            return 97;
        }
        const DWORD original_disconnect_error = GetLastError();
        if (original_disconnect_error != ERROR_BROKEN_PIPE &&
            original_disconnect_error != ERROR_NO_DATA &&
            original_disconnect_error != ERROR_PIPE_NOT_CONNECTED) {
            return 97;
        }

        const ULONGLONG deadline = GetTickCount64() + 15000;
        while (GetTickCount64() < deadline) {
            ScopedHandle reconnect_pipe(CreateFileW(
                control_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (reconnect_pipe.get() != INVALID_HANDLE_VALUE) {
                if (!child_complete_reconnect_protocol(
                        reconnect_pipe.get(), child_reconnect_with_descriptor)) {
                    const DWORD detail = GetLastError();
                    if (detail != ERROR_BROKEN_PIPE &&
                        detail != ERROR_NO_DATA &&
                        detail != ERROR_PIPE_NOT_CONNECTED) {
                        return 98;
                    }
                    Sleep(25);
                    continue;
                }
                if (child_should_stop) {
                    fastfs_ipc_frame_header stop_header{};
                    std::vector<uint8_t> stop_payload;
                    if (!child_read_frame(reconnect_pipe.get(), &stop_header,
                                          &stop_payload)) {
                        /* Failed descriptor/epoch proof closes this Service's
                         * pipe; retain the synthetic Worker for a later reattach. */
                        Sleep(25);
                        continue;
                    }
                    if (!child_complete_stop_protocol(
                            reconnect_pipe.get(), stop_header, stop_payload,
                            child_reconnect_with_descriptor))
                        return 99;
                    return 0;
                }
                uint8_t signal = 0;
                DWORD received = 0;
                if (ReadFile(reconnect_pipe.get(), &signal, sizeof(signal),
                             &received, nullptr) != FALSE &&
                    received == sizeof(signal) && signal == 0x5a) {
                    return 0;
                }
            } else {
                const DWORD detail = GetLastError();
                if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY)
                    return 97;
            }
            Sleep(25);
        }
        return 96;
    }
    ScopedHandle pipe(CreateFileW(control_pipe.c_str(),
                                  GENERIC_READ | GENERIC_WRITE,
                                  0,
                                  nullptr,
                                  OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL,
                                  nullptr));
    if (pipe.get() == INVALID_HANDLE_VALUE) return 92;
    if (child_initial_ready) {
        if (!child_complete_initial_ready_protocol(
                pipe.get(), child_initial_ready_wrong_epoch,
                !child_initial_ready_zero_descriptor)) return 94;
        fastfs_ipc_frame_header stop_header{};
        std::vector<uint8_t> stop_payload;
        if (!child_read_frame(pipe.get(), &stop_header, &stop_payload)) {
            if (child_initial_ready_wrong_epoch) Sleep(1000);
            return 95;
        }
        if (!child_complete_stop_protocol(
                pipe.get(), stop_header, stop_payload,
                !child_initial_ready_zero_descriptor)) return 96;
        return 0;
    }
    uint8_t signal = 0;
    DWORD received = 0;
    if (ReadFile(pipe.get(), &signal, sizeof(signal), &received, nullptr) ==
            FALSE ||
        received != sizeof(signal) || signal != 0x5a) return 93;
    return 0;
}

bool current_user_sid(std::vector<uint8_t> *out)
{
    fastfs::service::PeerIdentity identity;
    if (out == nullptr ||
        !fastfs::service::capture_current_process_identity(&identity))
        return false;
    *out = identity.user_sid;
    return !out->empty();
}

bool duplicate_admission_process(HANDLE process, HANDLE *out)
{
    if (process == nullptr || out == nullptr) return false;
    *out = nullptr;
    return DuplicateHandle(
               GetCurrentProcess(), process, GetCurrentProcess(), out,
               PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE |
                   SYNCHRONIZE,
               FALSE, 0) != FALSE;
}

bool private_pipe_owner_and_dacl_match(
    HANDLE pipe,
    const std::vector<uint8_t> &worker_sid)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    const DWORD query = GetSecurityInfo(
        pipe, SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    if (query != ERROR_SUCCESS || descriptor == nullptr || owner == nullptr ||
        dacl == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        return false;
    }

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system_sid{};
    DWORD system_sid_size = static_cast<DWORD>(system_sid.size());
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION info{};
    bool ok = CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid.data(),
                                 &system_sid_size) != FALSE &&
        EqualSid(owner, const_cast<uint8_t *>(worker_sid.data())) != FALSE &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) != FALSE &&
        info.AceCount == 2;

    bool saw_worker = false;
    bool saw_system = false;
    GENERIC_MAPPING pipe_mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                 FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    DWORD expected_worker_mask = GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE;
    DWORD expected_system_mask = GENERIC_ALL;
    MapGenericMask(&expected_worker_mask, &pipe_mapping);
    MapGenericMask(&expected_system_mask, &pipe_mapping);
    for (DWORD index = 0; ok && index < info.AceCount; ++index) {
        void *raw = nullptr;
        if (GetAce(dacl, index, &raw) == FALSE || raw == nullptr) {
            ok = false;
            break;
        }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
            ace->Header.AceFlags != 0) {
            ok = false;
            break;
        }
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        if (ace->Header.AceSize <
            offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8) {
            ok = false;
            break;
        }
        const auto *sid_header = reinterpret_cast<const uint8_t *>(sid);
        const BYTE sub_authority_count = sid_header[1];
        if (sub_authority_count > SID_MAX_SUB_AUTHORITIES ||
            ace->Header.AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8 +
                                      sub_authority_count * sizeof(DWORD) ||
            IsValidSid(sid) == FALSE) {
            ok = false;
            break;
        }
        const DWORD actual_sid_size = GetLengthSid(sid);
        const DWORD worker_sid_size =
            GetLengthSid(const_cast<uint8_t *>(worker_sid.data()));
        const DWORD system_sid_length = GetLengthSid(system_sid.data());
        if ((actual_sid_size != worker_sid_size &&
             actual_sid_size != system_sid_length) ||
            ace->Header.AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) +
                                      actual_sid_size) {
            ok = false;
            break;
        }
        DWORD mask = ace->Mask;
        MapGenericMask(&mask, &pipe_mapping);
        if (EqualSid(sid, const_cast<uint8_t *>(worker_sid.data())) != FALSE &&
            mask == expected_worker_mask)
            saw_worker = true;
        else if (EqualSid(sid, system_sid.data()) != FALSE &&
                 mask == expected_system_mask)
            saw_system = true;
        else
            ok = false;
    }
    ok = ok && saw_worker && saw_system;
    LocalFree(descriptor);
    return ok;
}

bool exercise_live_child()
{
    using namespace fastfs::service;
    ServiceOwnedWorker untracked_worker;
    CHECK("没有原始 Process HANDLE 时进程观察保持 Unknown",
          untracked_worker.observe_process(1, 1) ==
              ServiceOwnedWorkerProcessObservation::Unknown);
    ServiceWorkerSupervisor supervisor;
    std::vector<uint8_t> user_sid;
    CHECK("捕获隔离测试进程 SID", current_user_sid(&user_sid));
    DWORD error = ERROR_SUCCESS;
    CHECK("匿名身份不能初始化 worker supervisor",
          [&] {
              std::vector<uint8_t> denied_sid;
              return anonymous_sid(&denied_sid) &&
                     !supervisor.initialize_for_test(denied_sid, &error);
          }());
    CHECK("当前测试 SID 可初始化 supervisor",
          supervisor.initialize_for_test(user_sid, &error));

    std::wstring pipe_name;
    CHECK("生成不可预测的 private pipe 名称",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error) && pipe_name.size() < 256);

    bool admitted = false;
    bool rolled_back = false;
    HANDLE raw_admission_process = nullptr;
    DWORD admitted_pid = 0;
    ServiceOwnedWorker worker;
    const bool launched = supervisor.launch_worker(
              {L"--supervisor-child-probe"}, pipe_name, nullptr, 5000,
              [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
                  admitted = true;
                  admitted_pid = identity.process_id;
                  const bool suspended =
                      WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
                  if (!suspended || !identity.is_valid() ||
                      identity.process_id == GetCurrentProcessId() ||
                      !duplicate_admission_process(process,
                                                   &raw_admission_process)) {
                      if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                      return false;
                  }
                  return true;
              },
              [&](const PeerIdentity &) { rolled_back = true; },
              &worker, &error);
    CHECK("创建并认证挂起子进程的 private control pipe", launched);
    CHECK("admission 在 ResumeThread 前发生", admitted && !rolled_back);
    CHECK("返回对象保留原始进程句柄、pipe 与 exact identity",
          worker.valid() && worker.process_handle() != nullptr &&
              worker.control_pipe() != INVALID_HANDLE_VALUE &&
              worker.process_id() == admitted_pid &&
              worker.process_creation_time() != 0);

    SecurityId stable_worker_id{};
    stable_worker_id[0] = 0xa5;
    ServiceOwnedWorkerTable worker_table;
    CHECK("未托管 stable ID 返回 NotTracked，不声称 OS 进程不存在",
          worker_table.observe(stable_worker_id, worker.process_id(),
                               worker.process_creation_time(),
                               worker.identity()) ==
              ServiceOwnedWorkerProcessObservation::NotTracked);
    {
        ServiceOwnedWorkerTable::AdoptionReservation abandoned_reservation;
        CHECK("launch 前取消会释放尚未发布的 table 槽位",
              worker_table.reserve_adoption(stable_worker_id,
                                            &abandoned_reservation) &&
                  abandoned_reservation.active());
    }
    ServiceOwnedWorkerTable::AdoptionReservation adoption_reservation;
    CHECK("取消后可重试预分配 table node 并独占 stable ID",
          worker_table.reserve_adoption(stable_worker_id,
                                        &adoption_reservation) &&
              adoption_reservation.active());
    ServiceOwnedWorkerTable::AdoptionReservation duplicate_reservation;
    CHECK("同一 stable ID 的并发预留被拒绝",
          !worker_table.reserve_adoption(stable_worker_id,
                                         &duplicate_reservation) &&
              !duplicate_reservation.active());
    CHECK("普通 adopt 不得绕过尚未提交的 HANDLE 槽位预留",
          !worker_table.adopt(stable_worker_id, &worker) && worker.valid());
    CHECK("Supervisor 返回后通过预分配槽位立即接管原始 Worker HANDLE",
          worker_table.adopt_reserved(&adoption_reservation, &worker) &&
              !adoption_reservation.active() &&
              worker_table.size() == 1 && !worker.valid());
    ServiceOwnedWorkerTable::Lease worker_lease;
    CHECK("Worker table Lease 保留精确 Worker/pipe 生命周期",
          worker_table.acquire(stable_worker_id, &worker_lease) &&
              static_cast<bool>(worker_lease));
    const ServiceOwnedWorker &tracked_worker = *worker_lease;
    CHECK("stable ID、admitted peer 与原始句柄共同确认 ExactAlive",
          worker_table.observe(stable_worker_id,
                               tracked_worker.process_id(),
                               tracked_worker.process_creation_time(),
                               tracked_worker.identity()) ==
              ServiceOwnedWorkerProcessObservation::ExactAlive);

    PeerIdentity pipe_peer;
    DWORD pipe_client_pid = 0;
    CHECK("named pipe 报告的 client PID 与原进程句柄一致",
          GetNamedPipeClientProcessId(tracked_worker.control_pipe(),
                                      &pipe_client_pid) != FALSE &&
              pipe_client_pid == tracked_worker.process_id());
    CHECK("private pipe owner 是 Worker Service SID，DACL 仅含该 SID 与 SYSTEM",
          private_pipe_owner_and_dacl_match(tracked_worker.control_pipe(), user_sid));
    CHECK("从 Service 原始进程句柄重捕获真实 Token/映像身份",
          capture_process_identity_from_handle(tracked_worker.process_handle(),
                                               &pipe_peer));
    CHECK("peer PID、创建时间、Token 域和映像均绑定到原 Worker",
          tracked_worker.matches_exact_peer(pipe_peer));
    CHECK("原始 HANDLE 与 journal PID/creation-time 精确一致时为 ExactAlive",
          tracked_worker.observe_process(tracked_worker.process_id(),
                                         tracked_worker.process_creation_time()) ==
              ServiceOwnedWorkerProcessObservation::ExactAlive);
    CHECK("journal PID 不同不能把另一个进程误判为精确存活",
          tracked_worker.observe_process(tracked_worker.process_id() + 1,
                                         tracked_worker.process_creation_time()) ==
              ServiceOwnedWorkerProcessObservation::IdentityMismatch);
    CHECK("journal creation-time 不同不能把复用 PID 误判为精确存活",
          tracked_worker.observe_process(tracked_worker.process_id(),
                                         tracked_worker.process_creation_time() + 1) ==
              ServiceOwnedWorkerProcessObservation::IdentityMismatch);
    PeerIdentity forged = pipe_peer;
    ++forged.process_id;
    CHECK("同一用户下不同 PID 不能冒充 Worker",
          !tracked_worker.matches_exact_peer(forged));
    CHECK("不同 registration peer 不能借 stable ID 获得进程存活证据",
          worker_table.observe(stable_worker_id,
                               tracked_worker.process_id(),
                               tracked_worker.process_creation_time(),
                               forged) ==
              ServiceOwnedWorkerProcessObservation::IdentityMismatch);

    HANDLE raw_duplicate = nullptr;
    CHECK("保留的 CreateProcess HANDLE 可作精确目标进程",
          DuplicateHandle(GetCurrentProcess(), tracked_worker.process_handle(),
                          GetCurrentProcess(), &raw_duplicate,
                          PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION |
                              SYNCHRONIZE,
                          FALSE, 0) != FALSE);
    ScopedHandle duplicate_process(raw_duplicate);

    const uint8_t release = 0x5a;
    DWORD written = 0;
    CHECK("private pipe 可双向承载后续 WorkerControl 协议",
          WriteFile(tracked_worker.control_pipe(), &release, sizeof(release), &written,
                    nullptr) != FALSE && written == sizeof(release));
    CHECK("受控子进程按协议退出",
          WaitForSingleObject(tracked_worker.process_handle(), 5000) == WAIT_OBJECT_0);
    CHECK("仅原始 HANDLE signaled 且身份精确时报告 ExactDead",
          worker_table.observe(stable_worker_id,
                               tracked_worker.process_id(),
                               tracked_worker.process_creation_time(),
                               tracked_worker.identity()) ==
              ServiceOwnedWorkerProcessObservation::ExactDead);
    ScopedHandle admission_process(raw_admission_process);
    DWORD exit_code = STILL_ACTIVE;
    CHECK("子进程结果可由原始句柄核验",
          GetExitCodeProcess(tracked_worker.process_handle(), &exit_code) != FALSE &&
              exit_code == 0);
    CHECK("尚有 Lease 时不能移除 exact-dead Worker 并丢失句柄所有权",
          !worker_table.erase_if_exact_dead(
              stable_worker_id, tracked_worker.process_id(),
              tracked_worker.process_creation_time(), tracked_worker.identity()) &&
          worker_table.size() == 1);
    const DWORD tracked_pid = tracked_worker.process_id();
    const uint64_t tracked_creation = tracked_worker.process_creation_time();
    const PeerIdentity tracked_identity = tracked_worker.identity();
    worker_lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("确认 exact dead 且外部 Lease 已释放后才能移除句柄",
          worker_table.erase_if_exact_dead(
              stable_worker_id, tracked_pid, tracked_creation,
              tracked_identity) &&
          worker_table.size() == 0 &&
          worker_table.observe(stable_worker_id, tracked_pid,
                               tracked_creation, tracked_identity) ==
              ServiceOwnedWorkerProcessObservation::NotTracked);
    return g_failures == 0;
}

bool exercise_temporary_launch_fence()
{
    using namespace fastfs::service;
    ServiceWorkerSupervisor supervisor;
    std::vector<uint8_t> sid;
    DWORD error = ERROR_SUCCESS;
    std::wstring pipe;
    const bool ready = current_user_sid(&sid) && supervisor.initialize_for_test(sid, &error) &&
        ServiceWorkerSupervisor::generate_control_pipe_name(&pipe, &error);
    CHECK("SHARE-150 临时 fence 使用独立 SID/pipe", ready);
    if (!ready) return false;
    ServiceOwnedWorker worker;
    bool admitted = false, rolled_back = false;
    const auto admit = [&](HANDLE process, const PeerIdentity &identity, DWORD *) {
        admitted = process && identity.is_valid() && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
        return admitted;
    };
    const auto rollback = [&](const PeerIdentity &) { rolled_back = true; };
    const bool created = supervisor.create_admitted_temporary_worker(
        {L"--supervisor-child-probe"}, pipe, admit, rollback, &worker, &error);
    CHECK("SHARE-150 新临时 child 仅创建/admit，不连接或提前运行", created && admitted &&
        !rolled_back && worker.needs_cleanup() && !worker.valid() &&
        worker.launch_phase() == ServiceOwnedWorkerLaunchPhase::TemporarySuspended);
    if (!created) return false;
    HANDLE exact = nullptr;
    const bool duplicated = duplicate_admission_process(worker.process_handle(), &exact);
    ScopedHandle child(exact);
    ServiceOwnedWorker moved(std::move(worker));
    CHECK("SHARE-150 move 不丢原进程/挂起线程/Job 所有权", duplicated &&
        moved.needs_cleanup() && !worker.needs_cleanup() &&
        moved.launch_phase() == ServiceOwnedWorkerLaunchPhase::TemporarySuspended);
    ScopedHandle cancelled(CreateEventW(nullptr, TRUE, TRUE, nullptr));
    CHECK("SHARE-150 STOP fence 不释放挂起线程", cancelled.get() &&
        !supervisor.release_temporary_worker_start_and_connect(&moved, cancelled.get(), 1000, &error) &&
        moved.launch_phase() == ServiceOwnedWorkerLaunchPhase::TemporarySuspended);
    CHECK("SHARE-150 显式放行后才认证 pipe 并进入可用阶段",
        supervisor.release_temporary_worker_start_and_connect(&moved, nullptr, 5000, &error) &&
        moved.valid() && moved.launch_phase() == ServiceOwnedWorkerLaunchPhase::TemporaryControlConnected);
    CHECK("SHARE-150 已运行临时 Worker 不能二次 Resume", !supervisor.release_temporary_worker_start_and_connect(
        &moved, nullptr, 1000, &error));
    moved = ServiceOwnedWorker{};
    CHECK("SHARE-150 reset 关闭最后 Service Job HANDLE 后原 child 精确退出", child.get() &&
        WaitForSingleObject(child.get(), 10000) == WAIT_OBJECT_0);
    return g_failures == 0;
}

bool exercise_gated_launch_phases()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    CHECK("gated launch 捕获隔离测试 SID", current_user_sid(&user_sid));
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("gated launch 初始化隔离 supervisor",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("gated launch 生成 private pipe 名称",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));

    bool admitted = false;
    ServiceOwnedWorker worker;
    const bool created = supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-shared"}, pipe_name,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            admitted = true;
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &worker, &error);
    CHECK("create/admit gated child 不等待 pipe 且保留 process-only 对象",
          created && admitted &&
              worker.launch_phase() == ServiceOwnedWorkerLaunchPhase::GatedAdmitted &&
              !worker.valid() && worker.needs_cleanup() &&
              worker.control_pipe() != INVALID_HANDLE_VALUE &&
              worker.launch_job_name().size() > 0 &&
              worker.launch_gate_name().size() > 0);
    if (!created) return false;

    CHECK("gate 尚未释放时 child 仍精确存活",
          worker.observe_process(worker.process_id(),
                                 worker.process_creation_time()) ==
              ServiceOwnedWorkerProcessObservation::ExactAlive);
    DWORD pipe_client_pid = 0;
    CHECK("gate 尚未释放时 child 尚未连接 control pipe",
          GetNamedPipeClientProcessId(worker.control_pipe(), &pipe_client_pid) ==
              FALSE);

    ScopedHandle reopened_job(OpenJobObjectW(
        JOB_OBJECT_QUERY, FALSE, worker.launch_job_name().c_str()));
    JOBOBJECT_BASIC_PROCESS_ID_LIST process_ids{};
    DWORD returned = 0;
    const bool job_query = reopened_job.get() != nullptr &&
        QueryInformationJobObject(reopened_job.get(),
                                  JobObjectBasicProcessIdList,
                                  &process_ids, sizeof(process_ids),
                                  &returned) != FALSE;
    CHECK("命名 Job 可按确定性名称重开并保留唯一 child",
          job_query && process_ids.NumberOfAssignedProcesses == 1 &&
              process_ids.NumberOfProcessIdsInList == 1 &&
              process_ids.ProcessIdList[0] == worker.process_id());

    SecurityId stable_worker_id{};
    stable_worker_id[0] = 0x6a;
    ServiceOwnedWorkerTable table;
    ServiceOwnedWorkerTable::AdoptionReservation reservation;
    CHECK("gated process-only Worker 可先预留 table 槽位",
          table.reserve_adoption(stable_worker_id, &reservation));
    const DWORD expected_pid = worker.process_id();
    const uint64_t expected_creation = worker.process_creation_time();
    const PeerIdentity expected_peer = worker.identity();
    CHECK("Host 在 gate 前接管 exact process HANDLE",
          table.adopt_reserved(&reservation, &worker) && !worker.valid());
    ServiceOwnedWorkerTable::Lease lease;
    CHECK("接管后可取得 gated Worker lease",
          table.acquire(stable_worker_id, &lease) && static_cast<bool>(lease));
    if (!lease) return false;

    CHECK("持久化身份前 gate release 仍可由明确 API 控制",
          supervisor.release_gated_worker_start(lease.operator->(), &error) &&
              lease->launch_phase() ==
                  ServiceOwnedWorkerLaunchPhase::GatedStartReleased);
    CHECK("gate release 后建立并认证精确 control pipe",
          supervisor.connect_gated_worker_control_pipe(
              lease.operator->(), nullptr, 5000, &error) &&
              lease->launch_phase() ==
                  ServiceOwnedWorkerLaunchPhase::GatedControlConnected &&
              lease->valid());
    if (!lease->valid()) return false;

    CHECK("gated 初始 READY 消费完整状态链",
          lease->observe_initial_ready(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, test_reconnect_descriptor(),
              nullptr, 5000, &error));
    CHECK("gated READY 后 STOP 仍只作用于 exact Worker",
          lease->request_stop_and_wait(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, nullptr, 5000, &error));
    CHECK("gated Worker STOP 后原始 HANDLE 为 ExactDead",
          lease->observe_process(expected_pid, expected_creation) ==
              ServiceOwnedWorkerProcessObservation::ExactDead);
    lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("gated exact-dead Worker 仅在 lease 释放后清除",
          table.erase_if_exact_dead(stable_worker_id, expected_pid,
                                    expected_creation, expected_peer) &&
              table.size() == 0);
    return g_failures == 0;
}

bool exercise_gated_unreleased_cross_epoch_prepare()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    CHECK("跨 epoch gate 恢复捕获测试 SID", current_user_sid(&user_sid));
    ServiceWorkerSupervisor old_supervisor;
    ServiceWorkerSupervisor new_supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("旧、新隔离 Supervisor 均持有相同测试 SID",
          old_supervisor.initialize_for_test(user_sid, &error) &&
              new_supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("跨 epoch 恢复生成唯一 durable control pipe token",
          ServiceWorkerSupervisor::generate_control_pipe_name(&pipe_name,
                                                               &error));

    HANDLE raw_exact_process = nullptr;
    ServiceOwnedWorker original;
    const bool created = old_supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-shared"}, pipe_name,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (!identity.is_valid() ||
                !duplicate_admission_process(process, &raw_exact_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &original, &error);
    ScopedHandle exact_process(raw_exact_process);
    CHECK("旧 Supervisor 已创建尚未放行的 Job/gate/pipe 与精确子进程",
          created && original.gated_launch_pending() &&
              original.control_pipe() != INVALID_HANDLE_VALUE &&
              exact_process.get() != nullptr);
    if (!created || exact_process.get() == nullptr) return false;

    const DWORD pid = original.process_id();
    const uint64_t created_at = original.process_creation_time();
    const PeerIdentity exact_peer = original.identity();
    const std::wstring job_name = original.launch_job_name();
    const std::wstring gate_name = original.launch_gate_name();
    ServiceOwnedWorker blocked_by_old_listener;
    const bool simultaneous =
        new_supervisor.prepare_unreleased_gated_worker_for_recovery(
            pipe_name, pid, created_at, &blocked_by_old_listener, &error);
    CHECK("旧 Service listener 仍持有 first instance 时不允许第二 Service 抢接",
          !simultaneous && !blocked_by_old_listener.needs_cleanup());
    original = ServiceOwnedWorker{};
    CHECK("旧 Service 关闭全部本地句柄后精确 Worker 仍在 gate 等待",
          WaitForSingleObject(exact_process.get(), 0) == WAIT_TIMEOUT);

    ServiceOwnedWorker wrong_time;
    const bool mismatched_time =
        new_supervisor.prepare_unreleased_gated_worker_for_recovery(
            pipe_name, pid, created_at + 1, &wrong_time, &error);
    CHECK("durable PID 相同但创建时间不同拒绝 gated prepare",
          !mismatched_time && error == ERROR_ACCESS_DENIED &&
              !wrong_time.needs_cleanup());
    ServiceOwnedWorker wrong_pid;
    uint64_t current_creation_time = 0;
    const bool mismatched_pid = current_process_creation_time(
        &current_creation_time) &&
        new_supervisor.prepare_unreleased_gated_worker_for_recovery(
            pipe_name, GetCurrentProcessId(), current_creation_time,
            &wrong_pid, &error);
    CHECK("仅匹配有效 PID/create-time 仍不能绕过 Job 唯一成员",
          !mismatched_pid && !wrong_pid.needs_cleanup() &&
              error == ERROR_INVALID_DATA);

    ServiceOwnedWorker recovered;
    const bool prepared =
        new_supervisor.prepare_unreleased_gated_worker_for_recovery(
            pipe_name, pid, created_at, &recovered, &error);
    CHECK("新 Service 按 durable token 重开 Job/gate 并重建私有 listener",
          prepared && recovered.gated_launch_pending() &&
              recovered.needs_cleanup() && !recovered.valid() &&
              recovered.control_pipe() != INVALID_HANDLE_VALUE &&
              recovered.launch_job_name() == job_name &&
              recovered.launch_gate_name() == gate_name &&
              identity_matches_exact_peer(exact_peer, recovered.identity()));
    if (!prepared) {
        TerminateProcess(exact_process.get(), ERROR_CANCELLED);
        WaitForSingleObject(exact_process.get(), 5000);
        return false;
    }
    ScopedHandle gate(OpenEventW(
        SYNCHRONIZE, FALSE, gate_name.c_str()));
    CHECK("跨 epoch prepare 之后 gate 仍未放行且 child 尚未连 pipe",
          gate.get() != nullptr &&
              WaitForSingleObject(gate.get(), 0) == WAIT_TIMEOUT &&
              WaitForSingleObject(exact_process.get(), 0) == WAIT_TIMEOUT);

    SecurityId stable_worker_id{};
    stable_worker_id[0] = 0x6b;
    ServiceOwnedWorkerTable table;
    ServiceOwnedWorkerTable::AdoptionReservation reservation;
    CHECK("新 Service 在放行之前先预留并接管精确进程",
          table.reserve_adoption(stable_worker_id, &reservation) &&
              table.adopt_reserved(&reservation, &recovered));
    ServiceOwnedWorkerTable::Lease lease;
    CHECK("新 Service 从 Worker table 获取跨 epoch gated lease",
          table.acquire(stable_worker_id, &lease) && lease);
    if (!lease) {
        TerminateProcess(exact_process.get(), ERROR_CANCELLED);
        WaitForSingleObject(exact_process.get(), 5000);
        return false;
    }
    CHECK("新 Service 完成 listener 重建后才放行旧 gated child",
          new_supervisor.release_gated_worker_start(lease.operator->(), &error) &&
              lease->gated_start_released());
    CHECK("gate 放行后 pipe peer 仍为原 Worker PID/create-time",
          new_supervisor.connect_gated_worker_control_pipe(
              lease.operator->(), nullptr, 5000, &error) && lease->valid());
    CHECK("旧 Worker 在新 Service 完整消费 initial READY",
          lease->observe_initial_ready(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, test_reconnect_descriptor(),
              nullptr, 5000, &error));
    CHECK("跨 epoch 接管只对精确 Worker 发送 STOP",
          lease->request_stop_and_wait(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, nullptr, 5000, &error));
    CHECK("跨 epoch STOP 后只能在精确 dead 时移除表项",
          WaitForSingleObject(exact_process.get(), 0) == WAIT_OBJECT_0);
    lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("跨 epoch gated table 无悬挂 Worker",
          table.erase_if_exact_dead(stable_worker_id, pid, created_at,
                                    exact_peer) && table.size() == 0);
    return g_failures == 0;
}

bool exercise_gated_cross_epoch_signaled_gate_rejected()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    if (!current_user_sid(&user_sid)) return false;
    ServiceWorkerSupervisor old_supervisor;
    ServiceWorkerSupervisor new_supervisor;
    DWORD error = ERROR_SUCCESS;
    if (!old_supervisor.initialize_for_test(user_sid, &error) ||
        !new_supervisor.initialize_for_test(user_sid, &error)) return false;
    std::wstring pipe_name;
    if (!ServiceWorkerSupervisor::generate_control_pipe_name(&pipe_name, &error))
        return false;
    ScopedHandle child_gate(CreateEventW(
        nullptr, TRUE, FALSE,
        pre_ready_listener_event_name(pipe_name).c_str()));
    CHECK("提前触发 gate 测试创建 child 阻塞事件",
          child_gate.get() != nullptr);
    if (child_gate.get() == nullptr) return false;
    HANDLE raw_process = nullptr;
    ServiceOwnedWorker original;
    const bool created = old_supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-after-listener-loss"},
        pipe_name,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (!identity.is_valid() ||
                !duplicate_admission_process(process, &raw_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &original, &error);
    ScopedHandle exact_process(raw_process);
    CHECK("提前触发测试创建 gate-closed 受控子进程", created &&
          exact_process.get() != nullptr && original.gated_launch_pending());
    if (!created || exact_process.get() == nullptr) return false;
    const DWORD pid = original.process_id();
    const uint64_t creation_time = original.process_creation_time();
    const std::wstring gate_name = original.launch_gate_name();
    original = ServiceOwnedWorker{};
    ScopedHandle gate(OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE,
                                 gate_name.c_str()));
    CHECK("同 SID 模拟提前触发 gate 并保留 event 对象",
          gate.get() != nullptr && SetEvent(gate.get()) != FALSE &&
              WaitForSingleObject(exact_process.get(), 0) == WAIT_TIMEOUT);
    ServiceOwnedWorker rejected;
    const bool prepared =
        new_supervisor.prepare_unreleased_gated_worker_for_recovery(
            pipe_name, pid, creation_time, &rejected, &error);
    CHECK("gate 已触发时拒绝恢复为 GatedAdmitted 并不保留进程",
          !prepared && error == ERROR_INVALID_STATE &&
              !rejected.needs_cleanup());
    ServiceOwnedWorker released_candidate;
    bool gate_released = false;
    const bool generic_prepared =
        new_supervisor.prepare_gated_worker_for_recovery(
            pipe_name, pid, creation_time, &gate_released,
            &released_candidate, &error);
    CHECK("新 generic gated recovery 接受已触发 gate 并进入 GatedStartReleased",
          generic_prepared && gate_released &&
              released_candidate.gated_start_released() &&
              released_candidate.needs_cleanup() &&
              released_candidate.control_pipe() != INVALID_HANDLE_VALUE);
    released_candidate = ServiceOwnedWorker{};
    TerminateProcess(exact_process.get(), ERROR_CANCELLED);
    CHECK("提前触发负例只收尾隔离测试中精确子进程",
          WaitForSingleObject(exact_process.get(), 5000) == WAIT_OBJECT_0);
    return g_failures == 0;
}

bool exercise_gated_cross_epoch_multiple_members_rejected()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    if (!current_user_sid(&user_sid)) return false;
    ServiceWorkerSupervisor old_supervisor;
    ServiceWorkerSupervisor new_supervisor;
    DWORD error = ERROR_SUCCESS;
    if (!old_supervisor.initialize_for_test(user_sid, &error) ||
        !new_supervisor.initialize_for_test(user_sid, &error)) return false;
    std::wstring pipe_name;
    if (!ServiceWorkerSupervisor::generate_control_pipe_name(&pipe_name, &error))
        return false;
    HANDLE raw_exact_process = nullptr;
    ServiceOwnedWorker original;
    const bool created = old_supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-shared"}, pipe_name,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (!identity.is_valid() ||
                !duplicate_admission_process(process, &raw_exact_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &original, &error);
    ScopedHandle exact_process(raw_exact_process);
    CHECK("多成员负例创建 gated 测试 Worker", created &&
          exact_process.get() != nullptr);
    if (!created || exact_process.get() == nullptr) return false;
    const DWORD pid = original.process_id();
    const uint64_t created_at = original.process_creation_time();
    const std::wstring job_name = original.launch_job_name();
    original = ServiceOwnedWorker{};

    /* 只在隔离 Job 内扩容并纳入一个 suspended 子进程，随后对其原始
     * HANDLE 定向收尾；不能因为 durable PID 仍正确就忽略第二成员。 */
    ScopedHandle writable_job(OpenJobObjectW(
        JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_ASSIGN_PROCESS,
        FALSE, job_name.c_str()));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION expanded_limit{};
    expanded_limit.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    expanded_limit.BasicLimitInformation.ActiveProcessLimit = 2;
    const bool expanded = writable_job.get() != nullptr &&
        SetInformationJobObject(writable_job.get(),
                                JobObjectExtendedLimitInformation,
                                &expanded_limit, sizeof(expanded_limit)) != FALSE;
    CHECK("仅在隔离测试中扩容 Job 至两个进程", expanded);
    std::array<wchar_t, 32768> child_image{};
    const DWORD image_length = GetModuleFileNameW(
        nullptr, child_image.data(),
        static_cast<DWORD>(child_image.size()));
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION extra_info{};
    const bool extra_created = expanded && image_length > 0 &&
        image_length < child_image.size() &&
        CreateProcessW(child_image.data(), nullptr, nullptr, nullptr,
                       FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                       nullptr, nullptr, &startup, &extra_info) != FALSE;
    ScopedHandle extra_process(extra_info.hProcess);
    ScopedHandle extra_thread(extra_info.hThread);
    const bool assigned = extra_created &&
        AssignProcessToJobObject(writable_job.get(),
                                 extra_process.get()) != FALSE;
    CHECK("实际创建并加入第二个尚未执行的 Job 成员", assigned);
    if (assigned) {
        ServiceOwnedWorker ambiguous;
        const bool prepared =
            new_supervisor.prepare_unreleased_gated_worker_for_recovery(
                pipe_name, pid, created_at, &ambiguous, &error);
        CHECK("Job 多成员时不选中单个 durable PID 接管",
              !prepared && error == ERROR_INVALID_DATA &&
                  !ambiguous.needs_cleanup());
    }
    if (extra_process.get() != nullptr) {
        TerminateProcess(extra_process.get(), ERROR_CANCELLED);
        CHECK("仅定向收尾隔离 Job 的第二进程",
              WaitForSingleObject(extra_process.get(), 5000) == WAIT_OBJECT_0);
    }
    TerminateProcess(exact_process.get(), ERROR_CANCELLED);
    CHECK("仅定向收尾多成员负例的原 gated Worker",
          WaitForSingleObject(exact_process.get(), 5000) == WAIT_OBJECT_0);
    return g_failures == 0;
}

bool exercise_gated_pre_ready_listener_rebuild()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    CHECK("pre-READY listener 测试捕获当前用户 SID",
          current_user_sid(&user_sid));
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("pre-READY listener 测试初始化隔离 Supervisor",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("pre-READY listener 测试生成唯一 private pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));
    ScopedHandle listener_event(CreateEventW(
        nullptr, TRUE, FALSE,
        pre_ready_listener_event_name(pipe_name).c_str()));
    CHECK("pre-READY listener 测试创建隔离 child 继续事件",
          listener_event.get() != nullptr);
    if (listener_event.get() == nullptr) return false;

    ServiceOwnedWorker worker;
    const bool created = supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-after-listener-loss"},
        pipe_name,
        [](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &worker, &error);
    CHECK("pre-READY 子进程已 admission 且尚未连接 pipe",
          created && worker.gated_launch_pending() &&
              worker.needs_cleanup());
    if (!created) return false;

    SecurityId stable_worker_id{};
    stable_worker_id[0] = 0x6b;
    ServiceOwnedWorkerTable table;
    ServiceOwnedWorkerTable::AdoptionReservation reservation;
    CHECK("pre-READY 子进程先预留 Worker table slot",
          table.reserve_adoption(stable_worker_id, &reservation));
    const DWORD expected_pid = worker.process_id();
    const uint64_t expected_creation = worker.process_creation_time();
    const PeerIdentity expected_peer = worker.identity();
    CHECK("pre-READY 子进程原始进程句柄由 table 接管",
          table.adopt_reserved(&reservation, &worker));
    ServiceOwnedWorkerTable::Lease lease;
    CHECK("pre-READY 子进程精确 lease 可取得",
          table.acquire(stable_worker_id, &lease));
    if (!lease) return false;

    CHECK("pre-READY 子进程 gate 已释放但未收到业务开始事件",
          supervisor.release_gated_worker_start(lease.operator->(), &error) &&
              lease->gated_start_released());
    CHECK("首次 listener 等待超时关闭 pipe，原进程仍为 ExactAlive",
          !supervisor.connect_gated_worker_control_pipe(
              lease.operator->(), nullptr, 75, &error) &&
              error == ERROR_TIMEOUT &&
              lease->control_pipe() == INVALID_HANDLE_VALUE &&
              lease->gated_start_released() &&
              lease->observe_process(expected_pid, expected_creation) ==
                  ServiceOwnedWorkerProcessObservation::ExactAlive);
    CHECK("listener 失效时不发布 READY/注册 lease",
          !lease->control_ready_for_epoch(k_test_reconnect_service_epoch) &&
              !lease->valid() && lease->needs_cleanup());
    CHECK("已释放 gate 的初始 listener 不可再次走 gate connect API",
          !supervisor.connect_gated_worker_control_pipe(
              lease.operator->(), nullptr, 75, &error) &&
              lease->control_pipe() == INVALID_HANDLE_VALUE);
    CHECK("测试明确放行仍等待事件的同一 child",
          SetEvent(listener_event.get()) != FALSE);
    CHECK("table-tracked 原位重建 listener 并认证原进程",
          supervisor.reattach_tracked_worker_control_pipe(
              lease.operator->(), nullptr, 5000, &error) &&
              lease->launch_phase() ==
                  ServiceOwnedWorkerLaunchPhase::GatedControlConnected &&
              lease->valid() && lease->process_id() == expected_pid &&
              lease->process_creation_time() == expected_creation &&
              identity_matches_exact_peer(lease->identity(), expected_peer));
    CHECK("listener 重建仍须核验全套首启 READY 状态链",
          lease->observe_initial_ready(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, test_reconnect_descriptor(),
              nullptr, 5000, &error));
    CHECK("全套 READY 后才允许对精确 Worker 停止",
          lease->request_stop_and_wait(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, nullptr, 5000, &error));
    if (lease->observe_process(expected_pid, expected_creation) ==
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        TerminateProcess(lease->process_handle(), ERROR_CANCELLED);
        WaitForSingleObject(lease->process_handle(), 5000);
    }
    CHECK("pre-READY listener 旧子进程准确死亡后可移除 table 槽",
          lease->observe_process(expected_pid, expected_creation) ==
              ServiceOwnedWorkerProcessObservation::ExactDead);
    lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("精确死后收口 gated pre-READY Worker table",
          table.erase_if_exact_dead(stable_worker_id, expected_pid,
                                    expected_creation, expected_peer) &&
              table.size() == 0);

    std::wstring partial_pipe_name;
    CHECK("首次 pipe 已连接后失败测试生成第二个 private pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &partial_pipe_name, &error));
    ServiceOwnedWorker partially_started;
    const bool partial_created = supervisor.create_admitted_gated_worker(
        {L"--supervisor-child-initial-ready-wrong-epoch-shared"},
        partial_pipe_name,
        [](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &partially_started, &error);
    CHECK("首个 pipe 连接后中断的独立 gated Worker 已 admission",
          partial_created && partially_started.gated_launch_pending());
    if (!partial_created) return false;
    stable_worker_id[0] = 0x6c;
    ServiceOwnedWorkerTable::AdoptionReservation partial_reservation;
    CHECK("STATUS 中断场景独立 Worker table 槽预留成功",
          table.reserve_adoption(stable_worker_id, &partial_reservation));
    const DWORD partial_pid = partially_started.process_id();
    const uint64_t partial_creation =
        partially_started.process_creation_time();
    const PeerIdentity partial_peer = partially_started.identity();
    CHECK("STATUS 中断场景 table 先取得原始 process HANDLE",
          table.adopt_reserved(&partial_reservation, &partially_started));
    ServiceOwnedWorkerTable::Lease partial_lease;
    CHECK("STATUS 中断场景可取得精确 Worker lease",
          table.acquire(stable_worker_id, &partial_lease));
    if (!partial_lease) return false;
    CHECK("第二个 gated 子进程初次 pipe 连接后保持精确身份",
          supervisor.release_gated_worker_start(partial_lease.operator->(),
                                                &error) &&
              supervisor.connect_gated_worker_control_pipe(
                  partial_lease.operator->(), nullptr, 5000, &error) &&
              partial_lease->launch_phase() ==
                  ServiceOwnedWorkerLaunchPhase::GatedControlConnected);
    CHECK("错误 READY epoch 中断初次状态链并关闭该 pipe",
          !partial_lease->observe_initial_ready(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, test_reconnect_descriptor(),
              nullptr, 5000, &error) &&
              error == ERROR_ACCESS_DENIED &&
              partial_lease->control_pipe() == INVALID_HANDLE_VALUE &&
              partial_lease->needs_cleanup());
    CHECK("已连接但 initial READY 未完成不得降级成 listener-only 重建",
          !supervisor.reattach_tracked_worker_control_pipe(
              partial_lease.operator->(), nullptr, 5000, &error) &&
              error == ERROR_NOT_SUPPORTED &&
              partial_lease->process_id() == partial_pid &&
              partial_lease->process_creation_time() == partial_creation &&
              identity_matches_exact_peer(partial_lease->identity(),
                                          partial_peer) &&
              partial_lease->observe_process(partial_pid,
                                             partial_creation) ==
                  ServiceOwnedWorkerProcessObservation::ExactAlive &&
              !partial_lease->control_ready_for_epoch(
                  k_test_reconnect_service_epoch));
    if (partial_lease->observe_process(partial_pid, partial_creation) ==
        ServiceOwnedWorkerProcessObservation::ExactAlive) {
        TerminateProcess(partial_lease->process_handle(), ERROR_CANCELLED);
        WaitForSingleObject(partial_lease->process_handle(), 5000);
    }
    CHECK("STATUS 中断后仍从原始 HANDLE 精确确认 Worker 已退出",
          partial_lease->observe_process(partial_pid, partial_creation) ==
              ServiceOwnedWorkerProcessObservation::ExactDead);
    partial_lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("STATUS 中断后只对精确死进程解除 table 追踪",
          table.erase_if_exact_dead(stable_worker_id, partial_pid,
                                    partial_creation, partial_peer) &&
              table.size() == 0);
    return g_failures == 0;
}

bool exercise_existing_worker_control_pipe_attach()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    CHECK("reattach 测试捕获当前用户 SID", current_user_sid(&user_sid));
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("reattach 测试 supervisor 初始化",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("reattach 测试生成原 private pipe 名称",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));

    bool admitted = false;
    PeerIdentity launched_identity;
    HANDLE raw_process = nullptr;
    ServiceOwnedWorker original;
    const bool launched = supervisor.launch_worker(
        {L"--supervisor-child-stop-shared"}, pipe_name, nullptr, 5000,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            admitted = true;
            launched_identity = identity;
            if (!identity.is_valid() ||
                !duplicate_admission_process(process, &raw_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &original, &error);
    CHECK("Service-owned child 首次连接原 pipe 并可等待重连",
          launched && admitted && original.valid() && raw_process != nullptr);
    ScopedHandle process_guard(raw_process);
    if (!launched || raw_process == nullptr || !launched_identity.is_valid()) {
        if (raw_process != nullptr &&
            WaitForSingleObject(raw_process, 0) == WAIT_TIMEOUT) {
            TerminateProcess(raw_process, ERROR_CANCELLED);
            WaitForSingleObject(raw_process, 5000);
        }
        return false;
    }

    const DWORD expected_pid = launched_identity.process_id;
    const uint64_t expected_creation =
        launched_identity.process_creation_time;
    const std::wstring persisted_pipe_name = original.control_pipe_name();
    original = ServiceOwnedWorker{};
    CHECK("模拟旧 Service 退出只关闭旧句柄，不误杀原 Worker",
          WaitForSingleObject(process_guard.get(), 0) == WAIT_TIMEOUT);
    ServiceWorkerSupervisor restarted_supervisor;
    CHECK("新 Service epoch 独立初始化同一受信 Worker SID",
          restarted_supervisor.initialize_for_test(user_sid, &error));

    ServiceOwnedWorker rejected_attach;
    CHECK("恢复记录 PID 不匹配时不得附着到其它进程",
          !restarted_supervisor.attach_existing_worker_control_pipe(
              persisted_pipe_name, expected_pid + 1, expected_creation,
              nullptr, 1000, &rejected_attach, &error) &&
              !rejected_attach.valid());
    CHECK("恢复记录 creation-time 不匹配时不得复用同一 PID",
          !restarted_supervisor.attach_existing_worker_control_pipe(
              persisted_pipe_name, expected_pid, expected_creation + 1,
              nullptr, 1000, &rejected_attach, &error) &&
              !rejected_attach.valid());

    ServiceOwnedWorker reattached;
    const bool prepared =
        restarted_supervisor.prepare_existing_worker_for_reattach(
            persisted_pipe_name, expected_pid, expected_creation,
            &reattached, &error);
    CHECK("reattach 前先保留 journal 指定的精确存活进程句柄",
          prepared && !reattached.valid() && reattached.needs_cleanup() &&
              reattached.process_handle() != nullptr &&
              reattached.control_pipe() == INVALID_HANDLE_VALUE &&
              reattached.process_id() == expected_pid &&
              reattached.process_creation_time() == expected_creation &&
              identity_matches_exact_peer(reattached.identity(),
                                           launched_identity));
    const bool attached = prepared &&
        restarted_supervisor.reattach_tracked_worker_control_pipe(
            &reattached, nullptr, 5000, &error);
    CHECK("进程句柄进入 quarantine 对象后再以原名接回 protected pipe",
          attached && reattached.valid() &&
              reattached.process_id() == expected_pid &&
              reattached.process_creation_time() == expected_creation &&
              reattached.matches_exact_peer(launched_identity));
    if (attached) {
        CHECK("重连 pipe 仍只授予 Worker SID 与 SYSTEM",
              private_pipe_owner_and_dacl_match(
                  reattached.control_pipe(), user_sid));
        CHECK("刚接回的原始句柄只能证明 exact alive，不隐含 READY",
              reattached.observe_process(expected_pid, expected_creation) ==
                  ServiceOwnedWorkerProcessObservation::ExactAlive);
        const fastfs_worker_descriptor_ref expected_descriptor =
            test_reconnect_descriptor();
        fastfs_worker_descriptor_ref mismatched_descriptor =
            expected_descriptor;
        mismatched_descriptor.artifact_digest.bytes[0] ^= 0x80;
        CHECK("catalog descriptor 与 READY descriptor 不一致时不得恢复",
              !reattached.complete_control_reconnect(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, mismatched_descriptor,
                  nullptr, 5000, &error));
        CHECK("descriptor 不一致后关闭失步 pipe 且不误判进程退出",
              !reattached.control_ready_for_epoch(
                  k_test_reconnect_service_epoch) &&
                  reattached.control_pipe() == INVALID_HANDLE_VALUE &&
                  reattached.needs_cleanup() &&
                  reattached.observe_process(expected_pid,
                                             expected_creation) ==
                      ServiceOwnedWorkerProcessObservation::ExactAlive);

        const bool epoch_retried =
            restarted_supervisor.reattach_tracked_worker_control_pipe(
                &reattached, nullptr, 5000, &error);
        CHECK("descriptor 拒绝后同一已跟踪 Worker 可原位重新建立 pipe",
              epoch_retried && reattached.valid());
        if (!epoch_retried) {
            if (WaitForSingleObject(process_guard.get(), 0) == WAIT_TIMEOUT) {
                TerminateProcess(process_guard.get(), ERROR_CANCELLED);
                WaitForSingleObject(process_guard.get(), 5000);
            }
            return false;
        }
        CHECK("错误 Service epoch 的 READY 不得完成恢复证明",
              !reattached.complete_control_reconnect(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch + 1, expected_descriptor,
                  nullptr, 5000, &error));
        CHECK("错误 epoch 后关闭失步 pipe、保留仍存活的精确进程句柄",
              reattached.control_pipe() == INVALID_HANDLE_VALUE &&
                  reattached.needs_cleanup() &&
                  reattached.observe_process(
                      expected_pid, expected_creation) ==
                      ServiceOwnedWorkerProcessObservation::ExactAlive);

        const bool retried =
            restarted_supervisor.reattach_tracked_worker_control_pipe(
                &reattached, nullptr, 5000, &error);
        CHECK("错误 epoch 后同一已跟踪 Worker 可原位重新建立 pipe",
              retried && reattached.valid());
        if (!retried) {
            if (WaitForSingleObject(process_guard.get(), 0) == WAIT_TIMEOUT) {
                TerminateProcess(process_guard.get(), ERROR_CANCELLED);
                WaitForSingleObject(process_guard.get(), 5000);
            }
            return false;
        }
        CHECK("当前 epoch READY 握手完成前不能对 Worker 发 STOP",
              !reattached.request_stop_and_wait(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, nullptr, 1000, &error) &&
                  reattached.observe_process(
                      expected_pid, expected_creation) ==
                      ServiceOwnedWorkerProcessObservation::ExactAlive);
        CHECK("Service 消费 challenge 并核对当前 epoch READY/status 身份",
              reattached.complete_control_reconnect(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, expected_descriptor,
                  nullptr, 5000, &error));
        CHECK("只有完成完整握手后才记录该 Service epoch 的 READY 证据",
              reattached.control_ready_for_epoch(
                  k_test_reconnect_service_epoch));
        RegistrationLease reconnected_registration_lease;
        CHECK("reconnect READY 可导出精确当前 Worker 注册 lease",
              reattached.copy_ready_registration_lease(
                  &reconnected_registration_lease) &&
                  reconnected_registration_lease.is_valid() &&
                  reconnected_registration_lease.role ==
                      RegistrationRole::Worker &&
                  reconnected_registration_lease.service_epoch ==
                      k_test_reconnect_service_epoch &&
                  identity_matches_exact_peer(
                      reconnected_registration_lease.peer,
                      reattached.identity()));
        fastfs_mount_id wrong_mount = test_reconnect_mount_id();
        wrong_mount.bytes[0] ^= 0x80;
        CHECK("STOP 的 mount ID 必须匹配刚验证的 READY 握手且不误发命令",
              !reattached.request_stop_and_wait(
                  wrong_mount, test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, nullptr, 1000, &error) &&
                  reattached.control_ready_for_epoch(
                      k_test_reconnect_service_epoch) &&
                  reattached.observe_process(
                      expected_pid, expected_creation) ==
                      ServiceOwnedWorkerProcessObservation::ExactAlive);
        CHECK("Service-owned STOP 收到精确 DRAINING/STOPPED 并等待原句柄退出",
              reattached.request_stop_and_wait(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, nullptr, 5000, &error));
        CHECK("graceful STOP 后失效 READY fence，原始进程句柄观察为 ExactDead",
              !reattached.control_ready_for_epoch(
                  k_test_reconnect_service_epoch) &&
              reattached.observe_process(expected_pid,
                                         expected_creation) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
        CHECK("reconnect Worker STOP 后不再导出过期 registration lease",
              !reattached.copy_ready_registration_lease(
                  &reconnected_registration_lease));
    } else if (WaitForSingleObject(process_guard.get(), 0) == WAIT_TIMEOUT) {
        TerminateProcess(process_guard.get(), ERROR_CANCELLED);
        WaitForSingleObject(process_guard.get(), 5000);
    }
    return g_failures == 0;
}

bool exercise_first_launch_initial_ready_and_stop()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    CHECK("首启 READY 测试捕获当前用户 SID", current_user_sid(&user_sid));
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("首启 READY 测试初始化隔离 supervisor",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("首启 READY 测试生成 private pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));

    bool admitted = false;
    ServiceOwnedWorker worker;
    const bool launched = supervisor.launch_worker(
        {L"--supervisor-child-initial-ready-shared"}, pipe_name, nullptr,
        5000,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            admitted = true;
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &worker, &error);
    CHECK("首启子进程在 admission 后连接到受保护 private pipe",
          launched && admitted && worker.valid());
    if (!launched || !worker.valid()) return false;

    CHECK("首启 READY 前 STOP 被拒绝且不破坏仍存活 Worker pipe",
          !worker.request_stop_and_wait(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, nullptr, 1000, &error) &&
              worker.control_pipe() != INVALID_HANDLE_VALUE &&
              worker.observe_process(worker.process_id(),
                                     worker.process_creation_time()) ==
                  ServiceOwnedWorkerProcessObservation::ExactAlive);
    RegistrationLease registration_lease;
    CHECK("初始 READY 前不能复制 registry lease",
          !worker.copy_ready_registration_lease(&registration_lease));
    const fastfs_worker_descriptor_ref expected_descriptor =
        test_reconnect_descriptor();
    CHECK("首启严格消费完整状态链并核对当前 epoch、进程与 descriptor",
          worker.observe_initial_ready(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, expected_descriptor, nullptr,
              5000, &error));
    CHECK("首启 READY 证明绑定到该 Service epoch",
          worker.control_ready_for_epoch(k_test_reconnect_service_epoch));
    CHECK("首启 READY 可导出仅供 Service 进程内精确清理的 Worker lease",
          worker.copy_ready_registration_lease(&registration_lease) &&
              registration_lease.is_valid() &&
              registration_lease.role == RegistrationRole::Worker &&
              registration_lease.service_epoch ==
                  k_test_reconnect_service_epoch &&
              std::memcmp(registration_lease.stable_id.data(),
                          test_reconnect_worker_id().bytes,
                          registration_lease.stable_id.size()) == 0 &&
              !security_id_is_zero(registration_lease.registration_token) &&
              identity_matches_exact_peer(registration_lease.peer,
                                          worker.identity()));
    CHECK("首启 READY 后 graceful STOP 等待 Worker 原始句柄退出",
          worker.request_stop_and_wait(
              test_reconnect_mount_id(), test_reconnect_worker_id(),
              k_test_reconnect_service_epoch, nullptr, 5000, &error));
    CHECK("首启 Worker STOP 后 READY fence 清除且进程为 ExactDead",
          !worker.control_ready_for_epoch(k_test_reconnect_service_epoch) &&
              worker.observe_process(worker.process_id(),
                                     worker.process_creation_time()) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
    CHECK("STOP 尝试消费 READY 后不能再次复制过期 registration lease",
          !worker.copy_ready_registration_lease(&registration_lease));
    if (worker.process_handle() != nullptr &&
        WaitForSingleObject(worker.process_handle(), 0) == WAIT_TIMEOUT) {
        TerminateProcess(worker.process_handle(), ERROR_CANCELLED);
        WaitForSingleObject(worker.process_handle(), 5000);
    }

    std::wstring legacy_pipe_name;
    CHECK("legacy capability=0 子进程测试生成独立 pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &legacy_pipe_name, &error));
    ServiceOwnedWorker legacy_worker;
    const bool legacy_launched = supervisor.launch_worker(
        {L"--supervisor-child-initial-ready-legacy"}, legacy_pipe_name,
        nullptr, 5000,
        [](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &legacy_worker, &error);
    CHECK("legacy capability=0 子进程通过受保护 private pipe 完成首启",
          legacy_launched && legacy_worker.valid());
    /* capability=0 wire sentinel 是逐字节全零；init() 会写入 schema header。 */
    fastfs_worker_descriptor_ref no_descriptor{};
    if (legacy_launched && legacy_worker.valid()) {
        CHECK("capability=0 READY 接受全零 descriptor 与零 view identity",
              legacy_worker.observe_initial_ready(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, no_descriptor, nullptr,
                  5000, &error));
        const bool legacy_stopped = legacy_worker.request_stop_and_wait(
            test_reconnect_mount_id(), test_reconnect_worker_id(),
            k_test_reconnect_service_epoch, nullptr, 5000, &error);
        CHECK("capability=0 DRAINING 同样接受全零 descriptor 并 graceful STOP",
              legacy_stopped);
        if (legacy_worker.process_handle() != nullptr &&
            WaitForSingleObject(legacy_worker.process_handle(), 0) ==
                WAIT_TIMEOUT) {
            TerminateProcess(legacy_worker.process_handle(), ERROR_CANCELLED);
            WaitForSingleObject(legacy_worker.process_handle(), 5000);
        }
        CHECK("legacy READY 测试精确收尾并观察原始进程句柄退出",
              legacy_worker.observe_process(
                  legacy_worker.process_id(),
                  legacy_worker.process_creation_time()) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
    }

    std::wstring unexpected_descriptor_pipe_name;
    CHECK("非预期 descriptor 子进程测试生成独立 pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &unexpected_descriptor_pipe_name, &error));
    ServiceOwnedWorker unexpected_descriptor_worker;
    const bool unexpected_descriptor_launched = supervisor.launch_worker(
        {L"--supervisor-child-initial-ready-shared"},
        unexpected_descriptor_pipe_name, nullptr, 5000,
        [](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &unexpected_descriptor_worker, &error);
    CHECK("非预期 descriptor 子进程已连接但尚未接受 READY",
          unexpected_descriptor_launched &&
              unexpected_descriptor_worker.valid());
    if (unexpected_descriptor_launched &&
        unexpected_descriptor_worker.valid()) {
        CHECK("零 descriptor expectation 拒绝 READY 携带非零 descriptor",
              !unexpected_descriptor_worker.observe_initial_ready(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, no_descriptor, nullptr,
                  5000, &error));
        if (unexpected_descriptor_worker.process_handle() != nullptr &&
            WaitForSingleObject(
                unexpected_descriptor_worker.process_handle(), 0) ==
                WAIT_TIMEOUT) {
            TerminateProcess(unexpected_descriptor_worker.process_handle(),
                             ERROR_CANCELLED);
            WaitForSingleObject(
                unexpected_descriptor_worker.process_handle(), 5000);
        }
        CHECK("失配 descriptor 子进程在原始 HANDLE 下确认为 ExactDead",
              unexpected_descriptor_worker.observe_process(
                  unexpected_descriptor_worker.process_id(),
                  unexpected_descriptor_worker.process_creation_time()) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
    }

    std::wstring wrong_epoch_pipe_name;
    CHECK("错误 epoch 子进程测试生成独立 pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &wrong_epoch_pipe_name, &error));
    ServiceOwnedWorker wrong_epoch_worker;
    const bool wrong_epoch_launched = supervisor.launch_worker(
        {L"--supervisor-child-initial-ready-wrong-epoch-shared"},
        wrong_epoch_pipe_name, nullptr, 5000,
        [](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            if (process == nullptr || !identity.is_valid() ||
                WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [](const PeerIdentity &) {}, &wrong_epoch_worker, &error);
    CHECK("错误 epoch 首启 Worker 已连接但尚未 READY",
          wrong_epoch_launched && wrong_epoch_worker.valid());
    if (wrong_epoch_launched && wrong_epoch_worker.valid()) {
        CHECK("最终 READY epoch 不匹配时拒绝缓存初始 READY",
              !wrong_epoch_worker.observe_initial_ready(
                  test_reconnect_mount_id(), test_reconnect_worker_id(),
                  k_test_reconnect_service_epoch, expected_descriptor,
                  nullptr, 5000, &error));
        CHECK("READY 失配关闭 pipe 但原始 HANDLE 仍证明 Worker ExactAlive",
              wrong_epoch_worker.control_pipe() == INVALID_HANDLE_VALUE &&
                  wrong_epoch_worker.needs_cleanup() &&
                  wrong_epoch_worker.observe_process(
                      wrong_epoch_worker.process_id(),
                      wrong_epoch_worker.process_creation_time()) ==
                      ServiceOwnedWorkerProcessObservation::ExactAlive);
        if (wrong_epoch_worker.process_handle() != nullptr &&
            WaitForSingleObject(wrong_epoch_worker.process_handle(), 0) ==
                WAIT_TIMEOUT) {
            TerminateProcess(wrong_epoch_worker.process_handle(),
                             ERROR_CANCELLED);
            WaitForSingleObject(wrong_epoch_worker.process_handle(), 5000);
        }
        CHECK("隔离测试显式收尾错误 epoch 子进程并确认 ExactDead",
              wrong_epoch_worker.observe_process(
                  wrong_epoch_worker.process_id(),
                  wrong_epoch_worker.process_creation_time()) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
    }
    return g_failures == 0;
}

bool exercise_failed_start_rolls_back()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    if (!current_user_sid(&user_sid)) return false;
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("失败路径测试 supervisor 初始化",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("失败路径生成 pipe name",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));
    bool admitted = false;
    bool rolled_back = false;
    bool rollback_after_exit = false;
    HANDLE raw_admission_process = nullptr;
    ServiceOwnedWorker failed_worker;
    const bool launched = supervisor.launch_worker(
        {L"--supervisor-child-exit"}, pipe_name, nullptr, 3000,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *) {
            admitted = true;
            return process != nullptr && identity.is_valid() &&
                   duplicate_admission_process(process,
                                               &raw_admission_process);
        },
        [&](const PeerIdentity &) {
            rollback_after_exit = raw_admission_process != nullptr &&
                WaitForSingleObject(raw_admission_process, 0) == WAIT_OBJECT_0;
            rolled_back = true;
        },
        &failed_worker, &error);
    CHECK("退出在连接前的 Worker 被 fail-closed 拒绝",
          !launched && admitted && rolled_back);
    CHECK("只在确认原进程句柄 signaled 后才回滚 admission",
          rollback_after_exit);
    ScopedHandle admission_process(raw_admission_process);
    return g_failures == 0;
}

bool exercise_termination_confirmation_controls_rollback()
{
    using namespace fastfs::service;
    std::vector<uint8_t> user_sid;
    if (!current_user_sid(&user_sid)) return false;
    ServiceWorkerSupervisor supervisor;
    DWORD error = ERROR_SUCCESS;
    CHECK("终止确认测试 supervisor 初始化",
          supervisor.initialize_for_test(user_sid, &error));
    std::wstring pipe_name;
    CHECK("终止确认测试生成 pipe name",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));

    bool admitted = false;
    bool rolled_back = false;
    HANDLE raw_admission_process = nullptr;
    ServiceOwnedWorker worker;
    const bool launched = supervisor.launch_worker(
        {L"--supervisor-child-hold"}, pipe_name, nullptr, 100,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            admitted = true;
            if (!identity.is_valid() ||
                !duplicate_admission_process(process,
                                             &raw_admission_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [&](const PeerIdentity &) { rolled_back = true; },
        &worker, &error);
    CHECK("已确认 TerminateProcess 后有界超时路径回滚",
          !launched && admitted && rolled_back && raw_admission_process != nullptr &&
              WaitForSingleObject(raw_admission_process, 0) == WAIT_OBJECT_0);
    ScopedHandle confirmed_process(raw_admission_process);

    CHECK("拒绝终止模拟测试 supervisor 可再次使用",
          supervisor.initialize_for_test(user_sid, &error));
    CHECK("未确认退出场景生成新 pipe name",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &pipe_name, &error));
    admitted = false;
    rolled_back = false;
    raw_admission_process = nullptr;
    set_worker_supervisor_termination_failure_for_test(true, 100);
    const bool second_launch = supervisor.launch_worker(
        {L"--supervisor-child-hold"}, pipe_name, nullptr, 100,
        [&](HANDLE process, const PeerIdentity &identity, DWORD *failure) {
            admitted = true;
            if (!identity.is_valid() ||
                !duplicate_admission_process(process,
                                             &raw_admission_process)) {
                if (failure != nullptr) *failure = ERROR_ACCESS_DENIED;
                return false;
            }
            return true;
        },
        [&](const PeerIdentity &) { rolled_back = true; },
        &worker, &error);
    set_worker_supervisor_termination_failure_for_test(false);
    ScopedHandle retained_process(raw_admission_process);
    CHECK("终止未确认时不回滚且 admission 句柄仍指向存活子进程",
          !second_launch && admitted && !rolled_back &&
              worker.needs_cleanup() && worker.process_handle() != nullptr &&
              WaitForSingleObject(worker.process_handle(), 0) == WAIT_TIMEOUT);
    const HANDLE quarantined_process = worker.process_handle();
    const PeerIdentity quarantined_identity = worker.identity();
    std::wstring retry_pipe;
    CHECK("quarantine 状态可生成重试探针 pipe",
          ServiceWorkerSupervisor::generate_control_pipe_name(
              &retry_pipe, &error));
    const bool retry_launched = supervisor.launch_worker(
        {L"--supervisor-child-hold"}, retry_pipe, nullptr, 100,
        [](HANDLE, const PeerIdentity &, DWORD *) { return true; },
        [](const PeerIdentity &) {}, &worker, &error);
    CHECK("needs_cleanup 输出对象不能被下一次 launch 覆盖",
          !retry_launched && error == ERROR_BUSY &&
              worker.process_handle() == quarantined_process &&
              quarantined_identity.is_valid() &&
              identity_matches_exact_peer(worker.identity(),
                                          quarantined_identity));
    bool test_process_stopped =
        worker.needs_cleanup() &&
        WaitForSingleObject(worker.process_handle(), 0) == WAIT_OBJECT_0;
    if (worker.needs_cleanup() && !test_process_stopped) {
        TerminateProcess(worker.process_handle(), ERROR_CANCELLED);
        test_process_stopped =
            WaitForSingleObject(worker.process_handle(), 5000) == WAIT_OBJECT_0;
    }
    CHECK("测试显式收尾 supervisor 转交的隔离进程", test_process_stopped);
    CHECK("needs_cleanup 保留的原始句柄可精确确认退出",
          test_process_stopped &&
          worker.observe_process(quarantined_identity.process_id,
                                 quarantined_identity.process_creation_time) ==
              ServiceOwnedWorkerProcessObservation::ExactDead);

    SecurityId quarantined_stable_id{};
    ServiceOwnedWorkerTable quarantine_table;
    ServiceOwnedWorkerTable::AdoptionReservation quarantine_reservation;
    const bool quarantine_id_ready = security_id_from_runtime_id(
        test_reconnect_worker_id(), &quarantined_stable_id);
    CHECK("带 cleanup HANDLE 的精确 Worker 可预留独立 quarantine table 槽位",
          quarantine_id_ready && quarantine_table.reserve_adoption(
              quarantined_stable_id, &quarantine_reservation));
    const bool quarantine_adopted = quarantine_id_ready &&
        quarantine_reservation.active() &&
        quarantine_table.adopt_reserved(&quarantine_reservation, &worker);
    CHECK("table 接管 needs_cleanup Worker 后仍保有原始进程 HANDLE",
          quarantine_adopted && !quarantine_reservation.active() &&
              quarantine_table.size() == 1);
    ServiceOwnedWorkerTable::Lease quarantine_lease;
    const bool quarantine_lease_acquired =
        quarantine_table.acquire(quarantined_stable_id, &quarantine_lease);
    CHECK("quarantine lease 保有 needs_cleanup 状态与原始进程 HANDLE",
          quarantine_lease_acquired && quarantine_lease->needs_cleanup() &&
              quarantine_lease->process_handle() != nullptr &&
              quarantine_lease->process_handle() != INVALID_HANDLE_VALUE);
    CHECK("quarantine table 对该精确 cleanup HANDLE 报告 ExactDead",
          quarantine_lease_acquired &&
              quarantine_table.observe(
                  quarantined_stable_id, quarantined_identity.process_id,
                  quarantined_identity.process_creation_time,
                  quarantined_identity) ==
                  ServiceOwnedWorkerProcessObservation::ExactDead);
    quarantine_lease = ServiceOwnedWorkerTable::Lease{};
    CHECK("quarantine 仅在原始 HANDLE exact-dead 且 lease 释放后才可清除",
          quarantine_table.erase_if_exact_dead(
              quarantined_stable_id, quarantined_identity.process_id,
              quarantined_identity.process_creation_time,
              quarantined_identity) && quarantine_table.size() == 0);
    return g_failures == 0;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc > 1 &&
        (std::wcscmp(argv[1], L"--supervisor-child-probe") == 0 ||
         std::wcscmp(argv[1], L"--supervisor-child-exit") == 0 ||
         std::wcscmp(argv[1], L"--supervisor-child-hold") == 0 ||
         std::wcscmp(argv[1], L"--supervisor-child-reconnect") == 0 ||
         std::wcscmp(argv[1],
                     L"--supervisor-child-reconnect-shared") == 0 ||
         std::wcscmp(argv[1], L"--supervisor-child-stop-shared") == 0 ||
         std::wcscmp(argv[1],
                     L"--supervisor-child-initial-ready-shared") == 0 ||
         std::wcscmp(argv[1],
                     L"--supervisor-child-initial-ready-after-listener-loss") == 0 ||
         std::wcscmp(argv[1],
                     L"--supervisor-child-initial-ready-legacy") == 0 ||
         std::wcscmp(
             argv[1],
             L"--supervisor-child-initial-ready-wrong-epoch-shared") == 0)) {
        return child_mode(argc, argv);
    }

    exercise_live_child();
    exercise_temporary_launch_fence();
    exercise_gated_launch_phases();
    exercise_gated_unreleased_cross_epoch_prepare();
    exercise_gated_cross_epoch_signaled_gate_rejected();
    exercise_gated_cross_epoch_multiple_members_rejected();
    exercise_gated_pre_ready_listener_rebuild();
    exercise_first_launch_initial_ready_and_stop();
    exercise_existing_worker_control_pipe_attach();
    exercise_failed_start_rolls_back();
    exercise_termination_confirmation_controls_rollback();
    std::printf("==== Service Worker Supervisor: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
