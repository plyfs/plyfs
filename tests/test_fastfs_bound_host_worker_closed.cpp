#if defined(FASTFS_TEST_STORE_PATH_HOOK) || defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) || \
    defined(FASTFS_TEST_BOUND_MOUNT_WORKER) || defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
#error "test_fastfs_bound_host_worker_closed must compile without test/fixture/bound worker hooks"
#endif

#include "runtime/contracts/mount_directory_identity.h"
#include "runtime/service/service_host.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_protocol.h"
#include "runtime/service/bound_mount_operation_protocol.h"
#include "runtime/service/carrier_user_facts_protocol.h"
#include "runtime/service/bound_mount_operation_lifecycle_protocol.h"
#include "runtime/worker/bound_mount_plan_codec.h"

#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::worker;

namespace {
unsigned passes = 0, failures = 0, seq = 1;

void check(bool ok, const char *name)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    ok ? ++passes : ++failures;
}

void must(bool ok, const char *what)
{
    if (!ok) {
        std::printf("FATAL %s (err=%lu)\n", what, GetLastError());
        std::fflush(stdout);
        std::exit(1);
    }
}

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    void close() noexcept
    {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
            value = INVALID_HANDLE_VALUE;
        }
    }
    ~Handle() { close(); }
};

fastfs_runtime_id make_id(uint8_t b0, uint8_t b1 = 0)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b0;
    id.bytes[1] = b1;
    id.bytes[15] = static_cast<uint8_t>(b0 ^ 0xA5U);
    return id;
}

bool transfer(HANDLE pipe, void *buf, size_t size, bool write)
{
    auto *bytes = static_cast<uint8_t *>(buf);
    const ULONGLONG deadline = GetTickCount64() + 5000;
    Handle ev{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!ev.value) return false;
    for (size_t off = 0; off < size;) {
        OVERLAPPED ov{};
        ov.hEvent = ev.value;
        ResetEvent(ev.value);
        const DWORD len = static_cast<DWORD>(size - off);
        const BOOL ok = write ? WriteFile(pipe, bytes + off, len, nullptr, &ov)
                              : ReadFile(pipe, bytes + off, len, nullptr, &ov);
        if (!ok && GetLastError() != ERROR_IO_PENDING) return false;
        const ULONGLONG now = GetTickCount64();
        if (!ok && (now >= deadline ||
                    WaitForSingleObject(ev.value, static_cast<DWORD>(deadline - now)) != WAIT_OBJECT_0)) {
            CancelIoEx(pipe, &ov);
            DWORD ignored = 0;
            GetOverlappedResult(pipe, &ov, &ignored, TRUE);
            return false;
        }
        DWORD n = 0;
        if (!GetOverlappedResult(pipe, &ov, &n, FALSE) || n == 0) return false;
        off += n;
    }
    return true;
}

bool send_req(HANDLE pipe, uint32_t msg_type, const void *data, size_t size,
              fastfs_service_reply *reply_out, bool *error_flag)
{
    fastfs_ipc_frame_header req{}, resp{};
    fastfs_ipc_frame_header_init(&req);
    req.message_type = msg_type;
    req.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    req.payload_size = size;
    req.request_id = make_id(static_cast<uint8_t>(++seq), 0x43);
    if (!transfer(pipe, &req, sizeof(req), true) ||
        (size > 0 && !transfer(pipe, const_cast<void *>(data), size, true)) ||
        !transfer(pipe, &resp, sizeof(resp), false) ||
        !fastfs_ipc_frame_is_valid(&resp, sizeof(resp) + resp.payload_size, FASTFS_SERVICE_MAX_PAYLOAD) ||
        resp.message_type != msg_type ||
        !fastfs_runtime_id_equal(&resp.request_id, &req.request_id) ||
        resp.payload_size != sizeof(fastfs_service_reply)) {
        return false;
    }
    if (error_flag) *error_flag = (resp.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return transfer(pipe, reply_out, sizeof(*reply_out), false) &&
           fastfs_service_reply_is_valid(reply_out);
}

bool send_hello(HANDLE pipe, uint64_t required_caps, fastfs_status_t *status_out)
{
    fastfs_service_hello hello{};
    fastfs_service_hello_init(&hello);
    hello.client_kind = FASTFS_SERVICE_CLIENT_TEST;
    hello.required_capabilities = required_caps;
    fastfs_service_reply reply{};
    bool err = false;
    if (!send_req(pipe, FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello), &reply, &err)) {
        return false;
    }
    if (status_out) *status_out = reply.status;
    return true;
}

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8 size");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 convert");
    return out;
}

std::wstring build_dir()
{
    wchar_t buf[32768]{};
    const DWORD len = GetModuleFileNameW(nullptr, buf, 32768);
    must(len > 0 && len < 32768, "module file name");
    std::wstring path(buf, len);
    return path.substr(0, path.find_last_of(L"\\/"));
}

bool write_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    Handle f{CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (f.value == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    return WriteFile(f.value, bytes.data(), static_cast<DWORD>(bytes.size()),
                     &written, nullptr) != FALSE &&
           written == bytes.size();
}

bool run_prod_worker_expect_fail(const std::wstring &worker_exe,
                                 const std::wstring &args,
                                 DWORD *exit_code_out)
{
    std::wstring cmd = L"\"" + worker_exe + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(worker_exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    Handle proc{pi.hProcess};
    Handle th{pi.hThread};
    const DWORD wr = WaitForSingleObject(proc.value, 15000);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(proc.value, 1);
        WaitForSingleObject(proc.value, 5000);
        return false;
    }
    DWORD code = 0;
    if (!GetExitCodeProcess(proc.value, &code)) return false;
    if (exit_code_out) *exit_code_out = code;
    return code != 0;
}

void cleanup_dir_best_effort(const std::wstring &dir)
{
    if (dir.empty()) return;
    std::wstring cmd = L"cmd.exe /c rmdir /s /q \"" + dir + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

bool dir_is_clean(const std::wstring &dir)
{
    const DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE fh = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return false;
    int entries = 0;
    do {
        if (std::wcscmp(fd.cFileName, L".") != 0 && std::wcscmp(fd.cFileName, L"..") != 0) {
            ++entries;
        }
    } while (FindNextFileW(fh, &fd));
    FindClose(fh);
    return entries == 0;
}

std::wstring current_user_sid_text()
{
    Handle token{nullptr};
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value), "open token");
    DWORD sz = 0;
    GetTokenInformation(token.value, TokenUser, nullptr, 0, &sz);
    std::vector<uint8_t> buf(sz);
    must(GetTokenInformation(token.value, TokenUser, buf.data(), sz, &sz) != FALSE, "token user");
    LPWSTR text = nullptr;
    must(ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER *>(buf.data())->User.Sid, &text) != FALSE, "sid text");
    std::wstring res(text);
    LocalFree(text);
    return res;
}

} // namespace

int wmain()
{
    constexpr uint64_t kBoundBits =
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
        FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;
    check((FASTFS_SERVICE_CAPABILITIES & kBoundBits) == 0,
          "FASTFS_SERVICE_CAPABILITIES excludes bits 37..39");
    check((FASTFS_SERVICE_SUPPORTED_CAPABILITIES & kBoundBits) == 0,
          "FASTFS_SERVICE_SUPPORTED_CAPABILITIES excludes bits 37..39");

    // 1. 生产 ServiceHost 构造函数与 test-path override 默认关闭。
    const std::wstring unused_test_pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"fa0743-closed-host-" +
        std::to_wstring(GetCurrentProcessId());
    ServiceHost fixed_host(FASTFS_SERVICE_PIPE_NAME);
    ServiceHost test_name_host(unused_test_pipe);
    std::string hook_err;
    check(fixed_host.service_epoch() != 0 && test_name_host.service_epoch() != 0 &&
              !configure_test_program_data_root(L"C:\\InvalidProdOverride", &hook_err) &&
              !fixed_host.configure_test_machine_store_parent(L"C:\\InvalidProdOverride", &hook_err),
          "production ServiceHost excludes capabilities override and test hooks");

    // 2. 生产 ServicePipeServer 即使传入测试前缀与 bits 37..39，仍全部剥离并拒绝 msgs 45..50。
    const std::wstring closed_pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"fa0743-closed-pipe-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    ServiceLifecycle lifecycle;
    ServicePipeServer server(lifecycle, closed_pipe, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
    const bool started = lifecycle.start() && server.start() && server.wait_until_listening(3000);
    check(started, "production ServicePipeServer starts on isolated test pipe");
    if (started) {
        Handle cli{INVALID_HANDLE_VALUE};
        if (WaitNamedPipeW(closed_pipe.c_str(), 3000)) {
            cli.value = CreateFileW(
                closed_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        }
        check(cli.value != INVALID_HANDLE_VALUE, "client connects to production pipe server");
        if (cli.value != INVALID_HANDLE_VALUE) {
            fastfs_service_reply cap_reply{};
            bool err = false;
            check(send_req(cli.value, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES, nullptr, 0, &cap_reply, &err) &&
                      !err && cap_reply.status == FASTFS_STATUS_OK &&
                      cap_reply.capabilities == FASTFS_SERVICE_CAPABILITIES &&
                      (cap_reply.capabilities & kBoundBits) == 0,
                  "production ServicePipeServer strips bits 37..39 from GET_CAPABILITIES");

            fastfs_status_t hello_st = FASTFS_STATUS_OK;
            check(send_hello(cli.value, FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1, &hello_st) &&
                      hello_st == FASTFS_STATUS_UNSUPPORTED &&
                      send_hello(cli.value, FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1, &hello_st) &&
                      hello_st == FASTFS_STATUS_UNSUPPORTED &&
                      send_hello(cli.value, FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1, &hello_st) &&
                      hello_st == FASTFS_STATUS_UNSUPPORTED,
                  "production ServicePipeServer rejects HELLO requiring bits 37..39");

            const uint8_t probe[16] = {1, 2, 3, 4};
            const uint32_t msgs[] = {
                FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
                FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
                FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
            };
            bool all_unsupported = true;
            for (uint32_t msg : msgs) {
                fastfs_service_reply r{};
                bool r_err = false;
                if (!send_req(cli.value, msg, probe, sizeof(probe), &r, &r_err) ||
                    !r_err || r.status != FASTFS_STATUS_UNSUPPORTED) {
                    all_unsupported = false;
                }
            }
            check(all_unsupported, "production ServicePipeServer rejects bound msgs 45..50 with UNSUPPORTED");

            fastfs_service_reply health{};
            bool h_err = true;
            check(send_req(cli.value, FASTFS_SERVICE_MESSAGE_HEALTH, nullptr, 0, &health, &h_err) &&
                      !h_err && health.status == FASTFS_STATUS_OK,
                  "production ServicePipeServer stays healthy after rejecting bound msgs");
        }
        cli.close();
        server.stop();
        lifecycle.request_stop();
        lifecycle.finish();
    }

    // 3. 真实生产 plyfs-worker.exe 拒绝受绑测试 CLI 参数与 v11/v12 plan 文件。
    const std::wstring bdir = build_dir();
    const std::wstring prod_worker_exe = bdir + L"\\plyfs-worker.exe";
    check(GetFileAttributesW(prod_worker_exe.c_str()) != INVALID_FILE_ATTRIBUTES,
          "production plyfs-worker.exe exists in build tree");

    const std::wstring work =
        bdir + L"\\test-work\\fa0743-closed-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const std::wstring user_sid = current_user_sid_text();
    const std::wstring provider_sid = L"S-1-5-80-1111111111-2222222222-3333333333-1111111111-2222222222";
    const fastfs_runtime_id mid_v11 = make_id(static_cast<uint8_t>(kBoundMountPlanSchemaPersistent));
    const fastfs_runtime_id mid_v12 = make_id(static_cast<uint8_t>(kBoundMountPlanSchemaTemporary));
    auto hex_rt = [](const fastfs_runtime_id &id) {
        static constexpr wchar_t kHex[] = L"0123456789abcdef";
        std::wstring s;
        for (uint8_t b : id.bytes) {
            s.push_back(kHex[b >> 4]);
            s.push_back(kHex[b & 15]);
        }
        return s;
    };
    const std::wstring anchor_dir = work + L"\\v2";
    const std::wstring user_dir = anchor_dir + L"\\" + user_sid;
    const std::wstring mounts_dir = user_dir + L"\\mounts";
    const std::wstring src_file = work + L"\\source.dwarfs";
    const std::wstring mnt_v11 = mounts_dir + L"\\" + hex_rt(mid_v11);
    const std::wstring mnt_v12 = mounts_dir + L"\\" + hex_rt(mid_v12);
    const std::wstring runtime_root = work + L"\\runtime";
    must(CreateDirectoryW(work.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(anchor_dir.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(user_dir.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(mounts_dir.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(mnt_v11.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(mnt_v12.c_str(), nullptr) != FALSE &&
         CreateDirectoryW(runtime_root.c_str(), nullptr) != FALSE &&
         write_bytes(src_file, {0x44, 0x57, 0x41, 0x52, 0x46, 0x53}),
         "create fa0743 closed test sandbox");

    const std::wstring dummy_ctrl =
        L"\\\\.\\pipe\\fastfs-mount-fa0743-closed-" + std::to_wstring(GetCurrentProcessId());
    const std::wstring dummy_plan = work + L"\\unused.fpln";

    DWORD code_cli = 0;
    const std::wstring bad_args =
        L"--plan \"" + dummy_plan + L"\" --control-pipe \"" + dummy_ctrl +
        L"\" --service-pipe \"" + closed_pipe +
        L"\" --bound-carrier-fixture-root \"" + work +
        L"\" --bound-expected-server-pid 1234 --bound-expected-server-create-time 5678";
    check(run_prod_worker_expect_fail(prod_worker_exe, bad_args, &code_cli) &&
              code_cli == static_cast<DWORD>(FASTFS_STATUS_INVALID_ARGUMENT),
          "production plyfs-worker.exe rejects --bound-* test CLI switches");

    auto build_and_run_bound_plan = [&](uint32_t schema, const fastfs_runtime_id &mid,
                                        const std::wstring &leaf_dir,
                                        const std::wstring &plan_path, const char *label) {
        BoundMountWorkerPlan bp;
        bp.schema_version = schema;
        bp.accepted_record_revision = 1;
        bp.intent_digest.fill(0x22);
        bp.target_definition_digest.fill(0x33);
        bp.binding.installation_config_id = make_id(0x01);
        bp.binding.bootstrap_id = make_id(0x02);
        bp.binding.mount_id = mid;
        bp.binding.installation_parent = work;
        bp.binding.anchor = anchor_dir;
        bp.binding.user_sid = user_sid;
        bp.binding.provider_sid = provider_sid;
        bp.binding.leaf_path = leaf_dir;
        bp.binding.parent_identity.volume_serial = 1;
        bp.binding.parent_identity.file_id.fill(0x11);
        bp.binding.anchor_identity.volume_serial = 1;
        bp.binding.anchor_identity.file_id.fill(0x12);
        bp.binding.user_identity.volume_serial = 1;
        bp.binding.user_identity.file_id.fill(0x13);
        bp.binding.mounts_identity.volume_serial = 1;
        bp.binding.mounts_identity.file_id.fill(0x14);
        fastfs_mount_directory_identity_v1 dir_id{};
        must(fastfs::contracts::capture_mount_directory_identity(leaf_dir, &dir_id, nullptr), "capture leaf id");
        bp.binding.leaf_identity.volume_serial = dir_id.volume_serial;
        std::memcpy(bp.binding.leaf_identity.file_id.data(), dir_id.file_id,
                    bp.binding.leaf_identity.file_id.size());

        fastfs_runtime_id_init(&bp.inner_plan.view_id);
        fastfs_runtime_id_init(&bp.inner_plan.generation_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_cache_domain_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_view_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_generation_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_pin_request_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_unpin_request_id);
        fastfs_runtime_id_init(&bp.inner_plan.shared_grant_id);
        bp.inner_plan.mount_id = bp.binding.mount_id;
        bp.inner_plan.worker_id = make_id(static_cast<uint8_t>(schema + 0x40));
        bp.inner_plan.request_key.struct_size = sizeof(bp.inner_plan.request_key);
        bp.inner_plan.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        bp.inner_plan.request_key.client_id = make_id(0x51);
        bp.inner_plan.request_key.request_id = make_id(static_cast<uint8_t>(schema + 0x50));
        bp.inner_plan.frontend = FASTFS_FRONTEND_PROJFS;
        bp.inner_plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        bp.inner_plan.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        bp.inner_plan.stop_on_control_disconnect = (schema == kBoundMountPlanSchemaTemporary);
        bp.inner_plan.source = utf8(src_file);
        bp.inner_plan.mount_point = utf8(leaf_dir);
        bp.inner_plan.directory_identity = dir_id;

        std::vector<uint8_t> plan_bytes;
        std::array<uint8_t, 32> plan_digest{};
        must(validate_bound_mount_worker_plan(bp, nullptr, nullptr) &&
             encode_bound_mount_worker_plan(bp, &plan_bytes, &plan_digest, {true}) &&
             write_bytes(plan_path, plan_bytes),
             "write bound plan file");

        const std::wstring wargs =
            L"--plan \"" + plan_path + L"\" --control-pipe \"" + dummy_ctrl +
            L"\" --service-pipe \"" + closed_pipe +
            L"\" --runtime-root \"" + runtime_root + L"\"";
        DWORD code = 0;
        const bool failed = run_prod_worker_expect_fail(prod_worker_exe, wargs, &code);
        check(failed && code != 0 && dir_is_clean(leaf_dir), label);
    };

    build_and_run_bound_plan(kBoundMountPlanSchemaPersistent, mid_v11, mnt_v11, work + L"\\v11.fpln",
                             "production plyfs-worker.exe fails closed on v11 bound plan without mounting");
    build_and_run_bound_plan(kBoundMountPlanSchemaTemporary, mid_v12, mnt_v12, work + L"\\v12.fpln",
                             "production plyfs-worker.exe fails closed on v12 bound plan without mounting");

    cleanup_dir_best_effort(work);
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
