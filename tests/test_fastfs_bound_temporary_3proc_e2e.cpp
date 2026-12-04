#if !defined(FASTFS_TEST_STORE_PATH_HOOK) || !defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) || \
    !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
#error "test_fastfs_bound_temporary_3proc_e2e requires isolated bound e2e test core"
#endif

#include "runtime/contracts/mount_directory_identity.h"
#include "runtime/manager/manager_client.h"
#include "runtime/manager/manager_host.h"
#include "runtime/service/bound_admission_context.h"
#include "runtime/service/bound_mount_definition_codec.h"
#include "runtime/service/bound_mount_operation_codec.h"
#include "runtime/service/bound_mount_operation_protocol.h"
#include "runtime/service/carrier_user_facts_protocol.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/service_host.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_source_read_capture.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "runtime/worker/bound_mount_plan_codec.h"
#include "support/carrier_bootstrap_fixture.h"

#include <aclapi.h>
#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::security;
using namespace fastfs::worker;
using namespace fastfs::tests;

namespace {

unsigned passes = 0;
unsigned failures = 0;
std::wstring g_work;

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

struct Handle final {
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

fastfs_runtime_id rt_id(uint8_t b0, uint8_t b1 = 0)
{
    fastfs_runtime_id out{};
    fastfs_runtime_id_init(&out);
    out.bytes[0] = b0;
    out.bytes[1] = b1;
    out.bytes[15] = static_cast<uint8_t>(b0 ^ 0x44U);
    return out;
}

fastfs_request_key make_key(uint8_t req_byte)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    k.client_id = rt_id(44);
    k.request_id = rt_id(44, req_byte);
    return k;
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

std::wstring wide_from_utf8(const std::string &value)
{
    const int size = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0);
    must(size > 0, "wide size");
    std::wstring out(static_cast<size_t>(size), L'\0');
    must(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size) == size,
         "wide convert");
    return out;
}

std::wstring sid_text(const std::vector<uint8_t> &sid_bytes)
{
    LPWSTR txt = nullptr;
    must(ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &txt) && txt != nullptr,
         "sid text");
    std::wstring res(txt);
    LocalFree(txt);
    return res;
}

std::wstring hex_id(const fastfs_runtime_id &id)
{
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(32);
    for (uint8_t b : id.bytes) {
        out += kHex[b >> 4];
        out += kHex[b & 15];
    }
    return out;
}

std::wstring build_dir()
{
    wchar_t mod_buf[32768]{};
    const DWORD len = GetModuleFileNameW(nullptr, mod_buf, 32768);
    must(len > 0 && len < 32768, "module path");
    std::wstring module_path(mod_buf, len);
    return module_path.substr(0, module_path.find_last_of(L"\\/"));
}

std::wstring current_exe_path()
{
    wchar_t mod_buf[32768]{};
    const DWORD len = GetModuleFileNameW(nullptr, mod_buf, 32768);
    must(len > 0 && len < 32768, "exe path");
    return std::wstring(mod_buf, len);
}

bool set_service_parent_acl(const std::wstring &path, const std::vector<uint8_t> &broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &administrators_size)) {
        return false;
    }
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    std::vector<EXPLICIT_ACCESSW> entries(3);
    for (size_t i = 0; i != 3; ++i) {
        entries[i].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(principals[i]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclW(3, entries.data(), nullptr, &dacl) != ERROR_SUCCESS || dacl == nullptr) {
        return false;
    }
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    return result == ERROR_SUCCESS;
}

std::vector<uint8_t> make_ustar_archive(const std::string &entry_name, const std::string &content)
{
    must(!entry_name.empty() && entry_name.size() < 100 && content.size() < 4096, "ustar bounds");
    const size_t data_blocks = (content.size() + 511) / 512;
    std::vector<uint8_t> out((1 + data_blocks + 2) * 512, 0);

    auto put_str = [&](size_t off, const std::string &s, size_t max_len) {
        std::memcpy(out.data() + off, s.data(), (std::min)(s.size(), max_len));
    };
    put_str(0, entry_name, 99);
    put_str(100, "0000644", 7);
    put_str(108, "0000000", 7);
    put_str(116, "0000000", 7);
    char sz_buf[16]{};
    std::snprintf(sz_buf, sizeof(sz_buf), "%011llo", static_cast<unsigned long long>(content.size()));
    put_str(124, sz_buf, 11);
    put_str(136, "14700000000", 11);
    std::memset(out.data() + 148, ' ', 8);
    out[156] = '0';
    put_str(257, "ustar", 5);
    out[262] = '\0';
    out[263] = '0';
    out[264] = '0';

    unsigned sum = 0;
    for (size_t i = 0; i < 512; ++i) sum += out[i];
    char chk_buf[16]{};
    std::snprintf(chk_buf, sizeof(chk_buf), "%06o", sum);
    std::memcpy(out.data() + 148, chk_buf, 6);
    out[154] = '\0';
    out[155] = ' ';

    if (!content.empty()) {
        std::memcpy(out.data() + 512, content.data(), content.size());
    }
    return out;
}

std::vector<uint8_t> make_ustar_two_files(
    const std::string &name1, const std::string &content1,
    const std::string &name2, const std::string &content2)
{
    auto a = make_ustar_archive(name1, content1);
    auto b = make_ustar_archive(name2, content2);
    a.resize(a.size() - 1024);
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

void write_bytes_new(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    Handle h{CreateFileW(path.c_str(), GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "create binary file");
    DWORD w = 0;
    must(WriteFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &w, nullptr) &&
             w == bytes.size(),
         "write binary file");
}

bool read_plain_file(const std::wstring &path, std::string *out)
{
    out->clear();
    Handle h{CreateFileW(path.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h.value, &sz) || sz.QuadPart < 0 || sz.QuadPart > 65536) return false;
    out->resize(static_cast<size_t>(sz.QuadPart));
    DWORD n = 0;
    return sz.QuadPart == 0 ||
           (ReadFile(h.value, out->data(), static_cast<DWORD>(out->size()), &n, nullptr) &&
            n == out->size());
}

bool catalog_dir_has_no_v1_records(const std::wstring &prog_data)
{
    const std::wstring cat_dir = prog_data + L"\\PlyFS\\service\\persistent-mounts";
    if (GetFileAttributesW(cat_dir.c_str()) == INVALID_FILE_ATTRIBUTES) return true;
    WIN32_FIND_DATAW fd{};
    HANDLE fh = FindFirstFileW((cat_dir + L"\\*").c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return true;
    int entries = 0;
    do {
        if (std::wcscmp(fd.cFileName, L".") != 0 && std::wcscmp(fd.cFileName, L"..") != 0) {
            ++entries;
        }
    } while (FindNextFileW(fh, &fd));
    FindClose(fh);
    return entries == 0;
}

bool transfer(HANDLE pipe, void *buf, size_t size, bool write)
{
    auto *bytes = static_cast<uint8_t *>(buf);
    const ULONGLONG deadline = GetTickCount64() + 10000;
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

HANDLE connect_pipe(const std::wstring &pipe)
{
    for (int i = 0; i < 40; ++i) {
        HANDLE h = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                               nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
        Sleep(25);
    }
    return INVALID_HANDLE_VALUE;
}

bool transact(HANDLE pipe, uint32_t msg, const void *req, size_t req_sz,
              std::vector<uint8_t> *rep_bytes, bool *is_err)
{
    fastfs_ipc_frame_header h{};
    fastfs_ipc_frame_header_init(&h);
    h.message_type = msg;
    h.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    h.payload_size = req_sz;
    h.request_id = rt_id(static_cast<uint8_t>(msg), static_cast<uint8_t>(req_sz & 0xFF));
    const fastfs_runtime_id req_id = h.request_id;
    if (!transfer(pipe, &h, sizeof(h), true)) return false;
    if (req_sz > 0 && !transfer(pipe, const_cast<void *>(req), req_sz, true)) return false;
    fastfs_ipc_frame_header rh{};
    if (!transfer(pipe, &rh, sizeof(rh), false) || rh.message_type != msg ||
        (rh.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&rh.request_id, &req_id) ||
        rh.payload_size > FASTFS_SERVICE_MAX_PAYLOAD) {
        return false;
    }
    *is_err = (rh.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    rep_bytes->assign(static_cast<size_t>(rh.payload_size), 0);
    return rh.payload_size == 0 || transfer(pipe, rep_bytes->data(), rep_bytes->size(), false);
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

struct ManagerChildProcess final {
    PROCESS_INFORMATION pi{};
    bool active = false;
    HANDLE stop_event = nullptr;

    ~ManagerChildProcess() { close_handles(); }
    void close_handles() noexcept
    {
        if (stop_event != nullptr) {
            CloseHandle(stop_event);
            stop_event = nullptr;
        }
        if (pi.hThread != nullptr) {
            CloseHandle(pi.hThread);
            pi.hThread = nullptr;
        }
        if (pi.hProcess != nullptr) {
            CloseHandle(pi.hProcess);
            pi.hProcess = nullptr;
        }
        active = false;
    }
};

ManagerChildProcess launch_manager_child(
    const std::wstring &service_pipe,
    const std::wstring &carrier_root,
    const std::wstring &ns_suffix,
    const std::wstring &worker_runtime_dir,
    const std::wstring &event_prefix)
{
    ManagerChildProcess child;
    const std::wstring ready_name = event_prefix + L"-ready";
    const std::wstring stop_name = event_prefix + L"-stop";
    HANDLE ready_ev = CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str());
    HANDLE stop_ev = CreateEventW(nullptr, TRUE, FALSE, stop_name.c_str());
    must(ready_ev != nullptr && stop_ev != nullptr, "create manager child sync events");
    child.stop_event = stop_ev;

    const std::wstring exe = current_exe_path();
    std::wstring cmd = L"\"" + exe + L"\" --manager-child \"" + service_pipe + L"\" \"" +
                       carrier_root + L"\" \"" + ns_suffix + L"\" \"" +
                       worker_runtime_dir + L"\" \"" + ready_name + L"\" \"" +
                       stop_name + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    must(CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &child.pi) != FALSE,
         "spawn manager child process");
    child.active = true;

    HANDLE waits[] = {ready_ev, child.pi.hProcess};
    const DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 15000);
    CloseHandle(ready_ev);
    if (wr != WAIT_OBJECT_0) {
        DWORD code = 0xFFFFFFFFU;
        GetExitCodeProcess(child.pi.hProcess, &code);
        std::printf("FATAL manager child wait wr=%lu exit=%lu\n", wr, code);
        std::fflush(stdout);
    }
    must(wr == WAIT_OBJECT_0, "manager child signaled ready");
    return child;
}

bool stop_manager_child_graceful(ManagerChildProcess &child, DWORD timeout_ms = 15000)
{
    if (!child.active || child.pi.hProcess == nullptr) return true;
    if (child.stop_event != nullptr) SetEvent(child.stop_event);
    const DWORD wr = WaitForSingleObject(child.pi.hProcess, timeout_ms);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(child.pi.hProcess, ERROR_CANCELLED);
        WaitForSingleObject(child.pi.hProcess, 5000);
    }
    DWORD exit_code = 1;
    const bool ok = GetExitCodeProcess(child.pi.hProcess, &exit_code) && exit_code == 0;
    child.close_handles();
    return wr == WAIT_OBJECT_0 && ok;
}

HANDLE connect_manager_pipe_hello(const std::wstring &mpipe)
{
    HANDLE mp = connect_pipe(mpipe);
    if (mp == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    fastfs_manager_hello mhello{};
    fastfs_manager_hello_init(&mhello);
    mhello.client_kind = FASTFS_MANAGER_CLIENT_CLI;
    mhello.required_capabilities = 0;
    mhello.client_instance_id = rt_id(0xC1, 0x01);
    std::vector<uint8_t> hrep_b;
    bool herr = false;
    fastfs_manager_reply hrep{};
    if (!transact(mp, FASTFS_MANAGER_MESSAGE_HELLO, &mhello, sizeof(mhello), &hrep_b, &herr) ||
        herr || hrep_b.size() != sizeof(hrep)) {
        CloseHandle(mp);
        return INVALID_HANDLE_VALUE;
    }
    std::memcpy(&hrep, hrep_b.data(), sizeof(hrep));
    if (hrep.status != FASTFS_STATUS_OK) {
        CloseHandle(mp);
        return INVALID_HANDLE_VALUE;
    }
    return mp;
}

bool query_manager_mount_status_wire(
    HANDLE mp,
    const fastfs_request_key &key,
    const fastfs_mount_id &mount_id,
    fastfs_manager_mount_status_reply *out)
{
    fastfs_manager_mount_control_request req{};
    fastfs_manager_mount_control_request_init(&req);
    req.request_key = key;
    req.mount_id = mount_id;
    std::vector<uint8_t> rep_b;
    bool err = false;
    if (!transact(mp, FASTFS_MANAGER_MESSAGE_STATUS, &req, sizeof(req), &rep_b, &err) ||
        err || rep_b.size() != sizeof(*out)) {
        return false;
    }
    std::memcpy(out, rep_b.data(), sizeof(*out));
    return true;
}

bool query_manager_operation_status_wire(
    HANDLE mp,
    const fastfs_request_key &key,
    fastfs_manager_operation_status_reply *out)
{
    fastfs_manager_operation_status_request req{};
    fastfs_manager_operation_status_request_init(&req);
    req.request_key = key;
    std::vector<uint8_t> rep_b;
    bool err = false;
    const bool tx = transact(mp, FASTFS_MANAGER_MESSAGE_OPERATION_STATUS, &req, sizeof(req), &rep_b, &err);
    if (!tx || err || rep_b.size() != sizeof(*out)) {
        std::printf("    os_wire diag: tx=%d err=%d sz=%zu expected=%zu\n",
                    tx ? 1 : 0, err ? 1 : 0, rep_b.size(), sizeof(*out));
        return false;
    }
    std::memcpy(out, rep_b.data(), sizeof(*out));
    return true;
}

bool send_manager_unmount_wire(
    HANDLE mp,
    const fastfs_request_key &key,
    const fastfs_mount_id &mount_id,
    fastfs_manager_mount_reply *out)
{
    fastfs_manager_mount_control_request req{};
    fastfs_manager_mount_control_request_init(&req);
    req.request_key = key;
    req.mount_id = mount_id;
    std::vector<uint8_t> rep_b;
    bool err = false;
    if (!transact(mp, FASTFS_MANAGER_MESSAGE_UNMOUNT, &req, sizeof(req), &rep_b, &err) ||
        err || rep_b.size() != sizeof(*out)) {
        return false;
    }
    std::memcpy(out, rep_b.data(), sizeof(*out));
    return true;
}

int run_manager_child(int argc, wchar_t **argv)
{
    if (argc < 8) return 2;
    const std::wstring service_pipe = argv[2];
    const std::wstring carrier_root = argv[3];
    const std::wstring ns_suffix = argv[4];
    const std::wstring worker_runtime_dir = argv[5];
    const std::wstring ready_event_name = argv[6];
    const std::wstring stop_event_name = argv[7];

    ManagerHost manager(
        service_pipe,
        FASTFS_MANAGER_CAPABILITIES,
        ns_suffix,
        worker_runtime_dir);
    std::string err;
    if (!manager.configure_test_carrier_fixture(carrier_root, &err)) {
        std::printf("MGR CHILD configure_test_carrier_fixture failed: %s\n", err.c_str());
        std::fflush(stdout);
        return 3;
    }
    if (!manager.start()) {
        std::printf("MGR CHILD ManagerHost::start() failed (state=%u)\n",
                    static_cast<unsigned>(manager.state()));
        std::fflush(stdout);
        return 3;
    }

    HANDLE ready_ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_event_name.c_str());
    if (ready_ev != nullptr) {
        SetEvent(ready_ev);
        CloseHandle(ready_ev);
    }

    HANDLE stop_ev = OpenEventW(SYNCHRONIZE, FALSE, stop_event_name.c_str());
    if (stop_ev != nullptr) {
        HANDLE waits[] = {stop_ev, manager.stop_event()};
        (void)WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        CloseHandle(stop_ev);
    } else {
        manager.wait_for_stop();
    }
    manager.stop();
    return 0;
}

DWORD run_process_and_wait(const std::wstring &exe, const std::wstring &args, DWORD timeout_ms = 10000)
{
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    must(CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != FALSE,
         "spawn process for negative check");
    CloseHandle(pi.hThread);
    must(WaitForSingleObject(pi.hProcess, timeout_ms) == WAIT_OBJECT_0,
         "negative check child exited");
    DWORD code = 0xFFFFFFFFU;
    must(GetExitCodeProcess(pi.hProcess, &code) != FALSE, "get negative exit code");
    CloseHandle(pi.hProcess);
    return code;
}

void run_tests()
{
    constexpr uint64_t kBoundBits =
        FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
        FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;

    const std::wstring bdir = build_dir();
    const std::wstring bound_worker_exe = bdir + L"\\fastfs-mount-bound-test.exe";
    const std::wstring prod_worker_exe = bdir + L"\\plyfs-worker.exe";
    must(GetFileAttributesW(bound_worker_exe.c_str()) != INVALID_FILE_ATTRIBUTES,
         "fastfs-mount-bound-test.exe missing");
    must(GetFileAttributesW(prod_worker_exe.c_str()) != INVALID_FILE_ATTRIBUTES,
         "plyfs-worker.exe missing");

    const std::wstring tag = L"fa0744-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                             std::to_wstring(GetTickCount64());
    const std::wstring work_root = bdir + L"\\test-work\\" + tag;
    g_work = work_root;

    Handle proc_token{nullptr};
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open token");
    PeerIdentity self_peer;
    must(capture_current_process_identity(&self_peer), "capture current peer");
    const std::wstring user_sid = sid_text(self_peer.user_sid);

    const std::wstring localappdata_dir = work_root + L"\\localappdata";
    const std::wstring manager_runtime_dir = work_root + L"\\manager-runtime";
    const std::wstring prog_data = work_root + L"\\programdata";
    const std::wstring fastfs_dir = prog_data + L"\\PlyFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    const std::wstring runtime_dir = work_root + L"\\worker-runtime";
    const std::wstring carrier_root = work_root + L"\\carrier";
    const std::wstring source_parent = work_root + L"\\源 目录";
    const std::wstring source_file = source_parent + L"\\中文 测试.tar";
    const std::wstring source_file2 = source_parent + L"\\孤儿 清理.tar";
    must(fixture_create_directory(work_root, user_sid) &&
         fixture_create_directory(localappdata_dir, user_sid) &&
         fixture_create_directory(manager_runtime_dir, user_sid) &&
         fixture_create_directory(prog_data, user_sid) &&
         fixture_create_directory(fastfs_dir, user_sid) &&
         fixture_create_directory(service_dir, user_sid) &&
         set_service_parent_acl(service_dir, self_peer.user_sid) &&
         fixture_create_directory(runtime_dir, user_sid) &&
         fixture_create_directory(carrier_root, user_sid) &&
         fixture_create_directory(source_parent, user_sid),
         "create FA07.44 sandbox dirs");

    SetEnvironmentVariableW(L"LOCALAPPDATA", localappdata_dir.c_str());
    SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", manager_runtime_dir.c_str());

    const std::string expected_payload1 = "FA0744-3PROC-CHINESE-SPACE-OK";
    const std::string expected_payload2 = "FA0744-ORPHAN-CLEANUP-OK";
    write_bytes_new(source_file, make_ustar_two_files("proof.txt", expected_payload1,
                                                      "unhydrated.txt", expected_payload1));
    write_bytes_new(source_file2, make_ustar_two_files("proof.txt", expected_payload2,
                                                       "unhydrated.txt", expected_payload2));

    CarrierBootstrapNative native;
    std::vector<CarrierBootstrapRecord> carrier_recs;
    must(native.install_fixture(carrier_root) &&
         native.prepare_fixture(proc_token.value, &carrier_recs) &&
         carrier_recs.size() >= 4,
         "prepare carrier fixture");

    std::string cfg_err;
    must(configure_test_program_data_root(prog_data, &cfg_err), "override ProgramData");

    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + tag;
    auto host = std::make_unique<ServiceHost>(pipe_name, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
    must(host->configure_test_persistent_mount_catalog_broker_sid(self_peer.user_sid, &cfg_err),
         "broker sid");
    must(host->configure_test_persistent_worker_supervisor(
             &cfg_err, std::wstring(), bound_worker_exe, runtime_dir,
             std::wstring(), true),
         "bound worker supervisor");

    ServicePipeServer::TestBoundMountRoutesConfig route_cfg;
    route_cfg.carrier_fixture_root = carrier_root;
    route_cfg.temporary_only = true;
    route_cfg.allow_arbitrary_source = true;
    route_cfg.auto_launch_on_submit = true;
    must(host->configure_test_bound_mount_routes(route_cfg, &cfg_err),
         "configure bound temporary arbitrary-source routes");
    must(host->start(), "ServiceHost::start()");

    // ------------------------------------------------------------
    // 1. 生产 Worker 负例门禁（--bound-* 与 v11 Persistent plan）
    // ------------------------------------------------------------
    {
        const DWORD fixture_arg_rc = run_process_and_wait(
            prod_worker_exe,
            L"--plan \"" + work_root + L"\\missing.fpln\" --control-pipe \\\\.\\pipe\\fastfs-mount-fa0744-arg "
            L"--bound-carrier-fixture-root \"" + carrier_root + L"\"");
        check(fixture_arg_rc == static_cast<DWORD>(FASTFS_STATUS_INVALID_ARGUMENT),
              "1a. 生产 plyfs-worker.exe 拒绝 --bound-carrier-fixture-root 参数");

        BoundMountWorkerPlan v11{};
        v11.schema_version = kBoundMountPlanSchemaPersistent;
        v11.accepted_record_revision = 1;
        fastfs_runtime_id_init(&v11.inner_plan.view_id);
        fastfs_runtime_id_init(&v11.inner_plan.generation_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_cache_domain_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_view_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_generation_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_pin_request_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_unpin_request_id);
        fastfs_runtime_id_init(&v11.inner_plan.shared_grant_id);
        v11.inner_plan.mount_id = rt_id(0xF1);
        v11.inner_plan.worker_id = rt_id(0xF2);
        v11.inner_plan.request_key = make_key(0xF3);
        v11.inner_plan.frontend = FASTFS_FRONTEND_PROJFS;
        v11.inner_plan.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        v11.inner_plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        v11.inner_plan.stop_on_control_disconnect = false;
        v11.inner_plan.source = utf8(source_file);
        v11.inner_plan.mount_point = utf8(carrier_recs[3].object_path + L"\\" + hex_id(v11.inner_plan.mount_id));
        v11.binding.installation_config_id = carrier_recs[0].installation_config_id;
        v11.binding.bootstrap_id = carrier_recs[1].bootstrap_id;
        v11.binding.installation_parent = carrier_recs[0].object_path;
        v11.binding.anchor = carrier_recs[1].object_path;
        v11.binding.user_sid = user_sid;
        v11.binding.provider_sid = carrier_recs[0].provider_sid;
        v11.binding.parent_identity = {};
        v11.binding.parent_identity.volume_serial = carrier_recs[0].object_identity.volume_serial;
        std::memcpy(v11.binding.parent_identity.file_id.data(),
                    carrier_recs[0].object_identity.file_id, 16);
        v11.binding.anchor_identity.volume_serial = carrier_recs[1].object_identity.volume_serial;
        std::memcpy(v11.binding.anchor_identity.file_id.data(),
                    carrier_recs[1].object_identity.file_id, 16);
        v11.binding.user_identity.volume_serial = carrier_recs[2].object_identity.volume_serial;
        std::memcpy(v11.binding.user_identity.file_id.data(),
                    carrier_recs[2].object_identity.file_id, 16);
        v11.binding.mounts_identity.volume_serial = carrier_recs[3].object_identity.volume_serial;
        std::memcpy(v11.binding.mounts_identity.file_id.data(),
                    carrier_recs[3].object_identity.file_id, 16);
        v11.binding.leaf_path = wide_from_utf8(v11.inner_plan.mount_point);
        v11.binding.leaf_identity.volume_serial = carrier_recs[3].object_identity.volume_serial;
        v11.binding.leaf_identity.file_id.fill(0xF1);
        v11.binding.mount_id = v11.inner_plan.mount_id;
        fastfs_mount_directory_identity_v1_init(&v11.inner_plan.directory_identity);
        v11.inner_plan.directory_identity.volume_serial = v11.binding.leaf_identity.volume_serial;
        std::memcpy(v11.inner_plan.directory_identity.file_id,
                    v11.binding.leaf_identity.file_id.data(), 16);
        v11.target_definition_digest.fill(0x11);
        v11.intent_digest.fill(0x22);
        std::vector<uint8_t> v11_bytes;
        std::array<uint8_t, 32> v11_digest{};
        must(encode_bound_mount_worker_plan(v11, &v11_bytes, &v11_digest, {true}), "encode v11 plan");
        const std::wstring v11_path = work_root + L"\\neg-v11.fpln";
        write_bytes_new(v11_path, v11_bytes);

        const DWORD v11_rc = run_process_and_wait(
            prod_worker_exe,
            L"--plan \"" + v11_path + L"\" --control-pipe \\\\.\\pipe\\fastfs-mount-fa0744-v11 --timeout-ms 1000");
        check(v11_rc == static_cast<DWORD>(FASTFS_STATUS_UNSUPPORTED),
              "1b. 生产 plyfs-worker.exe 显式拒绝 v11 Persistent plan (UNSUPPORTED)");
    }

    // ------------------------------------------------------------
    // 2. temporary_only 路由拒绝 Persistent 与非空 upper_path (UNSUPPORTED)
    // ------------------------------------------------------------
    {
        Handle raw_pipe{connect_pipe(pipe_name)};
        must(raw_pipe.value != INVALID_HANDLE_VALUE, "connect service pipe for negative SUBMIT");
        {
            fastfs_service_hello hello{};
            fastfs_service_hello_init(&hello);
            hello.client_kind = FASTFS_SERVICE_CLIENT_MANAGER;
            hello.required_capabilities = kBoundBits;
            std::vector<uint8_t> hbytes;
            bool herr = false;
            must(transact(raw_pipe.value, FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello),
                          &hbytes, &herr) && !herr,
                 "hello for negative SUBMIT");
        }
        fastfs_service_bound_mount_operation_submit_request hdr{};
        fastfs_service_bound_mount_operation_submit_request_init(&hdr);
        hdr.manager_id = rt_id(0xD1);
        hdr.service_epoch = host->service_epoch();
        hdr.registration_token = rt_id(0xD2);
        hdr.request_key = make_key(0xD3);
        hdr.requested_roles = kBoundAdmissionRequiredRoles;

        BoundMountDefinition bdef{};
        bdef.definition.mount_id = rt_id(0xD4);
        bdef.definition.revision = 1;
        bdef.definition.frontend = FASTFS_FRONTEND_PROJFS;
        bdef.definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        bdef.definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        bdef.definition.maximum_recovery_attempts = 1;
        bdef.definition.lifetime = MountLifetime::Persistent;
        bdef.definition.source = utf8(source_file);
        bdef.definition.mount_point = utf8(carrier_recs[3].object_path + L"\\" + hex_id(bdef.definition.mount_id));
        bdef.binding.installation_config_id = carrier_recs[0].installation_config_id;
        bdef.binding.bootstrap_id = carrier_recs[1].bootstrap_id;
        bdef.binding.installation_parent = carrier_recs[0].object_path;
        bdef.binding.anchor = carrier_recs[1].object_path;
        bdef.binding.user_sid = user_sid;
        bdef.binding.provider_sid = carrier_recs[0].provider_sid;
        bdef.binding.parent_identity.volume_serial = carrier_recs[0].object_identity.volume_serial;
        std::memcpy(bdef.binding.parent_identity.file_id.data(),
                    carrier_recs[0].object_identity.file_id, 16);
        bdef.binding.anchor_identity.volume_serial = carrier_recs[1].object_identity.volume_serial;
        std::memcpy(bdef.binding.anchor_identity.file_id.data(),
                    carrier_recs[1].object_identity.file_id, 16);
        bdef.binding.user_identity.volume_serial = carrier_recs[2].object_identity.volume_serial;
        std::memcpy(bdef.binding.user_identity.file_id.data(),
                    carrier_recs[2].object_identity.file_id, 16);
        bdef.binding.mounts_identity.volume_serial = carrier_recs[3].object_identity.volume_serial;
        std::memcpy(bdef.binding.mounts_identity.file_id.data(),
                    carrier_recs[3].object_identity.file_id, 16);
        bdef.binding.leaf_path = wide_from_utf8(bdef.definition.mount_point);
        bdef.binding.leaf_identity.volume_serial = carrier_recs[3].object_identity.volume_serial;
        bdef.binding.leaf_identity.file_id.fill(0xD4);
        bdef.binding.mount_id = bdef.definition.mount_id;
        fastfs_mount_directory_identity_v1_init(&bdef.definition.directory_identity);
        bdef.definition.directory_identity.volume_serial = bdef.binding.leaf_identity.volume_serial;
        std::memcpy(bdef.definition.directory_identity.file_id,
                    bdef.binding.leaf_identity.file_id.data(), 16);

        auto encode_submit_wire = [&](const fastfs_service_bound_mount_operation_submit_request &req_in,
                                      const BoundMountDefinition &def_in,
                                      std::vector<uint8_t> *out) {
            std::vector<uint8_t> def_bytes;
            if (!encode_bound_mount_definition(def_in, &def_bytes, {true})) return false;
            fastfs_service_bound_mount_operation_submit_request h = req_in;
            h.definition.offset = sizeof(h);
            h.definition.size = static_cast<uint64_t>(def_bytes.size());
            out->resize(sizeof(h) + def_bytes.size());
            std::memcpy(out->data(), &h, sizeof(h));
            std::memcpy(out->data() + sizeof(h), def_bytes.data(), def_bytes.size());
            return true;
        };

        std::vector<uint8_t> submit_wire;
        must(encode_submit_wire(hdr, bdef, &submit_wire), "encode persistent neg submit");
        std::vector<uint8_t> rep_bytes;
        bool is_err = false;
        fastfs_service_bound_mount_operation_reply rep{};
        const bool persistent_rejected =
            transact(raw_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                     submit_wire.data(), submit_wire.size(), &rep_bytes, &is_err) &&
            is_err &&
            rep_bytes.size() == sizeof(rep) &&
            (std::memcpy(&rep, rep_bytes.data(), sizeof(rep)), true) &&
            fastfs_service_bound_mount_operation_reply_is_valid(&rep) &&
            rep.status == FASTFS_STATUS_UNSUPPORTED;
        check(persistent_rejected,
              "2a. temporary_only 路由拒绝 Persistent Bound SUBMIT (UNSUPPORTED)");

        bdef.definition.lifetime = MountLifetime::Persistent;
        bdef.definition.upper_path = utf8(work_root + L"\\upper");
        std::vector<uint8_t> upper_wire;
        must(encode_submit_wire(hdr, bdef, &upper_wire), "encode upper neg submit");
        rep_bytes.clear();
        is_err = false;
        fastfs_service_bound_mount_operation_reply rep2{};
        const bool upper_rejected =
            transact(raw_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                     upper_wire.data(), upper_wire.size(), &rep_bytes, &is_err) &&
            is_err &&
            rep_bytes.size() == sizeof(rep2) &&
            (std::memcpy(&rep2, rep_bytes.data(), sizeof(rep2)), true) &&
            fastfs_service_bound_mount_operation_reply_is_valid(&rep2) &&
            (rep2.status == FASTFS_STATUS_UNSUPPORTED || rep2.status == FASTFS_STATUS_PROTOCOL);
        check(upper_rejected,
              "2b. temporary_only 路由拒绝非空 upper_path (UNSUPPORTED/PROTOCOL)");
    }

    // ------------------------------------------------------------
    // 3. 隔离三进程闭环：ManagerHost 子进程 <-> ServiceHost <-> fastfs-mount-bound-test.exe
    //    含空格与中文源路径、OPEN_MOUNT、READY 读取、LIST、STATUS、REPLAY、UNMOUNT
    // ------------------------------------------------------------
    const std::wstring ns1 = L"fa0744-m1";
    ManagerChildProcess mgr1 = launch_manager_child(
        pipe_name, carrier_root, ns1, runtime_dir, L"Local\\FastFS.Test." + tag + L"-m1");

    {
        ProductManagerMountConfig mcfg;
        mcfg.source = source_file;
        mcfg.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
        mcfg.manager_namespace_suffix = ns1;
        mcfg.timeout_ms = 30000;

        ProductManagerMountResult mres{};
        std::string merr;
        const bool mounted = mount_product_manager_entry(mcfg, &mres, &merr);
        const fastfs_mount_id m_id = mres.mount_reply.mount_id;
        const fastfs_request_key m_key = mres.mount_reply.request_key;
        check(mounted && mres.open_accepted &&
                  mres.mount_reply.status == FASTFS_STATUS_OK &&
                  mres.mount_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
                  !mres.mount_point.empty() &&
                  !fastfs_runtime_id_is_zero(&m_id) &&
                  fastfs_request_key_is_valid(&m_key),
              "3a. OPEN_MOUNT（空格+中文真实源路径）受理并由 Service 异步拉起 Bound Worker 达到 READY");
        if (!mounted) {
            std::printf("    detail: status=%u err=%s\n", mres.mount_reply.status, merr.c_str());
        }

        UserSessionIdentity self_sess;
        must(capture_current_user_session(&self_sess), "capture current user session");
        const std::wstring mpipe = manager_pipe_name_for(self_sess, ns1);
        bool wire_status_ready = false;
        if (mounted) {
            fastfs_manager_mount_status_reply mstat{};
            bool ms_ok = false;
            {
                Handle mp_ms{connect_manager_pipe_hello(mpipe)};
                ms_ok = mp_ms.value != INVALID_HANDLE_VALUE &&
                        query_manager_mount_status_wire(mp_ms.value, m_key, m_id, &mstat);
            }
            fastfs_manager_operation_status_reply ostat{};
            bool os_ok = false;
            {
                Handle mp_os{connect_manager_pipe_hello(mpipe)};
                os_ok = mp_os.value != INVALID_HANDLE_VALUE &&
                        query_manager_operation_status_wire(mp_os.value, m_key, &ostat);
            }
            wire_status_ready =
                ms_ok && mstat.status == FASTFS_STATUS_OK &&
                mstat.record.mount_state == FASTFS_MOUNT_STATE_READY &&
                os_ok && ostat.status == FASTFS_STATUS_OK &&
                ostat.operation_state == FASTFS_MANAGER_OPERATION_READY &&
                ostat.terminal_state == FASTFS_OPERATION_TERMINAL_READY;
            if (!wire_status_ready) {
                std::printf("    3b diag: ms_ok=%d ms_st=%u ms_state=%u | os_ok=%d os_st=%u os_op=%u os_term=%u\n",
                            ms_ok ? 1 : 0, mstat.status, mstat.record.mount_state,
                            os_ok ? 1 : 0, ostat.status, ostat.operation_state, ostat.terminal_state);
            }
        }
        check(wire_status_ready,
              "3b. Manager MOUNT_STATUS 与 OPERATION_STATUS 均确认 Bound Temporary 处于 READY");

        const std::wstring wide_leaf = mounted ? wide_from_utf8(mres.mount_point) : std::wstring();
        std::string mounted_bytes;
        const bool read_ok = mounted &&
            read_plain_file(wide_leaf + L"\\proof.txt", &mounted_bytes) &&
            mounted_bytes == expected_payload1;
        check(read_ok,
              "3c. 从返回的 v2 carrier leaf 真实读取中文+空格路径下的 ProjFS 内容一致");

        ProductManagerListConfig lcfg;
        lcfg.manager_namespace_suffix = ns1;
        lcfg.timeout_ms = 10000;
        ProductManagerListResult lres{};
        std::string lerr;
        bool listed_ready = false;
        if (mounted && list_product_manager_entry(lcfg, &lres, &lerr) &&
            lres.list_reply.status == FASTFS_STATUS_OK) {
            for (const auto &rec : lres.records) {
                if (rec.mount_id_valid &&
                    fastfs_runtime_id_equal(&rec.mount_id, &m_id) &&
                    rec.mount_state == FASTFS_MOUNT_STATE_READY) {
                    listed_ready = true;
                    break;
                }
            }
        }
        check(listed_ready, "3d. LIST 返回 Bound Temporary 挂载且状态为 READY");

        // 3d2: 真实 CLI 路径 —— 仅凭 mount_id（无 .fplan、无 caller outbox）调用 status_product_manager_entry
        {
            ProductManagerMountControlConfig scfg;
            scfg.mount_id = m_id;
            scfg.manager_namespace_suffix = ns1;
            scfg.timeout_ms = 10000;
            ProductManagerMountControlResult sres{};
            std::string serr;
            const bool status_by_id = mounted &&
                status_product_manager_entry(scfg, &sres, &serr) &&
                sres.status_reply.status == FASTFS_STATUS_OK &&
                sres.status_reply.record.mount_state == FASTFS_MOUNT_STATE_READY;
            if (!status_by_id) {
                std::printf("    3d2 diag: err=%s st=%u state=%u\n",
                            serr.c_str(), sres.status_reply.status,
                            sres.status_reply.record.mount_state);
            }
            check(status_by_id, "3d2. 仅凭 mount_id 调用 status_product_manager_entry 返回 READY");
        }

        // 同 request_key + source 对 Manager public pipe 发送相同 OPEN_MOUNT 验证 REPLAYED
        if (mounted) {
            Handle mp_replay{connect_manager_pipe_hello(mpipe)};
            std::vector<uint8_t> oreq_b;
            must(encode_open_mount_request(m_key, utf8(source_file), &oreq_b), "encode replay OPEN");
            std::vector<uint8_t> orep_b;
            bool oerr = false;
            OpenMountReply orep{};
            const bool tx_ok = mp_replay.value != INVALID_HANDLE_VALUE &&
                               transact(mp_replay.value, FASTFS_MANAGER_MESSAGE_OPEN_MOUNT,
                                        oreq_b.data(), oreq_b.size(), &orep_b, &oerr);
            const bool dec_ok = tx_ok && !oerr && decode_open_mount_reply(orep_b, &orep);
            const bool replay_ok =
                dec_ok &&
                orep.facts.status == FASTFS_STATUS_OK &&
                orep.facts.disposition == FASTFS_MANAGER_OPEN_MOUNT_REPLAYED &&
                fastfs_runtime_id_equal(&orep.facts.mount_id, &m_id) &&
                orep.mount_point == mres.mount_point;
            if (!replay_ok) {
                std::printf("    3e diag: tx=%d err=%d dec=%d st=%u disp=%u same_id=%d same_pt=%d\n",
                            tx_ok ? 1 : 0, oerr ? 1 : 0, dec_ok ? 1 : 0,
                            orep.facts.status, orep.facts.disposition,
                            fastfs_runtime_id_equal(&orep.facts.mount_id, &m_id) ? 1 : 0,
                            orep.mount_point == mres.mount_point ? 1 : 0);
            }
            check(replay_ok, "3e. 同键 OPEN_MOUNT 重放返回 REPLAYED 且挂载点一致");
        } else {
            check(false, "3e. 同键 OPEN_MOUNT 重放返回 REPLAYED 且挂载点一致");
        }

        bool reached_stopped = false;
        if (mounted) {
            // 真实 CLI 路径：仅凭 mount_id（无 .fplan、无 caller outbox）调用 unmount_product_manager_entry
            ProductManagerMountControlConfig ucfg;
            ucfg.mount_id = m_id;
            ucfg.manager_namespace_suffix = ns1;
            ucfg.timeout_ms = 15000;
            ProductManagerMountControlResult ures{};
            std::string uerr;
            const bool u_ok = unmount_product_manager_entry(ucfg, &ures, &uerr);
            if (u_ok && ures.unmount_reply.status == FASTFS_STATUS_OK &&
                ures.unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) {
                std::string probe;
                if (!read_plain_file(wide_leaf + L"\\unhydrated.txt", &probe)) {
                    reached_stopped = true;
                }
            }
            if (!reached_stopped) {
                std::printf("    3f poll diag: u_ok=%d st=%u state=%u err=%s\n",
                            u_ok ? 1 : 0, ures.unmount_reply.status,
                            ures.unmount_reply.mount_state, uerr.c_str());
            }
        }
        check(reached_stopped, "3f. 仅凭 mount_id 调用 unmount_product_manager_entry 收敛到 STOPPED 且五项证明退役");
        check(mounted && GetFileAttributesW(wide_leaf.c_str()) == INVALID_FILE_ATTRIBUTES,
              "3f2. 卸载退役后 v2 carrier leaf 目录与水合文件已彻底删除");
        check(catalog_dir_has_no_v1_records(prog_data),
              "3g. 全流程零 v1 .fmo/.fpm catalog 持久化");
    }

    check(stop_manager_child_graceful(mgr1), "3h. 第 1 个 Manager 子进程优雅退出");

    // ------------------------------------------------------------
    // 4. Manager 异常终止 -> ServiceHost 清理孤儿 Bound Temporary Worker
    // ------------------------------------------------------------
    {
        const std::wstring ns2 = L"fa0744-m2";
        ManagerChildProcess mgr2 = launch_manager_child(
            pipe_name, carrier_root, ns2, runtime_dir, L"Local\\FastFS.Test." + tag + L"-m2");

        ProductManagerMountConfig mcfg2;
        mcfg2.source = source_file2;
        mcfg2.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
        mcfg2.manager_namespace_suffix = ns2;
        mcfg2.timeout_ms = 30000;

        ProductManagerMountResult mres2{};
        std::string merr2;
        const bool ready2 = mount_product_manager_entry(mcfg2, &mres2, &merr2) &&
                            mres2.open_accepted &&
                            mres2.mount_reply.status == FASTFS_STATUS_OK &&
                            mres2.mount_reply.mount_state == FASTFS_MOUNT_STATE_READY;
        std::string body2;
        const bool readable2 = ready2 &&
            read_plain_file(wide_from_utf8(mres2.mount_point) + L"\\proof.txt", &body2) &&
            body2 == expected_payload2;
        check(readable2, "4a. 第 2 个 Manager 子进程挂载 READY 且文件可读");

        // 模拟 Manager 进程突然崩溃（不发 UNMOUNT / 不走 stop_event）
        must(TerminateProcess(mgr2.pi.hProcess, 0xDEAD) != FALSE &&
             WaitForSingleObject(mgr2.pi.hProcess, 5000) == WAIT_OBJECT_0,
             "terminate manager child 2");
        mgr2.close_handles();

        // 等待 ServiceHost monitor_temporary_mount_owners 自动停掉孤儿 Worker
        // 注意：不能在 Worker 停止前打开 unhydrated.txt，否则首次读取会触发 ProjFS 水合落盘
        Sleep(3500);
        const std::wstring leaf_unhydrated2 = wide_from_utf8(mres2.mount_point) + L"\\unhydrated.txt";
        std::string probe;
        const bool cleaned = !read_plain_file(leaf_unhydrated2, &probe);
        if (!cleaned) {
            std::printf("    4b diag: unhydrated.txt still readable size=%zu\n", probe.size());
        }
        check(cleaned, "4b. Manager 进程异常退出后，ServiceHost 自动停止孤儿 Bound Temporary Worker");
    }

    host->stop();
    host.reset();
    cleanup_dir_best_effort(work_root);
}

} // namespace

#ifdef FASTFS_TEST_WRAP_BOUND_LOOKUP
namespace {
BOOL WINAPI wrapped_lookup_account_name(LPCWSTR system, LPCWSTR account, PSID sid, LPDWORD sid_bytes,
                                        LPWSTR domain, LPDWORD domain_chars, PSID_NAME_USE use)
{
    using LookupFn = decltype(&LookupAccountNameW);
    static LookupFn real_lookup = []() -> LookupFn {
        HMODULE advapi = ::GetModuleHandleW(L"advapi32.dll");
        if (!advapi) advapi = ::LoadLibraryW(L"advapi32.dll");
        return advapi ? reinterpret_cast<LookupFn>(::GetProcAddress(advapi, "LookupAccountNameW")) : nullptr;
    }();
    if (real_lookup && real_lookup(system, account, sid, sid_bytes, domain, domain_chars, use)) {
        return TRUE;
    }
    const DWORD real_err = ::GetLastError();
    if (real_err != ERROR_INSUFFICIENT_BUFFER && system == nullptr && account != nullptr &&
        ::_wcsicmp(account, L"NT SERVICE\\FastFS") == 0) {
        std::vector<uint8_t> derived;
        DWORD derive_err = ERROR_SUCCESS;
        if (!fastfs::service::derive_fastfs_service_sid(&derived, &derive_err) || derived.empty()) {
            ::SetLastError(derive_err != ERROR_SUCCESS ? derive_err : real_err);
            return FALSE;
        }
        if (!sid_bytes || !domain_chars) {
            ::SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        const DWORD needed_sid = static_cast<DWORD>(derived.size());
        static constexpr wchar_t kDomain[] = L"NT SERVICE";
        static constexpr DWORD kDomainCharsNoNul = 10;
        static constexpr DWORD kDomainCharsWithNul = 11;
        const bool need_more = (*sid_bytes < needed_sid) || (*domain_chars < kDomainCharsWithNul) ||
                               !sid || !domain;
        *sid_bytes = needed_sid;
        if (need_more) {
            *domain_chars = kDomainCharsWithNul;
            ::SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        std::memcpy(sid, derived.data(), needed_sid);
        std::memcpy(domain, kDomain, sizeof(kDomain));
        *domain_chars = kDomainCharsNoNul;
        if (use) *use = SidTypeWellKnownGroup;
        ::SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    ::SetLastError(real_err);
    return FALSE;
}
} // namespace
extern "C" {
decltype(&LookupAccountNameW) __wrap___imp_LookupAccountNameW = wrapped_lookup_account_name;
}
#endif

int wmain(int argc, wchar_t **argv)
{
    if (argc >= 2 && std::wcscmp(argv[1], L"--manager-child") == 0) {
        return run_manager_child(argc, argv);
    }
    run_tests();
    std::printf("SUMMARY: %u passed, %u failed\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
