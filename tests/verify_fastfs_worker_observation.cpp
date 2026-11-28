// FA07.08：显式只读观察 Worker 原 HANDLE；不发 IPC，不启动/停止/接管 Worker。
#include "runtime/worker/worker_session_inspector.h"
#include <windows.h>
#include <cstring>
#include <iostream>
#include <map>
#include <stdexcept>

namespace fw = fastfs::worker;
namespace {
struct Handle {
    HANDLE value;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
};
void require(bool ok, const std::string &message) { if (!ok) throw std::runtime_error(message); }
std::string utf8(const std::wstring &text) {
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    require(n > 0, "invalid Unicode");
    std::string out(n, '\0');
    require(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), n, nullptr, nullptr) == n, "UTF-8 failed");
    return out;
}
std::string quote(const std::string &s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        require(c >= 32, "control character in path");
        if (c == '\\' || c == '"') out += '\\';
        out += c;
    }
    return out + '"';
}
bool same_path(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
uint64_t number(const std::wstring &text) {
    require(!text.empty() && text.find_first_not_of(L"0123456789") == std::wstring::npos, "invalid decimal");
    size_t consumed = 0;
    auto value = std::stoull(text, &consumed);
    require(consumed == text.size(), "invalid decimal tail");
    return value;
}
fastfs_mount_id mount_id(const std::wstring &text) {
    fastfs_mount_id out; fastfs_runtime_id_init(&out);
    require(text.size() == 32, "mount must have 32 lowercase hex digits");
    for (size_t i = 0; i < 32; ++i) {
        auto c = text[i]; int n = c >= L'0' && c <= L'9' ? c - L'0' : c >= L'a' && c <= L'f' ? c - L'a' + 10 : -1;
        require(n >= 0, "invalid mount hex");
        out.bytes[i / 2] |= static_cast<uint8_t>(n << (i % 2 ? 0 : 4));
    }
    require(!fastfs_runtime_id_is_zero(&out), "zero mount");
    return out;
}
void publish_ready(const std::wstring &path, const std::string &json) {
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    require(file.valid(), "ready evidence already exists or cannot be created");
    DWORD written = 0;
    require(WriteFile(file.value, json.data(), static_cast<DWORD>(json.size()), &written, nullptr) && written == json.size() &&
        FlushFileBuffers(file.value), "ready evidence write failed");
}
}
int wmain(int argc, wchar_t **argv) try {
    std::map<std::wstring, std::wstring> args;
    for (int i = 1; i < argc; i += 2) {
        const std::wstring key(argv[i]);
        require(i + 1 < argc && (key == L"--runtime-root" || key == L"--mount" || key == L"--image" ||
            key == L"--sid" || key == L"--session" || key == L"--epoch" || key == L"--ready-file") &&
            args.emplace(key, argv[i + 1]).second, "unknown, duplicate or missing argument");
    }
    require(args.size() == 7, "required: runtime-root, mount, image, sid, session, epoch, ready-file");
    const auto mount = mount_id(args.at(L"--mount"));
    const auto session = number(args.at(L"--session")), epoch = number(args.at(L"--epoch"));
    require(session < MAXDWORD && epoch && !args.at(L"--sid").empty(), "invalid identity/epoch");
    fw::WorkerSessionPaths paths;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    require(fw::resolve_worker_session_paths(args.at(L"--runtime-root"), mount, &paths, &status, &error), error);
    fw::WorkerSessionInspection inspection;
    require(fw::inspect_worker_session(paths, mount, utf8(args.at(L"--sid")), static_cast<DWORD>(session),
        &inspection, &status, &error), error);
    const auto &snapshot = inspection.snapshot;
    require(inspection.disposition == fw::WorkerSessionDisposition::Running && inspection.process_identity_match &&
        snapshot.state == FASTFS_WORKER_STATE_READY && snapshot.status == FASTFS_STATUS_OK &&
        snapshot.registration_valid && snapshot.service_epoch == epoch && same_path(snapshot.executable_path, args.at(L"--image")),
        "Worker is not the expected READY identity/epoch/image");
    Handle worker(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, snapshot.process_id));
    require(worker.valid(), "cannot retain original Worker HANDLE");
    FILETIME created{}, exited{}, kernel{}, user{}; ULARGE_INTEGER creation{};
    wchar_t image[32768]{}; DWORD image_size = 32768;
    require(GetProcessTimes(worker.value, &created, &exited, &kernel, &user), "GetProcessTimes failed");
    creation.LowPart = created.dwLowDateTime; creation.HighPart = created.dwHighDateTime;
    require(creation.QuadPart == snapshot.process_creation_time &&
        QueryFullProcessImageNameW(worker.value, 0, image, &image_size) &&
        same_path(std::wstring(image, image_size), snapshot.executable_path) &&
        WaitForSingleObject(worker.value, 0) == WAIT_TIMEOUT, "original HANDLE identity mismatch or exited");
    const std::string facts = "\"mount\":" + quote(utf8(args.at(L"--mount"))) +
        ",\"pid\":" + std::to_string(snapshot.process_id) + ",\"creation_time\":" + std::to_string(creation.QuadPart) +
        ",\"image\":" + quote(utf8(snapshot.executable_path)) + ",\"sid\":" + quote(snapshot.user_sid) +
        ",\"session\":" + std::to_string(snapshot.session_id) + ",\"service_epoch\":" + std::to_string(snapshot.service_epoch);
    publish_ready(args.at(L"--ready-file"), "{\"ok\":true,\"original_handle_held\":true," + facts + "}\n");
    // 外部协调者完成同 key/mount UNMOUNT；此处只等待这个原 HANDLE，自身不做清理。
    const DWORD waited = WaitForSingleObject(worker.value, 120000);
    DWORD code = STILL_ACTIVE;
    require(waited == WAIT_OBJECT_0 && GetExitCodeProcess(worker.value, &code), "original Worker exit not proven within 120s");
    std::cout << "{\"ok\":true,\"original_handle_exited\":true,\"exit_code\":" << code << ',' << facts << "}\n";
    return 0;
} catch (const std::exception &error) {
    std::cout << "{\"ok\":false,\"error\":" << quote(error.what()) << "}\n";
    return 1;
}
