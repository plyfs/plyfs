// FA10D 1B-P0.2.a：隔离的 ProjFS root proof 探针。
//
// 该测试只证明受支持的 ProjFS 根目录生命周期和实例 GUID 关联：
//   空目录/非 reparse root -> Mark -> Start -> InstanceInfo -> Stop
// 它不修改生产 Worker、Manager、协议或 FASTFS_MANAGER_CAPABILITIES。

#include "frontends/projfs/projfs_min.h"

#include <windows.h>
#include <winioctl.h>

#include <cstdio>
#include <cwchar>
#include <cstring>
#include <string>
#include <vector>

namespace {

constexpr int kSkip = 77;
constexpr DWORD kChildTimeoutMs = 30'000;
constexpr std::size_t kMaxChildOutput = 16 * 1024;
constexpr ULONG kProjfsReparseTag = 0x9000001Cu;

struct FileIdentity {
    DWORD volume_serial = 0;
    DWORD file_index_high = 0;
    DWORD file_index_low = 0;
};

void fail(const char* message) {
    std::printf("FAIL: %s (win32=%lu)\n", message,
                static_cast<unsigned long>(GetLastError()));
}

void fail_hr(const char* message, HRESULT hr) {
    std::printf("FAIL: %s (hr=0x%08lx)\n", message,
                static_cast<unsigned long>(hr));
}

bool equal_guid(const GUID& left, const GUID& right) {
    return std::memcmp(&left, &right, sizeof(GUID)) == 0;
}

bool is_zero_guid(const GUID& value) {
    static const GUID zero{};
    return equal_guid(value, zero);
}

bool get_identity(const std::wstring& path, FileIdentity* identity) {
    HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE |
                                     FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS |
                                     FILE_FLAG_OPEN_REPARSE_POINT,
                                 nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        fail("打开 root 读取文件身份失败");
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = GetFileInformationByHandle(handle, &info);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(handle);
    if (!ok) {
        SetLastError(error);
        fail("读取 root 文件身份失败");
        return false;
    }

    identity->volume_serial = info.dwVolumeSerialNumber;
    identity->file_index_high = info.nFileIndexHigh;
    identity->file_index_low = info.nFileIndexLow;
    return true;
}

bool same_identity(const FileIdentity& left, const FileIdentity& right) {
    return left.volume_serial == right.volume_serial &&
           left.file_index_high == right.file_index_high &&
           left.file_index_low == right.file_index_low;
}

bool verify_empty_nonreparse_directory(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        fail("root 不存在");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        fail("root 不是目录");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        fail("root 在 Mark 前已经是 reparse point");
        return false;
    }

    WIN32_FIND_DATAW find_data{};
    const std::wstring pattern = path + L"\\*";
    HANDLE find = FindFirstFileW(pattern.c_str(), &find_data);
    if (find == INVALID_HANDLE_VALUE) {
        fail("枚举 root 失败");
        return false;
    }

    bool empty = true;
    do {
        if (std::wcscmp(find_data.cFileName, L".") != 0 &&
            std::wcscmp(find_data.cFileName, L"..") != 0) {
            empty = false;
            break;
        }
    } while (FindNextFileW(find, &find_data));

    const DWORD error = empty ? ERROR_SUCCESS : GetLastError();
    FindClose(find);
    if (!empty) {
        SetLastError(error);
        fail("root 不是空目录");
        return false;
    }
    return true;
}

// The probe does not issue projected enumeration requests. These callbacks
// are nevertheless populated so StartVirtualizing receives a complete,
// valid callback table and any unexpected callback becomes visible as a
// deterministic failure rather than an ABI accident.
HRESULT CALLBACK probe_start_directory_enumeration(const PRJ_CALLBACK_DATA*,
                                                   const GUID*) {
    return E_NOTIMPL;
}

HRESULT CALLBACK probe_end_directory_enumeration(const PRJ_CALLBACK_DATA*,
                                                 const GUID*) {
    return S_OK;
}

HRESULT CALLBACK probe_get_directory_enumeration(const PRJ_CALLBACK_DATA*,
                                                 const GUID*,
                                                 PCWSTR,
                                                 PRJ_DIR_ENTRY_BUFFER_HANDLE) {
    return E_NOTIMPL;
}

HRESULT CALLBACK probe_get_placeholder_info(const PRJ_CALLBACK_DATA*) {
    return E_NOTIMPL;
}

HRESULT CALLBACK probe_get_file_data(const PRJ_CALLBACK_DATA*, UINT64,
                                     UINT32) {
    return E_NOTIMPL;
}

HRESULT CALLBACK probe_query_file_name(const PRJ_CALLBACK_DATA*) {
    return E_NOTIMPL;
}

HRESULT CALLBACK probe_notification(const PRJ_CALLBACK_DATA*, BOOLEAN,
                                    PRJ_NOTIFICATION, PCWSTR,
                                    PRJ_NOTIFICATION_PARAMETERS*) {
    return S_OK;
}

void CALLBACK probe_cancel_command(const PRJ_CALLBACK_DATA*) {}

PRJ_CALLBACKS make_probe_callbacks() {
    PRJ_CALLBACKS callbacks{};
    callbacks.StartDirectoryEnumerationCallback =
        probe_start_directory_enumeration;
    callbacks.EndDirectoryEnumerationCallback =
        probe_end_directory_enumeration;
    callbacks.GetDirectoryEnumerationCallback =
        probe_get_directory_enumeration;
    callbacks.GetPlaceholderInfoCallback = probe_get_placeholder_info;
    callbacks.GetFileDataCallback = probe_get_file_data;
    callbacks.QueryFileNameCallback = probe_query_file_name;
    callbacks.NotificationCallback = probe_notification;
    callbacks.CancelCommandCallback = probe_cancel_command;
    return callbacks;
}

int run_child(const std::wstring& root) {
    if (!verify_empty_nonreparse_directory(root)) {
        return 1;
    }

    FileIdentity before_mark{};
    if (!get_identity(root, &before_mark)) {
        return 1;
    }

    GUID marked_instance_id{};
    HRESULT hr = CoCreateGuid(&marked_instance_id);
    if (FAILED(hr) || is_zero_guid(marked_instance_id)) {
        fail_hr("生成 Mark 实例 GUID 失败", hr);
        return 1;
    }

    hr = PrjMarkDirectoryAsPlaceholder(root.c_str(), nullptr, nullptr,
                                       &marked_instance_id);
    if (FAILED(hr)) {
        fail_hr("PrjMarkDirectoryAsPlaceholder 失败", hr);
        return 1;
    }

    FileIdentity after_mark{};
    if (!get_identity(root, &after_mark)) {
        return 1;
    }
    if (!same_identity(before_mark, after_mark)) {
        fail("Mark 前后 root 文件身份发生变化");
        return 1;
    }

    const DWORD marked_attributes = GetFileAttributesW(root.c_str());
    if (marked_attributes == INVALID_FILE_ATTRIBUTES ||
        (marked_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        fail("Mark 后 root 不再是可访问的目录");
        return 1;
    }

    PRJ_FILE_STATE file_state = PRJ_FILE_STATE_INVALID;
    hr = PrjGetOnDiskFileState(root.c_str(), &file_state);
    if (FAILED(hr)) {
        fail_hr("Mark 后读取 root 文件状态失败", hr);
        return 1;
    }
    if ((file_state & PRJ_FILE_STATE_PLACEHOLDER) == 0) {
        std::printf("FAIL: Mark 后 root 状态不是 placeholder (state=0x%08lx)\n",
                    static_cast<unsigned long>(file_state));
        return 1;
    }

    PRJ_STARTVIRTUALIZING_OPTIONS options{};
    options.ConcurrentThreadCount = 1;
    options.PoolThreadCount = 1;
    const PRJ_CALLBACKS callbacks = make_probe_callbacks();
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT context = nullptr;
    hr = PrjStartVirtualizing(root.c_str(), &callbacks, nullptr, &options,
                              &context);
    if (FAILED(hr) || context == nullptr) {
        fail_hr("PrjStartVirtualizing 失败", hr);
        return 1;
    }

    bool stopped = false;
    auto stop = [&]() {
        if (!stopped) {
            PrjStopVirtualizing(context);
            stopped = true;
        }
    };

    PRJ_VIRTUALIZATION_INSTANCE_INFO instance_info{};
    hr = PrjGetVirtualizationInstanceInfo(context, &instance_info);
    if (FAILED(hr)) {
        fail_hr("PrjGetVirtualizationInstanceInfo 失败", hr);
        stop();
        return 1;
    }
    if (is_zero_guid(instance_info.InstanceID) ||
        !equal_guid(marked_instance_id, instance_info.InstanceID)) {
        fail("Mark GUID 与 running instance GUID 不一致");
        stop();
        return 1;
    }
    if (instance_info.WriteAlignment == 0) {
        fail("running instance 返回了无效的 WriteAlignment");
        stop();
        return 1;
    }

    FileIdentity after_start{};
    if (!get_identity(root, &after_start)) {
        stop();
        return 1;
    }
    if (!same_identity(before_mark, after_start)) {
        fail("Start 后 root 文件身份发生变化");
        stop();
        return 1;
    }

    stop();
    std::printf("PASS: Mark/Start/InstanceInfo root proof; alignment=%lu\n",
                static_cast<unsigned long>(instance_info.WriteAlignment));
    return 0;
}

std::wstring current_module_path() {
    std::vector<wchar_t> buffer(512);
    for (;;) {
        const DWORD length = GetModuleFileNameW(nullptr, buffer.data(),
                                                 static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            return {};
        }
        if (length + 1 < buffer.size()) {
            return std::wstring(buffer.data(), length);
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::wstring make_probe_root() {
    wchar_t current_directory[MAX_PATH]{};
    const DWORD length = GetCurrentDirectoryW(MAX_PATH, current_directory);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    return std::wstring(current_directory) + L"\\fastfs-root-proof-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" +
           std::to_wstring(GetTickCount64());
}

bool projfs_driver_present() {
    const DWORD attributes = GetFileAttributesW(
        L"C:\\Windows\\System32\\drivers\\prjflt.sys");
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring quote_argument(const std::wstring& value) {
    // Module and test roots are generated paths and cannot contain quotes.
    return L"\"" + value + L"\"";
}

std::string read_child_output(HANDLE read_handle) {
    std::string output;
    char buffer[512];
    for (;;) {
        DWORD bytes_read = 0;
        if (!ReadFile(read_handle, buffer, sizeof(buffer), &bytes_read,
                      nullptr) ||
            bytes_read == 0) {
            break;
        }
        if (output.size() < kMaxChildOutput) {
            const std::size_t remaining = kMaxChildOutput - output.size();
            const std::size_t to_append =
                bytes_read < remaining ? bytes_read : remaining;
            output.append(buffer, to_append);
        }
    }
    return output;
}

void print_child_output(const std::string& output) {
    if (output.empty()) {
        return;
    }
    std::printf("child output:\n");
    std::fwrite(output.data(), 1, output.size(), stdout);
    if (output.back() != '\n') {
        std::printf("\n");
    }
}

bool exact_probe_path_exists(const std::wstring& path) {
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE |
                                    FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT |
                                    FILE_FLAG_BACKUP_SEMANTICS,
                                nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
        return true;
    }
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
        return false;
    }
    SetLastError(error);
    return true;
}

bool remove_exact_probe_root(const std::wstring& root) {
    const DWORD attributes = GetFileAttributesW(root.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return true;
        }
        SetLastError(error);
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        SetLastError(ERROR_DIRECTORY);
        return false;
    }

    auto remove_directory_and_verify = [&]() {
        const BOOL removed = RemoveDirectoryW(root.c_str());
        const DWORD remove_error = removed ? ERROR_SUCCESS : GetLastError();
        if (!exact_probe_path_exists(root)) {
            return true;
        }
        if (!removed) {
            SetLastError(remove_error);
            return false;
        }

        // A ProjFS orphan tag can report a successful name removal while the
        // tagged directory is still present. Recreate this exact test-owned
        // name as a normal directory, then remove that empty directory.
        if (!CreateDirectoryW(root.c_str(), nullptr)) {
            SetLastError(GetLastError());
            return false;
        }
        if (!RemoveDirectoryW(root.c_str())) {
            return false;
        }
        if (exact_probe_path_exists(root)) {
            SetLastError(ERROR_DIR_NOT_EMPTY);
            return false;
        }
        return true;
    };

    HANDLE handle = CreateFileW(root.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE |
                                    FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT |
                                    FILE_FLAG_BACKUP_SEMANTICS,
                                nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
        BYTE reparse_data[1024]{};
        DWORD bytes_returned = 0;
        const BOOL has_reparse = DeviceIoControl(
            handle, FSCTL_GET_REPARSE_POINT, nullptr, 0, reparse_data,
            sizeof(reparse_data), &bytes_returned, nullptr);
        if (has_reparse) {
            const ULONG tag = *reinterpret_cast<const ULONG*>(reparse_data);
            if (tag != kProjfsReparseTag) {
                CloseHandle(handle);
                SetLastError(ERROR_REPARSE_TAG_MISMATCH);
                return false;
            }

            BYTE delete_data[8]{};
            *reinterpret_cast<ULONG*>(delete_data) = tag;
            const BOOL deleted = DeviceIoControl(
                handle, FSCTL_DELETE_REPARSE_POINT, delete_data,
                sizeof(delete_data), nullptr, 0, &bytes_returned, nullptr);
            const DWORD delete_error = deleted ? ERROR_SUCCESS : GetLastError();
            CloseHandle(handle);
            if (!deleted) {
                // ProjectedFS can reject direct tag deletion with access
                // denied after Stop; use the bounded name-operation fallback
                // used by the repository's existing mount cleanup.
                Sleep(100);
                if (remove_directory_and_verify()) {
                    return true;
                }
                SetLastError(delete_error);
                return false;
            }
            Sleep(100);
        } else {
            const DWORD reparse_error = GetLastError();
            CloseHandle(handle);
            if (reparse_error != ERROR_NOT_A_REPARSE_POINT) {
                SetLastError(reparse_error);
                return false;
            }
        }
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND &&
               GetLastError() != ERROR_PATH_NOT_FOUND) {
        return false;
    }

    return remove_directory_and_verify();
}

int run_parent() {
    if (!projfs_driver_present()) {
        std::printf("SKIP: 未发现 prjflt.sys，跳过 ProjFS root proof\n");
        return kSkip;
    }

    const std::wstring module = current_module_path();
    const std::wstring root = make_probe_root();
    if (module.empty() || root.empty()) {
        fail("获取探针路径失败");
        return 1;
    }

    // The parent owns this exact, unique directory. No recursive cleanup is
    // attempted: a failed/crashed child leaves the artifact for inspection.
    if (!CreateDirectoryW(root.c_str(), nullptr)) {
        fail("创建唯一 root 失败");
        return 1;
    }

    std::wstring command_line = quote_argument(module) + L" --child " +
                                quote_argument(root);
    std::vector<wchar_t> mutable_command(command_line.begin(),
                                          command_line.end());
    mutable_command.push_back(L'\0');

    SECURITY_ATTRIBUTES pipe_security{};
    pipe_security.nLength = sizeof(pipe_security);
    pipe_security.bInheritHandle = TRUE;
    HANDLE child_output_read = nullptr;
    HANDLE child_output_write = nullptr;
    if (!CreatePipe(&child_output_read, &child_output_write, &pipe_security,
                    0)) {
        fail("创建子进程输出管道失败");
        return 1;
    }
    if (!SetHandleInformation(child_output_read, HANDLE_FLAG_INHERIT, 0)) {
        fail("设置子进程输出管道继承属性失败");
        CloseHandle(child_output_read);
        CloseHandle(child_output_write);
        return 1;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = child_output_write;
    startup.hStdError = child_output_write;
    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(
        module.c_str(), mutable_command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    if (!created) {
        fail("启动隔离 root proof 子进程失败");
        CloseHandle(child_output_read);
        CloseHandle(child_output_write);
        return 1;
    }
    CloseHandle(child_output_write);

    const DWORD wait_result =
        WaitForSingleObject(process.hProcess, kChildTimeoutMs);
    if (wait_result == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, 0xE001u);
        WaitForSingleObject(process.hProcess, 5'000);
        const std::string child_output = read_child_output(child_output_read);
        CloseHandle(child_output_read);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        print_child_output(child_output);
        std::printf("FAIL: root proof 子进程超时，保留 root=%ls\n",
                    root.c_str());
        return 1;
    }
    if (wait_result != WAIT_OBJECT_0) {
        fail("等待 root proof 子进程失败");
        CloseHandle(child_output_read);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }

    DWORD exit_code = 1;
    const BOOL got_exit_code = GetExitCodeProcess(process.hProcess, &exit_code);
    const std::string child_output = read_child_output(child_output_read);
    CloseHandle(child_output_read);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (!got_exit_code) {
        fail("读取 root proof 子进程退出码失败");
        return 1;
    }
    print_child_output(child_output);

    if (exit_code == static_cast<DWORD>(kSkip)) {
        std::printf("SKIP: 子进程无法满足 ProjFS 前提，root=%ls\n",
                    root.c_str());
        return kSkip;
    }
    if (exit_code != 0) {
        std::printf("FAIL: root proof 子进程退出码=0x%08lx，保留 root=%ls\n",
                    static_cast<unsigned long>(exit_code), root.c_str());
        return 1;
    }

    // This helper acts on this exact path, accepts only the ProjFS tag we
    // created, and never recursively follows the marked root.
    if (!remove_exact_probe_root(root)) {
        std::printf("FAIL: 清理成功 root proof 的空目录失败，保留 root=%ls ",
                    root.c_str());
        fail("cleanup");
        return 1;
    }
    std::printf("PASS: 隔离子进程完成受支持的 ProjFS root proof\n");
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc == 3 && std::wcscmp(argv[1], L"--child") == 0) {
        return run_child(argv[2]);
    }
    if (argc != 1) {
        std::printf("用法: test_fastfs_projfs_root_proof [--child ROOT]\n");
        return 2;
    }
    return run_parent();
}
