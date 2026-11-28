/**
 * @file test_fa15_14_control_sdk.cpp
 *
 * FA15.14 最小无 UI 控制面 C ABI 测试客户端。
 * 仅消费公开 C ABI 头文件 `control_sdk/fastfs_control_sdk.h`，不引入任何内部 C++ 控制实现头。
 */

#include "control_sdk/fastfs_control_sdk.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

extern "C" int fa15_14_c11_header_smoke(void);

namespace {

struct TestStats {
    int checks = 0;
    int failures = 0;
    void check(const char *name, bool cond) {
        ++checks;
        if (!cond) {
            ++failures;
            std::fprintf(stderr, "  [FAIL] %s\n", name);
        }
    }
};

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t p = s.find_last_of(L"\\/");
    return p == std::wstring::npos ? L"." : s.substr(0, p);
}

std::string wide_to_utf8(const std::wstring &ws) {
    if (ws.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), need, nullptr, nullptr);
    return out;
}

std::string trim_right(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

struct CliOut {
    DWORD exit_code = 999;
    std::string stdout_text;
    std::string stderr_text;
};

bool run_cli(const std::wstring &exe, const std::wstring &args, CliOut *out) {
    out->exit_code = 999;
    out->stdout_text.clear();
    out->stderr_text.clear();

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE or_ = nullptr, ow = nullptr, er = nullptr, ew = nullptr;
    if (!CreatePipe(&or_, &ow, &sa, 0) || !CreatePipe(&er, &ew, &sa, 0)) {
        if (or_) CloseHandle(or_);
        if (ow) CloseHandle(ow);
        if (er) CloseHandle(er);
        if (ew) CloseHandle(ew);
        return false;
    }
    SetHandleInformation(or_, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(er, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = ow;
    si.hStdError = ew;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::wstring cmd = L"\"" + exe + L"\" " + args;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(ow);
    CloseHandle(ew);
    if (!ok) {
        CloseHandle(or_);
        CloseHandle(er);
        return false;
    }
    auto drain = [](HANDLE h, std::string *dst) {
        char buf[4096];
        DWORD n = 0;
        while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n > 0) {
            dst->append(buf, n);
        }
    };
    std::thread t1(drain, or_, &out->stdout_text);
    std::thread t2(drain, er, &out->stderr_text);
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &out->exit_code);
    t1.join();
    t2.join();
    CloseHandle(or_);
    CloseHandle(er);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool write_file_bytes(const std::wstring &p, const std::vector<uint8_t> &bytes) {
    FILE *fp = _wfopen(p.c_str(), L"wb");
    if (!fp) return false;
    const bool ok = bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

void remove_tree(const std::wstring &dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            const std::wstring sub = dir + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) remove_tree(sub);
            else DeleteFileW(sub.c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

struct CapturedEvent {
    uint64_t sequence = 0;
    uint32_t type = 0;
    uint32_t domain = 0;
    uint32_t mount_state = 0;
    uint32_t progress_percent = 0;
    std::string mount_id;
    std::string detail;
};

void on_sdk_event(const fastfs_ctrl_event *ev, void *user_data) {
    if (!ev || !user_data) return;
    auto *vec = static_cast<std::vector<CapturedEvent> *>(user_data);
    CapturedEvent ce;
    ce.sequence = ev->sequence;
    ce.type = ev->type;
    ce.domain = ev->domain;
    ce.mount_state = ev->mount_state;
    ce.progress_percent = ev->progress_percent;
    if (ev->mount_id_hex) ce.mount_id = ev->mount_id_hex;
    if (ev->detail_json) ce.detail = ev->detail_json;
    vec->push_back(std::move(ce));
}

} // namespace

int main() {
    TestStats st;
    const std::wstring bdir = exe_dir();
    const std::wstring plugins_w = bdir + L"\\plugins";
    const std::wstring fastfsctl_exe = bdir + L"\\fastfsctl.exe";
    const std::wstring sdk_dll = bdir + L"\\plyfs-control-sdk.dll";

    const std::wstring work_root = bdir + L"\\test-work";
    CreateDirectoryW(work_root.c_str(), nullptr);
    const std::wstring wdir = work_root + L"\\fa15_14_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(wdir.c_str(), nullptr);

    const std::wstring sample_dir = wdir + L"\\sample_lower";
    const std::wstring git_dir = wdir + L"\\sample_git_repo";
    const std::wstring fastgit_dir = wdir + L"\\marked_fastgit";
    const std::wstring custom_cache = wdir + L"\\custom_cache";
    CreateDirectoryW(sample_dir.c_str(), nullptr);
    CreateDirectoryW(git_dir.c_str(), nullptr);
    CreateDirectoryW((git_dir + L"\\.git").c_str(), nullptr);
    CreateDirectoryW((git_dir + L"\\.git\\objects").c_str(), nullptr);
    write_file_bytes(git_dir + L"\\.git\\HEAD", {'r','e','f',':',' ','r','e','f','s','\n'});
    CreateDirectoryW(fastgit_dir.c_str(), nullptr);
    CreateDirectoryW((fastgit_dir + L"\\.fastgit").c_str(), nullptr);
    CreateDirectoryW(custom_cache.c_str(), nullptr);

    // 1. 纯 C11 编译检验与 DLL 动态导出校验
    st.check("1A 纯 C11 编译单元验证 fastfs_control_sdk.h 通过", fa15_14_c11_header_smoke() == 1);
    {
        HMODULE mod = LoadLibraryW(sdk_dll.c_str());
        st.check("1B 动态加载 plyfs-control-sdk.dll 成功", mod != nullptr);
        if (mod) {
            using PFN_abi = uint32_t (*)();
            auto fn_abi = reinterpret_cast<PFN_abi>(GetProcAddress(mod, "fastfs_ctrl_abi_version"));
            const bool syms =
                fn_abi != nullptr && fn_abi() == FASTFS_CONTROL_SDK_ABI_VERSION &&
                GetProcAddress(mod, "fastfs_ctrl_client_create") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_client_destroy") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_string_free") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_list_backends") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_inspect") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_mount") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_open_default") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_unmount") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_list_mounts") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_status") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_stats") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_subscribe_events") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_unsubscribe_events") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_get_domain_contract") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_fastgit_workspace_status") != nullptr &&
                GetProcAddress(mod, "fastfs_ctrl_get_system_directories") != nullptr;
            st.check("1B fastfs-control-sdk.dll 导出全部 17 个 C ABI 符号", syms);
            FreeLibrary(mod);
        }
    }

    // 校验错误 ABI 版本 / 大小被拒绝
    {
        fastfs_ctrl_client_config bad_cfg{};
        bad_cfg.struct_size = 4u;
        bad_cfg.abi_version = 99u;
        st.check("1C struct_size/abi_version 非法配置被拒绝",
                 fastfs_ctrl_client_create(&bad_cfg) == nullptr);
    }

    const std::string plugins_u8 = wide_to_utf8(plugins_w);
    const std::string sample_dir_u8 = wide_to_utf8(sample_dir);
    const std::string git_dir_u8 = wide_to_utf8(git_dir);
    const std::string fastgit_dir_u8 = wide_to_utf8(fastgit_dir);

    fastfs_ctrl_client_config cfg;
    fastfs_ctrl_client_config_init(&cfg);
    cfg.transport = FASTFS_CTRL_TRANSPORT_LOCAL_DIRECT;
    cfg.plugins_dir_utf8 = plugins_u8.c_str();
    fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
    st.check("2A 创建 LOCAL_DIRECT 客户端成功", client != nullptr);
    if (!client) return 1;

    // 2. list_backends & inspect 与 fastfsctl --json 一致性
    {
        char *sdk_backends = nullptr;
        const auto bst = fastfs_ctrl_list_backends(client, &sdk_backends);
        CliOut cli_backends;
        st.check("2B fastfs_ctrl_list_backends 返回 OK",
                 bst == FASTFS_CTRL_OK && sdk_backends != nullptr);
        st.check("2B SDK list_backends 与 fastfsctl backends --json 字节一致",
                 run_cli(fastfsctl_exe, L"backends --plugins-dir \"" + plugins_w + L"\" --json", &cli_backends) &&
                 cli_backends.exit_code == 0 &&
                 sdk_backends && trim_right(cli_backends.stdout_text) == std::string(sdk_backends));
#ifdef UNIONFS_PACKAGE_MIT_ONLY
        st.check("2C MIT-only 包型下 SDK list_backends 过滤 GPL dwarfs",
                 sdk_backends && std::strstr(sdk_backends, "\"name\":\"dwarfs\"") == nullptr);
#else
        st.check("2C Full 包型下 SDK list_backends 含 dwarfs 与 wim",
                 sdk_backends &&
                 std::strstr(sdk_backends, "\"name\":\"dwarfs\"") != nullptr &&
                 std::strstr(sdk_backends, "\"name\":\"wim\"") != nullptr);
#endif
        fastfs_ctrl_string_free(sdk_backends);

        char *sdk_inspect = nullptr;
        fastfs_ctrl_inspect_options iopts;
        fastfs_ctrl_inspect_options_init(&iopts);
        const auto ist = fastfs_ctrl_inspect(client, sample_dir_u8.c_str(), &iopts, &sdk_inspect);
        CliOut cli_inspect;
        st.check("2D SDK inspect 目录与 fastfsctl inspect --json 字节一致",
                 ist == FASTFS_CTRL_OK && sdk_inspect != nullptr &&
                 run_cli(fastfsctl_exe, L"inspect \"" + sample_dir + L"\" --plugins-dir \"" + plugins_w + L"\" --json", &cli_inspect) &&
                 cli_inspect.exit_code == 0 &&
                 trim_right(cli_inspect.stdout_text) == std::string(sdk_inspect));
        fastfs_ctrl_string_free(sdk_inspect);

        char *http_denied = nullptr;
        const auto hst = fastfs_ctrl_inspect(client, "http://127.0.0.1:9/denied.wim", &iopts, &http_denied);
        st.check("2E 未授权 HTTP inspect 返回 POLICY_REJECTED",
                 hst == FASTFS_CTRL_ERR_POLICY_REJECTED && http_denied != nullptr &&
                 std::strstr(http_denied, "\"ok\":false") != nullptr);
        fastfs_ctrl_string_free(http_denied);
    }

    // 3. LOCAL_DIRECT 生命周期 + 实时事件订阅
    {
        std::vector<CapturedEvent> events;
        uint64_t sub_id = 0;
        st.check("3A 订阅控制事件成功",
                 fastfs_ctrl_subscribe_events(client, on_sdk_event, &events, &sub_id) == FASTFS_CTRL_OK &&
                 sub_id != 0);

        char *open_json = nullptr;
        st.check("3B open_default 只读目录成功",
                 fastfs_ctrl_open_default(client, sample_dir_u8.c_str(),
                                          FASTFS_CTRL_MOUNT_FLAG_READONLY, &open_json) == FASTFS_CTRL_OK &&
                 open_json != nullptr &&
                 std::strstr(open_json, "\"mount_state\":\"ready\"") != nullptr);

        // 提取 mount_id (32 hex)
        std::string mount_id;
        if (open_json) {
            const char *p = std::strstr(open_json, "\"mount_id\":\"");
            if (p) mount_id.assign(p + 12, 32);
        }
        fastfs_ctrl_string_free(open_json);
        st.check("3B 返回合法 32 位 mount_id", mount_id.size() == 32);

        bool saw_starting = false, saw_progress_100 = false, saw_ready = false, saw_list_changed = false;
        for (const auto &ev : events) {
            if (ev.type == FASTFS_CTRL_EVENT_MOUNT_STATE && ev.mount_state == FASTFS_CTRL_MOUNT_STATE_STARTING)
                saw_starting = true;
            if (ev.type == FASTFS_CTRL_EVENT_PROGRESS && ev.progress_percent == 100u)
                saw_progress_100 = true;
            if (ev.type == FASTFS_CTRL_EVENT_MOUNT_STATE && ev.mount_state == FASTFS_CTRL_MOUNT_STATE_READY)
                saw_ready = true;
            if (ev.type == FASTFS_CTRL_EVENT_MOUNT_LIST_CHANGED)
                saw_list_changed = true;
        }
        st.check("3C 实时事件依次覆盖 STARTING -> PROGRESS(100%) -> READY -> MOUNT_LIST_CHANGED",
                 saw_starting && saw_progress_100 && saw_ready && saw_list_changed);

        char *list_j = nullptr, *status_j = nullptr, *stats_j = nullptr;
        st.check("3D list_mounts / status / stats 均反映 READY 挂载",
                 fastfs_ctrl_list_mounts(client, &list_j) == FASTFS_CTRL_OK &&
                 fastfs_ctrl_status(client, mount_id.c_str(), nullptr, &status_j) == FASTFS_CTRL_OK &&
                 fastfs_ctrl_stats(client, mount_id.c_str(), &stats_j) == FASTFS_CTRL_OK &&
                 list_j && std::strstr(list_j, mount_id.c_str()) != nullptr &&
                 status_j && std::strstr(status_j, "\"mount_state\":\"ready\"") != nullptr &&
                 stats_j && std::strstr(stats_j, "\"direct_mounts_ready\":1") != nullptr);
        fastfs_ctrl_string_free(list_j);
        fastfs_ctrl_string_free(status_j);
        fastfs_ctrl_string_free(stats_j);

        events.clear();
        char *unmount_j = nullptr;
        st.check("3E unmount 成功并派发 DRAINING -> STOPPED",
                 fastfs_ctrl_unmount(client, mount_id.c_str(), nullptr, &unmount_j) == FASTFS_CTRL_OK &&
                 unmount_j && std::strstr(unmount_j, "\"mount_state\":\"stopped\"") != nullptr);
        fastfs_ctrl_string_free(unmount_j);

        bool saw_draining = false, saw_stopped = false;
        for (const auto &ev : events) {
            if (ev.type == FASTFS_CTRL_EVENT_MOUNT_STATE && ev.mount_state == FASTFS_CTRL_MOUNT_STATE_DRAINING)
                saw_draining = true;
            if (ev.type == FASTFS_CTRL_EVENT_MOUNT_STATE && ev.mount_state == FASTFS_CTRL_MOUNT_STATE_STOPPED)
                saw_stopped = true;
        }
        st.check("3E unmount 事件含 DRAINING 与 STOPPED", saw_draining && saw_stopped);

        st.check("3F 取消订阅后不再生效",
                 fastfs_ctrl_unsubscribe_events(client, sub_id) == FASTFS_CTRL_OK &&
                 fastfs_ctrl_unsubscribe_events(client, sub_id) == FASTFS_CTRL_ERR_NOT_FOUND);
        events.clear();
        char *second_mount = nullptr;
        fastfs_ctrl_open_default(client, sample_dir_u8.c_str(), FASTFS_CTRL_MOUNT_FLAG_READONLY, &second_mount);
        fastfs_ctrl_string_free(second_mount);
        st.check("3F 退订后事件队列无新记录", events.empty());
    }

    // 4. FastGit 「一核两域」架构边界验证
    {
        char *contract_j = nullptr;
        st.check("4A get_domain_contract 包含一核两域及共享数据面组件",
                 fastfs_ctrl_get_domain_contract(client, &contract_j) == FASTFS_CTRL_OK &&
                 contract_j &&
                 std::strstr(contract_j, "fastfs_fastgit_one_core_two_domains") != nullptr &&
                 std::strstr(contract_j, "git-backend.dll") != nullptr &&
                 std::strstr(contract_j, "ViewMutationSource") != nullptr);
        fastfs_ctrl_string_free(contract_j);

        std::vector<CapturedEvent> b_events;
        uint64_t sub_b = 0;
        fastfs_ctrl_subscribe_events(client, on_sdk_event, &b_events, &sub_b);

        fastfs_ctrl_mount_request fg_req;
        fastfs_ctrl_mount_request_init(&fg_req);
        fg_req.domain = FASTFS_CTRL_DOMAIN_FASTGIT;
        fg_req.source_utf8 = sample_dir_u8.c_str();
        char *deny1 = nullptr, *deny2 = nullptr, *deny3 = nullptr;
        st.check("4B Mount API 传入 FASTGIT 域被 ERR_DOMAIN_BOUNDARY 拦截",
                 fastfs_ctrl_mount(client, &fg_req, &deny1) == FASTFS_CTRL_ERR_DOMAIN_BOUNDARY &&
                 deny1 && std::strstr(deny1, "domain_boundary_violation") != nullptr);

        fg_req.domain = FASTFS_CTRL_DOMAIN_MOUNT;
        fg_req.flags = FASTFS_CTRL_MOUNT_FLAG_READONLY | FASTFS_CTRL_MOUNT_FLAG_FASTGIT_WORKSPACE;
        st.check("4C 携带 FASTGIT_WORKSPACE 标志被拦截",
                 fastfs_ctrl_mount(client, &fg_req, &deny2) == FASTFS_CTRL_ERR_DOMAIN_BOUNDARY);

        st.check("4D 带 .fastgit 受控目录禁止被普通 Mount Domain 挂载",
                 fastfs_ctrl_open_default(client, fastgit_dir_u8.c_str(),
                                          FASTFS_CTRL_MOUNT_FLAG_READONLY, &deny3) == FASTFS_CTRL_ERR_DOMAIN_BOUNDARY);
        bool saw_deny_ev = false;
        for (const auto &e : b_events) {
            if (e.type == FASTFS_CTRL_EVENT_DOMAIN_BOUNDARY_DENIED) saw_deny_ev = true;
        }
        st.check("4E 越界挂载触发 DOMAIN_BOUNDARY_DENIED 事件", saw_deny_ev);

        fastfs_ctrl_unsubscribe_events(client, sub_b);
        fastfs_ctrl_string_free(deny1);
        fastfs_ctrl_string_free(deny2);
        fastfs_ctrl_string_free(deny3);

        char *fg_stat = nullptr;
        st.check("4F fastgit_workspace_status 只读观测识别 git 仓库与 FastGit 监督入口",
                 fastfs_ctrl_fastgit_workspace_status(client, git_dir_u8.c_str(), &fg_stat) == FASTFS_CTRL_OK &&
                 fg_stat &&
                 std::strstr(fg_stat, "\"is_git_repo\":true") != nullptr &&
                 std::strstr(fg_stat, "\"mount_domain_allowed\":false") != nullptr &&
                 std::strstr(fg_stat, "dwarfs-union gitfs") != nullptr);
        fastfs_ctrl_string_free(fg_stat);
    }

    // 5. 多传输层边界：LINUX_UDS 返回 UNSUPPORTED，WINDOWS_MANAGER_PIPE 隔离 fail-closed
    {
        fastfs_ctrl_client_config uds_cfg;
        fastfs_ctrl_client_config_init(&uds_cfg);
        uds_cfg.transport = FASTFS_CTRL_TRANSPORT_LINUX_UDS;
        auto *uds_c = fastfs_ctrl_client_create(&uds_cfg);
        char *uds_j = nullptr;
        st.check("5A LINUX_UDS 在 Windows 上明确返回 ERR_UNSUPPORTED",
                 uds_c && fastfs_ctrl_list_mounts(uds_c, &uds_j) == FASTFS_CTRL_ERR_UNSUPPORTED &&
                 uds_j && std::strstr(uds_j, "linux_uds_unavailable_on_windows") != nullptr);
        fastfs_ctrl_string_free(uds_j);
        fastfs_ctrl_client_destroy(uds_c);

        fastfs_ctrl_client_config pipe_cfg;
        fastfs_ctrl_client_config_init(&pipe_cfg);
        pipe_cfg.transport = FASTFS_CTRL_TRANSPORT_WINDOWS_MANAGER_PIPE;
        pipe_cfg.manager_namespace_suffix_utf8 = "fa15_14_nonexistent_ns";
        pipe_cfg.timeout_ms = 500u;
        auto *pipe_c = fastfs_ctrl_client_create(&pipe_cfg);
        char *pipe_j = nullptr;
        st.check("5B WINDOWS_MANAGER_PIPE 对不存在的隔离 namespace 走 fail-closed 拒绝",
                 pipe_c &&
                 fastfs_ctrl_status(pipe_c, "11111111111111111111111111111111", nullptr, &pipe_j) ==
                     FASTFS_CTRL_ERR_BACKEND_REJECTED);
        fastfs_ctrl_string_free(pipe_j);
        fastfs_ctrl_client_destroy(pipe_c);
    }

    // 6. 统一系统目录契约与 fastfsctl CLI stats / system-dirs 校验
    {
        wchar_t prev_cache[32768]{};
        const DWORD prev_len = GetEnvironmentVariableW(L"UNIONFS_CACHE_DIR", prev_cache, 32768);
        SetEnvironmentVariableW(L"UNIONFS_CACHE_DIR", custom_cache.c_str());

        char *sys_j = nullptr;
        st.check("6A get_system_directories 返回自定义 cache_root 与三大固定系统路径",
                 fastfs_ctrl_get_system_directories(client, &sys_j) == FASTFS_CTRL_OK &&
                 sys_j &&
                 std::strstr(sys_j, "custom_cache") != nullptr &&
                 std::strstr(sys_j, "Program Files\\\\FastFS") != nullptr &&
                 std::strstr(sys_j, "ProgramData\\\\FastFS") != nullptr &&
                 std::strstr(sys_j, "ProgramData\\\\FastGit") != nullptr);
        fastfs_ctrl_string_free(sys_j);

        CliOut cli_stats, cli_sysdirs;
        st.check("6B fastfsctl stats --json 返回 0 与合法统计字段",
                 run_cli(fastfsctl_exe, L"stats --plugins-dir \"" + plugins_w + L"\" --json", &cli_stats) &&
                 cli_stats.exit_code == 0 &&
                 cli_stats.stdout_text.find("\"io_counters_schema_version\":1") != std::string::npos);
        st.check("6C fastfsctl system-dirs --json 返回 0 与目录+域契约",
                 run_cli(fastfsctl_exe, L"system-dirs --plugins-dir \"" + plugins_w + L"\" --json", &cli_sysdirs) &&
                 cli_sysdirs.exit_code == 0 &&
                 cli_sysdirs.stdout_text.find("\"command\":\"system-dirs\"") != std::string::npos &&
                 cli_sysdirs.stdout_text.find("fastfs_fastgit_one_core_two_domains") != std::string::npos);

        if (prev_len > 0 && prev_len < 32768) {
            SetEnvironmentVariableW(L"UNIONFS_CACHE_DIR", prev_cache);
        } else {
            SetEnvironmentVariableW(L"UNIONFS_CACHE_DIR", nullptr);
        }
    }

    fastfs_ctrl_client_destroy(client);
    remove_tree(wdir);

    std::printf("test_fa15_14_control_sdk: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
