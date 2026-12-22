/**
 * @file cowgit_git.cpp
 */

#include "cowgit_git.h"
#include "cowgit_diff.h"

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_set>

#ifndef _WIN32
#include <csignal>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include <cwchar>
#include <windows.h>
#include <thread>
#endif

namespace cowgit {

namespace {

std::string trim_ws(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return s.substr(i);
}

bool is_git_program(const std::string &prog) {
    if (prog.empty()) return false;
    std::string b = fs::path(prog).filename().string();
    for (char &c : b) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return b == "git" || b == "git.exe" || b == "git.cmd";
}

bool copy_dir_recursive_small(const fs::path &src, const fs::path &dst, std::string *err_out) {
    std::error_code ec;
    if (!fs::exists(src, ec)) return true;
    fs::create_directories(dst, ec);
    if (ec) {
        if (err_out) *err_out = "mkdir failed: " + dst.string() + ": " + ec.message();
        return false;
    }
    for (const auto &it : fs::recursive_directory_iterator(src, ec)) {
        if (ec) {
            if (err_out) *err_out = "walk failed: " + ec.message();
            return false;
        }
        // Use lexically_relative (NOT fs::relative) so symlinks are never dereferenced to their target path!
        const fs::path rel = it.path().lexically_relative(src);
        if (rel.empty()) continue;
        const fs::path target = dst / rel;
        if (it.is_directory(ec)) {
            fs::create_directories(target, ec);
        } else if (it.is_regular_file(ec)) {
            fs::create_directories(target.parent_path(), ec);
            fs::copy_file(it.path(), target, fs::copy_options::overwrite_existing, ec);
            if (ec) {
                if (err_out) *err_out = "copy failed (" + it.path().string() + "): " + ec.message();
                return false;
            }
        }
    }
    return true;
}

} // namespace

#ifndef _WIN32

namespace {

ProcessResult run_process_posix(const std::vector<std::string> &argv,
                                const fs::path &cwd,
                                const std::string *input,
                                int timeout_ms) {
    ProcessResult res;
    if (argv.empty()) return res;

    static std::once_flag sigpipe_once;
    std::call_once(sigpipe_once, []() { ::signal(SIGPIPE, SIG_IGN); });

    int in_pipe[2]{-1, -1};
    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (input != nullptr && ::pipe(in_pipe) != 0) return res;
    if (::pipe(out_pipe) != 0) {
        if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
        return res;
    }
    if (::pipe(err_pipe) != 0) {
        if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return res;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        return res;
    }
    if (pid == 0) {
        (void)::setpgid(0, 0);
        if (in_pipe[0] >= 0) {
            ::dup2(in_pipe[0], STDIN_FILENO);
            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
        }
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        if (!cwd.empty()) {
            if (::chdir(cwd.c_str()) != 0) _exit(127);
        }
        if (is_git_program(argv[0]) && !(argv.size() >= 2 && argv[1] == "--cowgit-cli")) {
            ::setenv("COWGIT_SHIM_BYPASS", "1", 1);
        }
        std::vector<char *> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto &a : argv) cargv.push_back(const_cast<char *>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        _exit(127);
    }

    if (in_pipe[0] >= 0) ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);

    int stdin_fd = -1;
    std::size_t in_off = 0;
    bool input_failed = false;
    if (input != nullptr) {
        if (input->empty()) {
            ::close(in_pipe[1]);
        } else {
            const int fl = ::fcntl(in_pipe[1], F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(in_pipe[1], F_SETFL, fl | O_NONBLOCK);
            stdin_fd = in_pipe[1];
        }
    }

    // Pump stdin + drain stdout/stderr concurrently via poll() to avoid deadlocks on large I/O
    struct pollfd pfds[3];
    pfds[0] = {out_pipe[0], POLLIN, 0};
    pfds[1] = {err_pipe[0], POLLIN, 0};
    pfds[2] = {stdin_fd, POLLOUT, 0};
    int open_cnt = 2 + (stdin_fd >= 0 ? 1 : 0);
    const auto deadline = (timeout_ms > 0)
        ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms))
        : std::chrono::steady_clock::time_point{};
    char buf[4096];
    while (open_cnt > 0) {
        int poll_ms = -1;
        if (timeout_ms > 0) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) {
                res.timed_out = true;
                ::kill(-pid, SIGKILL);
                ::kill(pid, SIGKILL);
                break;
            }
            poll_ms = static_cast<int>(std::min<long long>(rem, 1000));
        }
        const int prc = ::poll(pfds, 3, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            if (timeout_ms > 0 && std::chrono::steady_clock::now() >= deadline) {
                res.timed_out = true;
                ::kill(-pid, SIGKILL);
                ::kill(pid, SIGKILL);
                break;
            }
            continue;
        }
        for (int i = 0; i < 2; ++i) {
            if (pfds[i].fd < 0) continue;
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                const ssize_t n = ::read(pfds[i].fd, buf, sizeof(buf));
                if (n > 0) {
                    if (i == 0) res.stdout_str.append(buf, static_cast<std::size_t>(n));
                    else res.stderr_str.append(buf, static_cast<std::size_t>(n));
                } else {
                    ::close(pfds[i].fd);
                    pfds[i].fd = -1;
                    --open_cnt;
                }
            }
        }
        if (pfds[2].fd >= 0 && (pfds[2].revents & (POLLOUT | POLLERR | POLLHUP))) {
            const ssize_t n = ::write(pfds[2].fd, input->data() + in_off, input->size() - in_off);
            if (n > 0) {
                in_off += static_cast<std::size_t>(n);
                if (in_off >= input->size()) {
                    ::close(pfds[2].fd);
                    pfds[2].fd = -1;
                    --open_cnt;
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                // Retry on next poll
            } else {
                input_failed = true;
                ::close(pfds[2].fd);
                pfds[2].fd = -1;
                --open_cnt;
            }
        }
    }
    if (pfds[0].fd >= 0) ::close(pfds[0].fd);
    if (pfds[1].fd >= 0) ::close(pfds[1].fd);
    if (pfds[2].fd >= 0) ::close(pfds[2].fd);

    int status = 0;
    if (res.timed_out) {
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        res.exit_code = 124;
        if (!res.stderr_str.empty() && res.stderr_str.back() != '\n') res.stderr_str += '\n';
        res.stderr_str += "process timed out after " + std::to_string(timeout_ms) + " ms";
        return res;
    }
    if (timeout_ms > 0) {
        for (;;) {
            const pid_t wr = ::waitpid(pid, &status, WNOHANG);
            if (wr == pid) break;
            if (wr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                res.timed_out = true;
                ::kill(-pid, SIGKILL);
                ::kill(pid, SIGKILL);
                while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                res.exit_code = 124;
                if (!res.stderr_str.empty() && res.stderr_str.back() != '\n') res.stderr_str += '\n';
                res.stderr_str += "process timed out after " + std::to_string(timeout_ms) + " ms";
                return res;
            }
            ::usleep(10000);
        }
    } else {
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
    }
    if (input_failed && res.exit_code == 0) {
        res.exit_code = -1;
    }
    return res;
}

} // namespace

ProcessResult run_process(const std::vector<std::string> &argv, const fs::path &cwd, int timeout_ms) {
    return run_process_posix(argv, cwd, nullptr, timeout_ms);
}

ProcessResult run_process_with_input(const std::vector<std::string> &argv, const std::string &input, int timeout_ms) {
    return run_process_posix(argv, {}, &input, timeout_ms);
}

int run_interactive_process(const std::vector<std::string> &argv, const fs::path &cwd) {
    if (argv.empty()) return 2;
    const pid_t pid = ::fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        if (!cwd.empty()) {
            if (::chdir(cwd.c_str()) != 0) _exit(127);
        }
        std::vector<char *> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto &a : argv) cargv.push_back(const_cast<char *>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        std::fprintf(stderr, "cowgit: failed to exec '%s': %s\n",
                     cargv[0], std::strerror(errno));
        _exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

#else

namespace {

std::wstring utf8_to_wide_git(const std::string &s) {
    if (s.empty()) return {};
    int need = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], need);
    return out;
}

std::wstring quote_win_arg_git(const std::wstring &arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return arg;
    }
    std::wstring out = L"\"";
    for (size_t i = 0; i < arg.size(); ++i) {
        size_t bs = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++bs;
            ++i;
        }
        if (i == arg.size()) {
            out.append(bs * 2, L'\\');
            break;
        }
        if (arg[i] == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(bs, L'\\');
            out.push_back(arg[i]);
        }
    }
    out.push_back(L'"');
    return out;
}

std::wstring build_cmdline_w(const std::vector<std::string> &argv) {
    std::wstring cmd;
    for (size_t i = 0; i < argv.size(); ++i) {
        if (i > 0) cmd.push_back(L' ');
        cmd += quote_win_arg_git(utf8_to_wide_git(argv[i]));
    }
    return cmd;
}

std::wstring normalize_win_cwd(const fs::path &cwd) {
    if (cwd.empty()) return {};
    std::wstring w = cwd.wstring();
    for (wchar_t &c : w) {
        if (c == L'/') c = L'\\';
    }
    return w;
}

void drain_pipe_to_string(HANDLE hPipe, std::string *out) {
    char buf[4096];
    DWORD nread = 0;
    while (ReadFile(hPipe, buf, sizeof(buf), &nread, nullptr) && nread > 0) {
        out->append(buf, nread);
    }
}

std::vector<wchar_t> build_env_with_shim_bypass_w() {
    std::vector<wchar_t> block;
    LPWCH raw = GetEnvironmentStringsW();
    if (!raw) {
        const wchar_t entry[] = L"COWGIT_SHIM_BYPASS=1";
        block.insert(block.end(), entry, entry + (sizeof(entry) / sizeof(wchar_t)));
        block.push_back(L'\0');
        return block;
    }
    const wchar_t *p = raw;
    while (*p) {
        const std::size_t len = std::wcslen(p);
        std::wstring item(p, len);
        const std::size_t eq = item.find(L'=');
        std::wstring key = (eq == std::wstring::npos) ? item : item.substr(0, eq);
        for (wchar_t &c : key) {
            if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        }
        if (key != L"cowgit_shim_bypass") {
            block.insert(block.end(), item.begin(), item.end());
            block.push_back(L'\0');
        }
        p += len + 1;
    }
    FreeEnvironmentStringsW(raw);
    const wchar_t entry[] = L"COWGIT_SHIM_BYPASS=1";
    block.insert(block.end(), entry, entry + (sizeof(entry) / sizeof(wchar_t)));
    block.push_back(L'\0');
    return block;
}

} // namespace

static ProcessResult run_process_win(const std::vector<std::string> &argv,
                                     const fs::path &cwd, const std::string *input,
                                     int timeout_ms) {
    ProcessResult res;
    if (argv.empty()) return res;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_read = nullptr, out_write = nullptr;
    HANDLE err_read = nullptr, err_write = nullptr;
    if (!CreatePipe(&out_read, &out_write, &sa, 0)) {
        res.stderr_str = "CreatePipe(stdout) failed";
        return res;
    }
    if (!CreatePipe(&err_read, &err_write, &sa, 0)) {
        CloseHandle(out_read);
        CloseHandle(out_write);
        res.stderr_str = "CreatePipe(stderr) failed";
        return res;
    }
    SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0);

    HANDLE child_in = INVALID_HANDLE_VALUE;
    HANDLE input_writer = nullptr;
    if (input) {
        if (!CreatePipe(&child_in, &input_writer, &sa, 0) ||
            !SetHandleInformation(input_writer, HANDLE_FLAG_INHERIT, 0)) {
            if (input_writer) CloseHandle(input_writer);
            if (child_in != INVALID_HANDLE_VALUE) CloseHandle(child_in);
            CloseHandle(out_read);
            CloseHandle(out_write);
            CloseHandle(err_read);
            CloseHandle(err_write);
            res.stderr_str = "CreatePipe(stdin) failed";
            return res;
        }
    } else {
        child_in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = (child_in != INVALID_HANDLE_VALUE) ? child_in : GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = out_write;
    si.hStdError = err_write;

    std::wstring cmdline = build_cmdline_w(argv);
    std::wstring wcwd = normalize_win_cwd(cwd);
    const bool bypass_shim = is_git_program(argv[0]) && !(argv.size() >= 2 && argv[1] == "--cowgit-cli");
    std::vector<wchar_t> env_block;
    DWORD flags = CREATE_NO_WINDOW;
    if (bypass_shim) {
        env_block = build_env_with_shim_bypass_w();
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        nullptr,
        cmdline.empty() ? nullptr : &cmdline[0],
        nullptr,
        nullptr,
        TRUE,
        flags,
        env_block.empty() ? nullptr : env_block.data(),
        wcwd.empty() ? nullptr : wcwd.c_str(),
        &si,
        &pi);

    const DWORD create_error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(out_write);
    CloseHandle(err_write);
    if (child_in != INVALID_HANDLE_VALUE) CloseHandle(child_in);

    if (!ok) {
        if (input_writer) CloseHandle(input_writer);
        CloseHandle(out_read);
        CloseHandle(err_read);
        res.exit_code = 127;
        res.stderr_str = "CreateProcessW failed (gle=" + std::to_string(create_error) + ")";
        return res;
    }

    HANDLE hJob = nullptr;
    if (timeout_ms > 0) {
        hJob = CreateJobObjectW(nullptr, nullptr);
        if (hJob) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)) ||
                !AssignProcessToJobObject(hJob, pi.hProcess)) {
                CloseHandle(hJob);
                hJob = nullptr;
            }
        }
    }

    std::thread t_out(drain_pipe_to_string, out_read, &res.stdout_str);
    std::thread t_err(drain_pipe_to_string, err_read, &res.stderr_str);
    bool sent = true;
    if (input_writer) {
        DWORD written = 0;
        sent = input->size() <= MAXDWORD &&
               WriteFile(input_writer, input->data(), static_cast<DWORD>(input->size()), &written, nullptr) &&
               written == input->size();
        CloseHandle(input_writer);
    }

    const DWORD wait_ms = (timeout_ms > 0) ? static_cast<DWORD>(timeout_ms) : INFINITE;
    const DWORD wr = WaitForSingleObject(pi.hProcess, wait_ms);
    if (wr == WAIT_TIMEOUT) {
        res.timed_out = true;
        if (hJob) {
            TerminateJobObject(hJob, 124);
        } else {
            TerminateProcess(pi.hProcess, 124);
        }
        WaitForSingleObject(pi.hProcess, 3000);
        res.exit_code = 124;
    } else {
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        res.exit_code = static_cast<int>(code);
    }

    t_out.join();
    t_err.join();
    if (res.timed_out) {
        if (!res.stderr_str.empty() && res.stderr_str.back() != '\n') res.stderr_str += '\n';
        res.stderr_str += "process timed out after " + std::to_string(timeout_ms) + " ms";
    }
    if (!sent && !res.timed_out) res.exit_code = -1;
    if (hJob) CloseHandle(hJob);
    CloseHandle(out_read);
    CloseHandle(err_read);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return res;
}

ProcessResult run_process(const std::vector<std::string> &argv, const fs::path &cwd, int timeout_ms) {
    return run_process_win(argv, cwd, nullptr, timeout_ms);
}

ProcessResult run_process_with_input(const std::vector<std::string> &argv, const std::string &input, int timeout_ms) {
    return run_process_win(argv, {}, &input, timeout_ms);
}

int run_interactive_process(const std::vector<std::string> &argv, const fs::path &cwd) {
    if (argv.empty()) return 2;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    std::wstring cmdline = build_cmdline_w(argv);
    std::wstring wcwd = normalize_win_cwd(cwd);
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        nullptr,
        cmdline.empty() ? nullptr : &cmdline[0],
        nullptr,
        nullptr,
        TRUE,
        0,
        nullptr,
        wcwd.empty() ? nullptr : wcwd.c_str(),
        &si,
        &pi);
    if (!ok) {
        const DWORD gle = GetLastError();
        std::fprintf(stderr, "cowgit: failed to exec '%s' (gle=%lu)\n",
                     argv[0].c_str(), static_cast<unsigned long>(gle));
        return 127;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

#endif

bool detect_base_repo(const fs::path &path,
                      const std::string &explicit_store_dir,
                      BaseRepoInfo *out,
                      std::string *err_out) {
    if (!out) return false;
    const fs::path abs_in = normalize_abs_path(path);
    std::error_code ec;
    if (!fs::exists(abs_in, ec)) {
        if (err_out) *err_out = "path does not exist: " + abs_in.string();
        return false;
    }

    // 1. Check if `abs_in` is a registered managed `.cowgit` repo (even when unmounted)
    const fs::path cg_root = resolve_cowgit_root(abs_in, explicit_store_dir);
    StoreEntry reg_entry;
    if (find_registry_entry(cg_root, to_generic_string(abs_in), &reg_entry) &&
        reg_entry.kind == EntryKind::Repo) {
        BaseRepoInfo info;
        info.kind = BaseRepoKind::ManagedCowgit;
        info.repo_root = normalize_abs_path(reg_entry.mount_point_abs);
        info.git_dir = normalize_abs_path(reg_entry.git_dir_abs);
        info.common_git_dir = info.git_dir;
        info.objects_dir = info.git_dir / "objects";
        if (fs::is_directory(info.git_dir / "lfs", ec)) info.lfs_dir = info.git_dir / "lfs";
        info.cowgit_root = cg_root;
        info.managed_entry = reg_entry;
        auto hr = run_process({"git", "--git-dir", info.git_dir.string(), "rev-parse", "HEAD"});
        if (hr.exit_code == 0) info.head_commit = trim_ws(hr.stdout_str);
        auto br = run_process({"git", "--git-dir", info.git_dir.string(), "symbolic-ref", "--short", "HEAD"});
        if (br.exit_code == 0) info.head_branch = trim_ws(br.stdout_str);
        *out = std::move(info);
        return true;
    }

    // 2. Ask native git for repository root, git-dir, and git-common-dir
    auto r = run_process({"git", "rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"}, abs_in);
    if (r.exit_code != 0) {
        if (err_out) {
            *err_out = "not a git repository: " + abs_in.string() +
                       (r.stderr_str.empty() ? "" : (" (" + trim_ws(r.stderr_str) + ")"));
        }
        return false;
    }
    std::istringstream iss(r.stdout_str);
    std::string top, gd, cgd;
    if (!std::getline(iss, top) || !std::getline(iss, gd) || !std::getline(iss, cgd)) {
        if (err_out) *err_out = "unexpected git rev-parse output";
        return false;
    }
    top = trim_ws(top);
    gd = trim_ws(gd);
    cgd = trim_ws(cgd);

    BaseRepoInfo info;
    info.kind = BaseRepoKind::NativeGit;
    info.repo_root = normalize_abs_path(top);
    auto resolve_git_rel_or_abs = [&](const std::string &raw_p) -> fs::path {
#ifdef _WIN32
        // MSYS2/Cygwin git outputs `/d/...` or `/cygdrive/d/...` which std::filesystem treats as relative on Win32.
        if ((raw_p.size() >= 11 && raw_p.compare(0, 10, "/cygdrive/") == 0 &&
             std::isalpha(static_cast<unsigned char>(raw_p[10])) &&
             (raw_p.size() == 11 || raw_p[11] == '/')) ||
            (raw_p.size() >= 2 && raw_p[0] == '/' &&
             std::isalpha(static_cast<unsigned char>(raw_p[1])) &&
             (raw_p.size() == 2 || raw_p[2] == '/'))) {
            return normalize_abs_path(fs::path(raw_p));
        }
#endif
        fs::path fp(raw_p);
        if (fp.is_relative()) fp = info.repo_root / fp;
        return normalize_abs_path(fp);
    };
    info.git_dir = resolve_git_rel_or_abs(gd);
    info.common_git_dir = resolve_git_rel_or_abs(cgd);
    info.objects_dir = info.common_git_dir / "objects";
    if (fs::is_directory(info.common_git_dir / "lfs", ec)) {
        info.lfs_dir = info.common_git_dir / "lfs";
    }
    info.cowgit_root = resolve_cowgit_root(info.repo_root, explicit_store_dir);

    auto hr = run_process({"git", "rev-parse", "HEAD"}, info.repo_root);
    if (hr.exit_code == 0) info.head_commit = trim_ws(hr.stdout_str);
    auto br = run_process({"git", "symbolic-ref", "--short", "HEAD"}, info.repo_root);
    if (br.exit_code == 0) info.head_branch = trim_ws(br.stdout_str);

    *out = std::move(info);
    return true;
}

void ensure_cowgit_excluded(const BaseRepoInfo &base) {
    if (base.kind != BaseRepoKind::NativeGit ||
        base.common_git_dir.empty() ||
        base.repo_root.empty() ||
        base.cowgit_root.empty()) {
        return;
    }
    const fs::path cg_parent = normalize_abs_path(base.cowgit_root.parent_path());
    const fs::path repo_abs = normalize_abs_path(base.repo_root);
    if (cg_parent != repo_abs) {
        return;
    }

    const fs::path exclude_file = base.common_git_dir / "info" / "exclude";
    std::string content;
    read_text_file(exclude_file, &content);
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        const std::string t = trim_ws(line);
        if (t == ".cowgit" || t == ".cowgit/" || t == "/.cowgit" || t == "/.cowgit/") {
            return;
        }
    }
    if (!content.empty() && content.back() != '\n') {
        content.push_back('\n');
    }
    content += ".cowgit/\n";
    write_text_file_atomic(exclude_file, content, nullptr);
}

bool init_sandbox_git_dir(const BaseRepoInfo &base,
                          const fs::path &sandbox_git_dir,
                          const fs::path &cache_dir,
                          bool include_dirty,
                          std::string *err_out,
                          bool disable_symlinks) {
    std::error_code ec;
    // Git 3.0 / reftable: in reftable repos, `.git/refs/heads` is a regular stub file, not a dir.
    const bool has_reftable = fs::is_directory(base.common_git_dir / "reftable", ec);
    ec.clear();
    fs::create_directories(sandbox_git_dir / "objects" / "info", ec);
    fs::create_directories(sandbox_git_dir / "objects" / "pack", ec);
    if (has_reftable) {
        fs::create_directories(sandbox_git_dir / "refs", ec);
    } else {
        fs::create_directories(sandbox_git_dir / "refs" / "heads", ec);
        fs::create_directories(sandbox_git_dir / "refs" / "tags", ec);
    }
    fs::create_directories(sandbox_git_dir / "info", ec);
    if (ec) {
        if (err_out) *err_out = "failed creating sandbox .git dirs: " + ec.message();
        return false;
    }

    // 1. objects/info/alternates -> zero-copy read-only access to base GB-scale packfiles
    std::ostringstream alts;
    alts << to_generic_string(base.objects_dir) << "\n";
    if (!cache_dir.empty() && fs::is_directory(cache_dir, ec)) {
        // Only add cache_dir if it is a git objects dir; leave FGOC separate
        if (fs::is_directory(cache_dir / "pack", ec)) {
            alts << to_generic_string(cache_dir) << "\n";
        }
    }
    if (!write_text_file_atomic(sandbox_git_dir / "objects" / "info" / "alternates", alts.str(), err_out)) {
        return false;
    }

    // 2. Copy HEAD, refs/, packed-refs, and info/exclude (tiny metadata files only — never objects!)
    if (fs::is_regular_file(base.git_dir / "HEAD", ec)) {
        fs::copy_file(base.git_dir / "HEAD", sandbox_git_dir / "HEAD",
                      fs::copy_options::overwrite_existing, ec);
    } else if (!base.head_commit.empty()) {
        write_text_file_atomic(sandbox_git_dir / "HEAD", base.head_commit + "\n", err_out);
    } else {
        write_text_file_atomic(sandbox_git_dir / "HEAD", "ref: refs/heads/main\n", err_out);
    }

    if (!copy_dir_recursive_small(base.common_git_dir / "refs", sandbox_git_dir / "refs", err_out)) {
        return false;
    }
    if (fs::is_regular_file(base.common_git_dir / "packed-refs", ec)) {
        fs::copy_file(base.common_git_dir / "packed-refs", sandbox_git_dir / "packed-refs",
                      fs::copy_options::overwrite_existing, ec);
    }
    // Git 3.0 / reftable compatibility: copy reftable/ backend metadata
    if (has_reftable) {
        if (!copy_dir_recursive_small(base.common_git_dir / "reftable", sandbox_git_dir / "reftable", err_out)) {
            return false;
        }
    }
    if (fs::is_regular_file(base.common_git_dir / "info" / "exclude", ec)) {
        fs::copy_file(base.common_git_dir / "info" / "exclude", sandbox_git_dir / "info" / "exclude",
                      fs::copy_options::overwrite_existing, ec);
    }

    // 3. Copy index if preserving base dirty/staged state; otherwise index will be built from HEAD
    if (include_dirty && fs::is_regular_file(base.git_dir / "index", ec)) {
        fs::copy_file(base.git_dir / "index", sandbox_git_dir / "index",
                      fs::copy_options::overwrite_existing, ec);
    }

    // 4. Auto-detect Git 3.0 extensions (SHA-256 objectFormat, reftable refStorage)
    auto read_local_cfg = [&](const char *key) -> std::string {
        auto r = run_process({"git", "--git-dir", base.common_git_dir.string(), "config", "--local", "--get", key});
        return (r.exit_code == 0) ? trim_ws(r.stdout_str) : std::string{};
    };
    const std::string ext_obj_fmt = read_local_cfg("extensions.objectFormat");
    std::string ext_ref_storage = read_local_cfg("extensions.refStorage");
    if (ext_ref_storage.empty() && has_reftable) {
        ext_ref_storage = "reftable";
    }
    const bool needs_fmt_v1 = (!ext_obj_fmt.empty() && ext_obj_fmt != "sha1") ||
                              (!ext_ref_storage.empty() && ext_ref_storage != "files");

    // Write sandbox config with gc.auto = 0 (anti-repack guard) and shared lfs.storage
    std::ostringstream cfg;
    cfg << "[core]\n"
        << "\trepositoryformatversion = " << (needs_fmt_v1 ? "1" : "0") << "\n"
#ifdef _WIN32
        << "\tfilemode = false\n"
#else
        << "\tfilemode = true\n"
#endif
        << "\tbare = false\n"
        << "\tlogallrefupdates = true\n";
    if (disable_symlinks) {
        // WinFsp directory mount points use `\Device\Volume{...}` reparse targets, which
        // Git for Windows misclassifies as symlinks when core.symlinks=true (`git diff` fails).
        cfg << "\tsymlinks = false\n";
    }
    if (needs_fmt_v1) {
        cfg << "[extensions]\n";
        if (!ext_obj_fmt.empty()) {
            cfg << "\tobjectFormat = " << ext_obj_fmt << "\n";
        }
        if (!ext_ref_storage.empty()) {
            cfg << "\trefStorage = " << ext_ref_storage << "\n";
        }
    }
    cfg << "[gc]\n"
        << "\tauto = 0\n";
    if (!base.lfs_dir.empty()) {
        cfg << "[lfs]\n"
            << "\tstorage = " << to_generic_string(base.lfs_dir) << "\n";
    }
    // Preserve user.name / user.email from base repo local config if set
    auto un = run_process({"git", "--git-dir", base.common_git_dir.string(), "config", "--local", "user.name"});
    auto ue = run_process({"git", "--git-dir", base.common_git_dir.string(), "config", "--local", "user.email"});
    if (un.exit_code == 0 || ue.exit_code == 0) {
        cfg << "[user]\n";
        if (un.exit_code == 0 && !trim_ws(un.stdout_str).empty()) {
            cfg << "\tname = " << trim_ws(un.stdout_str) << "\n";
        }
        if (ue.exit_code == 0 && !trim_ws(ue.stdout_str).empty()) {
            cfg << "\temail = " << trim_ws(ue.stdout_str) << "\n";
        }
    }
    if (!write_text_file_atomic(sandbox_git_dir / "config", cfg.str(), err_out)) {
        return false;
    }

    // For linked worktrees using reftable, per-worktree HEAD lives in base.git_dir/reftable,
    // so sync sandbox HEAD explicitly after writing config with extensions.refStorage=reftable.
    if (has_reftable && base.git_dir != base.common_git_dir && !base.head_commit.empty()) {
        run_process({"git", "--git-dir", sandbox_git_dir.string(), "update-ref", "--no-deref", "HEAD", base.head_commit});
    }

    // If clean sandbox (!include_dirty) and base has HEAD, populate clean index from HEAD
    if (!include_dirty && !base.head_commit.empty()) {
        const fs::path idx_cache = base.cowgit_root.empty() ? fs::path{} : (base.cowgit_root / "cache" / "index");
        if (!populate_index_for_commit(sandbox_git_dir, base.head_commit, idx_cache, err_out)) {
            return false;
        }
    }

    return true;
}

namespace {

bool is_valid_raw_dirc_file(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    ifs.seekg(0, std::ios::end);
    const auto sz = ifs.tellg();
    if (sz < 32) return false;
    ifs.seekg(0, std::ios::beg);
    char hdr[4]{};
    ifs.read(hdr, 4);
    return ifs.gcount() == 4 && std::memcmp(hdr, "DIRC", 4) == 0;
}

void prune_index_cache_dir(const fs::path &cache_dir, size_t max_entries = 16) {
    std::error_code ec;
    if (cache_dir.empty() || !fs::is_directory(cache_dir, ec)) return;
    struct Item {
        fs::path path;
        fs::file_time_type mtime;
    };
    std::vector<Item> items;
    for (const auto &e : fs::directory_iterator(cache_dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        const auto name = e.path().filename().string();
        if (name.size() > 8 && name.compare(name.size() - 8, 8, ".raw.idx") == 0) {
            items.push_back({e.path(), e.last_write_time(ec)});
        }
    }
    if (items.size() <= max_entries) return;
    std::sort(items.begin(), items.end(), [](const Item &a, const Item &b) {
        return a.mtime > b.mtime; // newest first
    });
    for (size_t i = max_entries; i < items.size(); ++i) {
        const fs::path &raw_p = items[i].path;
        std::string stem = raw_p.filename().string();
        stem = stem.substr(0, stem.size() - 8);
        fs::remove(raw_p, ec);
        fs::remove(cache_dir / (stem + ".seed.v1"), ec);
    }
}

bool atomic_copy_file(const fs::path &src, const fs::path &dst, std::string *err_out) {
    std::error_code ec;
    if (dst.has_parent_path()) fs::create_directories(dst.parent_path(), ec);
    fs::path tmp = dst;
    tmp += ".tmp." + generate_short_id(to_generic_string(dst));
    fs::copy_file(src, tmp, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        if (err_out) *err_out = "failed copying cached index: " + ec.message();
        fs::remove(tmp, ec);
        return false;
    }
#ifdef _WIN32
    if (!MoveFileExW(tmp.wstring().c_str(), dst.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        const DWORD e = GetLastError();
        fs::remove(tmp, ec);
        if (err_out) *err_out = "MoveFileExW failed for index (err=" + std::to_string(e) + ")";
        return false;
    }
#else
    fs::rename(tmp, dst, ec);
    if (ec) {
        fs::remove(tmp, ec);
        if (err_out) *err_out = "rename failed for index: " + ec.message();
        return false;
    }
#endif
    return true;
}

#ifdef _WIN32
void backdate_file_mtime_seconds(const fs::path &p, uint64_t seconds) {
    HANDLE h = CreateFileW(p.wstring().c_str(), FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    FILETIME ft{};
    if (GetFileTime(h, nullptr, nullptr, &ft)) {
        uint64_t ticks = (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        const uint64_t delta = seconds * 10000000ULL;
        if (ticks > delta) {
            ticks -= delta;
            ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
            ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
            SetFileTime(h, nullptr, nullptr, &ft);
        }
    }
    CloseHandle(h);
}
#endif

} // namespace

bool populate_index_for_commit(const fs::path &git_dir,
                               const std::string &commit_sha,
                               const fs::path &index_cache_dir,
                               std::string *err_out) {
    const fs::path dst_index = git_dir / "index";
    const bool usable_sha = (commit_sha.size() == 40 || commit_sha.size() == 64) &&
                            commit_sha.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
    if (!index_cache_dir.empty() && usable_sha) {
        std::string sha_low = commit_sha;
        for (char &c : sha_low) {
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        }
        const fs::path cached = index_cache_dir / (sha_low + ".raw.idx");
        std::error_code ec;
        if (fs::is_regular_file(cached, ec) && is_valid_raw_dirc_file(cached)) {
            if (atomic_copy_file(cached, dst_index, nullptr)) {
                return true;
            }
        }
    }

    const std::string tree_ref = usable_sha ? commit_sha : std::string("HEAD");
    auto rt = run_process({"git", "--git-dir", git_dir.string(), "read-tree", tree_ref});
    if (rt.exit_code != 0) {
        if (err_out) *err_out = "git read-tree " + tree_ref + " failed: " + trim_ws(rt.stderr_str);
        return false;
    }

    if (!index_cache_dir.empty() && usable_sha && is_valid_raw_dirc_file(dst_index)) {
        std::string sha_low = commit_sha;
        for (char &c : sha_low) {
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        }
        std::error_code ec;
        fs::create_directories(index_cache_dir, ec);
        const fs::path cached = index_cache_dir / (sha_low + ".raw.idx");
        if (!fs::is_regular_file(cached, ec)) {
            (void)atomic_copy_file(dst_index, cached, nullptr);
            prune_index_cache_dir(index_cache_dir);
        }
    }
    return true;
}

bool create_worktree_metadata(const BaseRepoInfo &base,
                              const std::string &wt_name,
                              const std::string &branch,
                              bool create_branch,
                              const std::string &start_ref,
                              const fs::path &mount_point,
                              fs::path *wt_git_dir_out,
                              std::string *err_out,
                              bool disable_symlinks) {
    if (!wt_git_dir_out) return false;
    // Create standard git worktree in a tiny temporary staging path with --no-checkout,
    // then update its gitdir pointer to the final mount_point and remove the staging stub.
    const fs::path wt_meta_root = base.common_git_dir / "worktrees";
    const fs::path wt_git_dir = wt_meta_root / wt_name;

    std::error_code ec;
    fs::create_directories(wt_git_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating worktree metadata dir: " + ec.message();
        return false;
    }

    // Resolve target commit
    const std::string ref_to_resolve = start_ref.empty() ? "HEAD" : start_ref;
    auto rv = run_process({"git", "--git-dir", base.common_git_dir.string(),
                           "rev-parse", "--verify", ref_to_resolve + "^{commit}"});
    if (rv.exit_code != 0) {
        fs::remove_all(wt_git_dir, ec);
        if (err_out) *err_out = "invalid ref '" + ref_to_resolve + "': " + trim_ws(rv.stderr_str);
        return false;
    }
    const std::string commit_sha = trim_ws(rv.stdout_str);

    // Handle branch creation / attachment
    std::string head_content;
    if (!branch.empty()) {
        const std::string full_ref = "refs/heads/" + branch;
        if (create_branch) {
            auto chk = run_process({"git", "--git-dir", base.common_git_dir.string(),
                                    "show-ref", "--verify", "--quiet", full_ref});
            if (chk.exit_code == 0) {
                fs::remove_all(wt_git_dir, ec);
                if (err_out) *err_out = "branch already exists: " + branch;
                return false;
            }
            auto ur = run_process({"git", "--git-dir", base.common_git_dir.string(),
                                   "update-ref", full_ref, commit_sha});
            if (ur.exit_code != 0) {
                fs::remove_all(wt_git_dir, ec);
                if (err_out) *err_out = "failed creating branch '" + branch + "': " + trim_ws(ur.stderr_str);
                return false;
            }
        } else {
            auto chk = run_process({"git", "--git-dir", base.common_git_dir.string(),
                                    "show-ref", "--verify", "--quiet", full_ref});
            if (chk.exit_code != 0) {
                fs::remove_all(wt_git_dir, ec);
                if (err_out) *err_out = "branch does not exist (use -b to create): " + branch;
                return false;
            }
        }
        head_content = "ref: " + full_ref + "\n";
    } else {
        head_content = commit_sha + "\n";
    }

    // Standard git linked worktree metadata files: HEAD, commondir, gitdir, locked
    // Writing `locked` prevents `git worktree prune` / `git gc` from deleting worktree metadata
    // if the host reboots or the CoW mount is temporarily unmounted.
    if (!write_text_file_atomic(wt_git_dir / "HEAD", head_content, err_out) ||
        !write_text_file_atomic(wt_git_dir / "commondir", "../..\n", err_out) ||
        !write_text_file_atomic(wt_git_dir / "gitdir", to_generic_string(mount_point / ".git") + "\n", err_out) ||
        !write_text_file_atomic(
            wt_git_dir / "locked",
            "managed by cowgit (use 'cowgit worktree remove' to delete; prevents git worktree prune while unmounted)\n",
            err_out)) {
        fs::remove_all(wt_git_dir, ec);
        if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
        return false;
    }
#ifdef _WIN32
    // The worktree is not mounted yet so no user writes exist. Backdating the
    // freshly written detached HEAD by 2s keeps fast cached index seeding strictly
    // non-racy without sleeping a wall-clock second.
    if (branch.empty()) {
        backdate_file_mtime_seconds(wt_git_dir / "HEAD", 2);
    }
#endif

    // Build clean index for the worktree from HEAD (no checkout I/O! Uses HEAD-keyed cache when warm)
    const fs::path idx_cache = base.cowgit_root.empty() ? fs::path{} : (base.cowgit_root / "cache" / "index");
    if (!populate_index_for_commit(wt_git_dir, commit_sha, idx_cache, err_out)) {
        fs::remove_all(wt_git_dir, ec);
        if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
        return false;
    }

    if (disable_symlinks) {
        // If base repo already uses per-worktree config, disable symlinks for this WinFsp worktree
        auto wc = run_process({"git", "--git-dir", base.common_git_dir.string(),
                               "config", "--bool", "extensions.worktreeConfig"});
        if (wc.exit_code == 0 && trim_ws(wc.stdout_str) == "true") {
            write_text_file_atomic(wt_git_dir / "config.worktree", "[core]\n\tsymlinks = false\n");
        }
    }

    *wt_git_dir_out = wt_git_dir;
    return true;
}

bool delete_local_branch_ref(const fs::path &common_git_dir,
                             const std::string &branch) {
    if (common_git_dir.empty() || branch.empty()) return false;
    auto r = run_process({"git", "--git-dir", common_git_dir.string(),
                          "update-ref", "-d", "refs/heads/" + branch});
    return r.exit_code == 0;
}

bool remove_worktree_metadata(const fs::path &base_repo,
                              const fs::path &wt_git_dir,
                              std::string *err_out) {
    (void)base_repo;
    std::error_code ec;
    if (wt_git_dir.empty() || !fs::exists(wt_git_dir, ec)) return true;
    remove_all_force(wt_git_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed removing worktree metadata: " + ec.message();
        return false;
    }
    return true;
}

void append_submounts_to_git_exclude(const fs::path &sandbox_git_dir,
                                     const std::vector<std::string> &env_submounts) {
    const std::vector<std::string> prefixes = extract_submount_prefixes(env_submounts);
    if (sandbox_git_dir.empty() || prefixes.empty()) return;

    std::error_code ec;
    fs::create_directories(sandbox_git_dir / "info", ec);
    const fs::path exclude_file = sandbox_git_dir / "info" / "exclude";
    std::string content;
    read_text_file(exclude_file, &content);

    std::unordered_set<std::string> existing;
    {
        std::istringstream iss(content);
        std::string line;
        while (std::getline(iss, line)) {
            existing.insert(trim_ws(line));
        }
    }

    std::vector<std::string> to_add;
    for (const auto &pfx : prefixes) {
        const std::string anchored_dir = "/" + pfx + "/";
        const std::string anchored_exact = "/" + pfx;
        if (existing.count(anchored_dir) == 0 && existing.count(anchored_exact) == 0) {
            to_add.push_back(anchored_dir);
        }
    }
    if (to_add.empty()) return;

    if (!content.empty() && content.back() != '\n') {
        content.push_back('\n');
    }
    content += "# cowgit env submounts\n";
    for (const auto &rule : to_add) {
        content += rule + "\n";
    }
    write_text_file_atomic(exclude_file, content, nullptr);
}

bool promote_sandbox_to_branch(const fs::path &base_repo,
                               const fs::path &sandbox_git_dir,
                               const std::string &target_branch,
                               std::string *err_out,
                               const std::vector<std::string> &env_submounts,
                               const std::string &base_commit) {
    if (target_branch.empty()) {
        if (err_out) *err_out = "target branch name is required";
        return false;
    }

    const std::vector<std::string> prefixes = extract_submount_prefixes(env_submounts);
    if (!prefixes.empty()) {
        std::vector<std::string> check_argv;
        bool use_range = false;
        if (!base_commit.empty()) {
            auto has_base = run_process({"git", "--git-dir", sandbox_git_dir.string(),
                                         "cat-file", "-e", base_commit + "^{commit}"});
            use_range = (has_base.exit_code == 0);
        }
        if (use_range) {
            check_argv = {"git", "--git-dir", sandbox_git_dir.string(),
                          "log", "-m", "--format=", "--name-only", "-z",
                          base_commit + "..HEAD"};
        } else {
            check_argv = {"git", "--git-dir", sandbox_git_dir.string(),
                          "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "-z", "HEAD"};
        }
        auto chk = run_process(check_argv);
        if (chk.exit_code != 0) {
            if (err_out) {
                *err_out = "failed verifying sandbox commits against env submounts: " + trim_ws(chk.stderr_str);
            }
            return false;
        }
        std::vector<std::string> leaked;
        std::unordered_set<std::string> seen_leaked;
        const std::string &buf = chk.stdout_str;
        std::size_t pos = 0;
        while (pos < buf.size()) {
            std::size_t nul = buf.find('\0', pos);
            if (nul == std::string::npos) nul = buf.size();
            std::string p = buf.substr(pos, nul - pos);
            pos = (nul < buf.size()) ? (nul + 1) : buf.size();
            while (!p.empty() && (p.front() == '\n' || p.front() == '\r')) p.erase(p.begin());
            while (!p.empty() && (p.back() == '\n' || p.back() == '\r')) p.pop_back();
            if (p.empty()) continue;
            if (is_under_submount_prefix(p, prefixes) && seen_leaked.insert(p).second) {
                leaked.push_back(std::move(p));
            }
        }
        if (!leaked.empty()) {
            std::ostringstream msg;
            msg << "refusing to promote sandbox commits touching env submount path(s): ";
            const std::size_t show = std::min<std::size_t>(leaked.size(), 5);
            for (std::size_t i = 0; i < show; ++i) {
                if (i > 0) msg << ", ";
                msg << leaked[i];
            }
            if (leaked.size() > show) {
                msg << " (and " << (leaked.size() - show) << " more)";
            }
            msg << "; remove submount paths from sandbox commits before promoting";
            if (err_out) *err_out = msg.str();
            return false;
        }
    }

    const std::string refspec = "HEAD:refs/heads/" + target_branch;
    auto r = run_process({"git", "-C", base_repo.string(), "fetch",
                          sandbox_git_dir.string(), refspec});
    if (r.exit_code != 0) {
        if (err_out) {
            *err_out = "git fetch from sandbox failed: " + trim_ws(r.stderr_str);
        }
        return false;
    }
    return true;
}

bool git_partial_clone_gitdir(const std::string &url,
                              const fs::path &dest_git_dir,
                              bool full_clone,
                              std::string *err_out,
                              bool disable_symlinks) {
    std::vector<std::string> args = {"git", "clone", "--bare"};
    if (!full_clone) {
        args.push_back("--filter=blob:none");
    }
    args.push_back(url);
    args.push_back(dest_git_dir.string());
    auto r = run_process(args);
    if (r.exit_code != 0 && !full_clone) {
        // Fallback if remote does not support partial clone filter
        std::error_code ec;
        fs::remove_all(dest_git_dir, ec);
        r = run_process({"git", "clone", "--bare", url, dest_git_dir.string()});
    }
    if (r.exit_code != 0) {
        if (err_out) *err_out = "git clone failed: " + trim_ws(r.stderr_str);
        return false;
    }
    // Convert bare config to non-bare working repo metadata + populate index
    run_process({"git", "--git-dir", dest_git_dir.string(), "config", "core.bare", "false"});
    run_process({"git", "--git-dir", dest_git_dir.string(), "config", "gc.auto", "0"});
    if (disable_symlinks) {
        run_process({"git", "--git-dir", dest_git_dir.string(), "config", "core.symlinks", "false"});
    }
    run_process({"git", "--git-dir", dest_git_dir.string(), "read-tree", "HEAD"});
    return true;
}

} // namespace cowgit
