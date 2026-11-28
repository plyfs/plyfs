// SL-4.16：Git命令适配到私有环境 / 普通Job运行器，不定义管理租约或Git配置隔离。
#include "git_cli.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <limits>
#include <utility>

namespace gitfs {
namespace {
std::wstring full_path(const std::wstring &path) {
    const auto needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (!needed) return {};
    std::wstring value(needed, L'\0');
    const auto size = GetFullPathNameW(path.c_str(), needed, value.data(), nullptr);
    if (!size || size >= needed) return {};
    value.resize(size); return value;
}
std::wstring current_directory() {
    const auto needed = GetCurrentDirectoryW(0, nullptr);
    if (!needed) return {};
    std::wstring value(needed, L'\0');
    const auto size = GetCurrentDirectoryW(needed, value.data());
    if (!size || size >= needed) return {};
    value.resize(size); return value;
}
std::wstring find_git_impl() {
    const auto needed = GetEnvironmentVariableW(L"GIT_EXE", nullptr, 0);
    if (needed) {
        std::wstring value(needed, L'\0');
        const auto size = GetEnvironmentVariableW(L"GIT_EXE", value.data(), needed);
        if (size && size < needed) {
            value.resize(size); value = full_path(value);
            const auto attrs = GetFileAttributesW(value.c_str());
            if (!value.empty() && attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return value;
        }
    }
    std::wstring path_buf;
    const DWORD sp_needed = SearchPathW(nullptr, L"git.exe", nullptr, 0, nullptr, nullptr);
    if (sp_needed > 0) {
        path_buf.assign(sp_needed, L'\0');
        const DWORD sp_len = SearchPathW(nullptr, L"git.exe", nullptr, sp_needed, path_buf.data(), nullptr);
        if (sp_len > 0 && sp_len < sp_needed) {
            path_buf.resize(sp_len);
            const auto attrs = GetFileAttributesW(path_buf.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return path_buf;
        }
    }
    for (const auto *candidate : {L"C:\\Program Files\\Git\\cmd\\git.exe",
            L"C:\\Program Files (x86)\\Git\\cmd\\git.exe"}) {
        const auto attrs = GetFileAttributesW(candidate);
        if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return candidate;
    }
    const auto lad_len = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (lad_len > 0) {
        std::wstring lad(lad_len, L'\0');
        const auto n = GetEnvironmentVariableW(L"LOCALAPPDATA", lad.data(), lad_len);
        if (n > 0 && n < lad_len) {
            lad.resize(n);
            const std::wstring candidate = lad + L"\\Programs\\Git\\cmd\\git.exe";
            const auto attrs = GetFileAttributesW(candidate.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return candidate;
        }
    }
    return {};
}
std::wstring quote(const std::wstring &value) {
    std::wstring text = L"\""; size_t slashes = 0;
    for (const auto ch : value) {
        if (ch == L'\\') { ++slashes; continue; }
        text.append(slashes * (ch == L'"' ? 2 : 1), L'\\');
        if (ch == L'"') text += L'\\';
        text += ch; slashes = 0;
    }
    text.append(slashes * 2, L'\\'); text += L'"'; return text;
}
bool utf8(const std::string &bytes, std::wstring &value) {
    if (bytes.empty()) { value.clear(); return true; }
    if (bytes.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return false;
    const auto n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (!n) return false;
    value.resize(n);
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), value.data(), n) == n;
}
GitRunResult invalid_environment() {
    GitRunResult result; result.process.prepare_error = ERROR_INVALID_PARAMETER;
    result.process.cleanup_complete = true;
    result.execution_detail = "GitCli: invalid UTF-8 KEY=VALUE environment edit";
    return result;
}
} // namespace

std::wstring GitCli::find_git() {
    static const auto cached = find_git_impl(); return cached;
}
GitCli::GitCli(const std::wstring &repo_dir) : GitCli(repo_dir, {}) {}
GitCli::GitCli(const std::wstring &repo_dir, GitCliOptions options)
    : repo_dir_(repo_dir), git_exe_(options.executable.empty() ? find_git() : options.executable), options_(std::move(options)) {}

GitRunResult GitCli::run(const std::vector<std::wstring> &args, const std::string *input, uint32_t timeout) const {
    return run_with_environment(args, {}, input, timeout);
}
GitRunResult GitCli::run_with_env(const std::vector<std::wstring> &args, const std::vector<std::string> &env,
        const std::string *input, uint32_t timeout) const {
    std::vector<ProcessEnvironmentEdit> edits;
    for (const auto &entry : env) {
        const auto equal = entry.find('=');
        if (equal == std::string::npos || !equal || entry.find('\0') != std::string::npos) return invalid_environment();
        ProcessEnvironmentEdit edit; std::wstring value;
        if (!utf8(entry.substr(0, equal), edit.key) || !utf8(entry.substr(equal + 1), value)) return invalid_environment();
        edit.value = std::move(value); edits.push_back(std::move(edit));
    }
    return run_with_environment(args, edits, input, timeout);
}
GitRunResult GitCli::run_with_environment(const std::vector<std::wstring> &args,
        const std::vector<ProcessEnvironmentEdit> &edits, const std::string *input, uint32_t timeout) const {
    ProcessRequest request;
    request.executable = git_exe_; request.cwd = options_.cwd.empty() ? current_directory() : options_.cwd;
    if (!repo_dir_.empty()) { request.arguments.push_back(L"-C"); request.arguments.push_back(repo_dir_); }
    request.arguments.insert(request.arguments.end(), args.begin(), args.end());
    request.environment = options_.environment;
    request.environment.insert(request.environment.end(), edits.begin(), edits.end());
    request.input = input ? *input : std::string{}; request.timeout_ms = timeout; request.output_limit = options_.output_limit;
    GitRunResult result; result.command_line = quote(request.executable);
    for (const auto &argument : request.arguments) { result.command_line += L' '; result.command_line += quote(argument); }
    result.process = run_process(request);
    result.timed_out = result.process.timed_out; result.out = result.process.out; result.err = result.process.err;
    if (result.complete()) result.exit_code = static_cast<int>(result.process.exit_code);
    else {
        // 旧调用者仍看exit_code；不能把exit0但IO/后代未收齐映射为成功。
        result.execution_detail = "GitCli: incomplete execution; prepare=" + std::to_string(result.process.prepare_error) +
            " start=" + std::to_string(result.process.start_error) + " wait=" + std::to_string(result.process.wait_error) +
            " job=" + std::to_string(result.process.job_error) + " cleanup=" + std::to_string(result.process.cleanup_error);
    }
    return result;
}

std::string GitCli::rev_parse_commit(const std::wstring &ref) const {
    auto r = run({L"rev-parse", L"--verify", ref + L"^{commit}"});
    if (r.exit_code != 0) return "";
    std::string s = r.out;
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' '))
        s.pop_back();
    return s;
}

bool GitCli::ls_files(std::vector<IndexEntry> *out) const {
    auto r = run({L"ls-files", L"-s"});
    if (r.exit_code != 0) return false;
    out->clear();
    size_t pos = 0;
    const std::string &ls = r.out;
    while (pos < ls.size()) {
        size_t eol = ls.find('\n', pos);
        if (eol == std::string::npos) eol = ls.size();
        std::string line = ls.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty()) continue;
        // "<mode> <sha> <stage>\t<path>"
        size_t sp1 = line.find(' ');
        size_t sp2 = sp1 == std::string::npos ? std::string::npos
                                              : line.find(' ', sp1 + 1);
        size_t tab = sp2 == std::string::npos ? std::string::npos
                                              : line.find('\t', sp2 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos ||
            tab == std::string::npos || sp2 - sp1 != 41)
            continue;   // 非标准行（如 -z 模式不会出现；防御性跳过）
        IndexEntry e;
        e.mode = line.substr(0, sp1);
        e.sha = line.substr(sp1 + 1, 40);
        e.stage = atoi(line.substr(sp2 + 1, tab - sp2 - 1).c_str());
        e.path = line.substr(tab + 1);
        out->push_back(std::move(e));
    }
    return !out->empty();
}

bool GitCli::update_index_skip_worktree(const std::vector<std::string> &paths,
                                        bool set) const {
    if (paths.empty()) return true;
    std::wstring flag = set ? L"--skip-worktree" : L"--no-skip-worktree";
    // 拼 stdin：NUL 分隔（配合 -z，路径可含空格/UTF-8 任意字节）
    std::string input;
    for (const auto &p : paths) {
        input += p;
        input.push_back('\0');
    }
    auto r = run({L"update-index", flag, L"-z", L"--stdin"}, &input);
    return r.exit_code == 0;
}

bool GitCli::status_porcelain_z(std::string *out) const {
    auto r = run({L"status", L"--porcelain", L"-z"});
    if (r.exit_code != 0) return false;
    *out = r.out;
    return true;
}

/// NUL 分隔输出 → 路径列表（空字符串忽略）
static bool parse_nul_list(const GitRunResult &r,
                           std::vector<std::string> *out) {
    out->clear();
    if (r.exit_code != 0) return false;
    size_t pos = 0;
    while (pos < r.out.size()) {
        size_t z = r.out.find('\0', pos);
        if (z == std::string::npos) z = r.out.size();
        if (z > pos)
            out->push_back(r.out.substr(pos, z - pos));
        pos = z + 1;
    }
    return true;
}

bool GitCli::diff_name_only(const std::wstring &from, const std::wstring &to,
                            std::vector<std::string> *out) const {
    // --no-renames（FG-W3 D2 实测修正）：默认改名检测会把"被改名替换的旧名"
    // 折叠掉（HEAD→target 含 rename-src→rename-dst 时只列 rename-src），
    // 变化集遗漏待删除文件 → checkout 预删除不完整 → 真实 git checkout
    // 被 verify_uptodate 拒绝且无法回滚。变化集是"受影响路径全集"，必须
    // 逐路径列出（rename-src + rename-dst）。
    return parse_nul_list(
        run({L"diff", L"--name-only", L"-z", L"--no-renames", from, to}), out);
}

bool GitCli::diff_name_only_worktree(std::vector<std::string> *out) const {
    return parse_nul_list(run({L"diff", L"--name-only", L"-z"}), out);
}

bool GitCli::diff_cached_name_only(std::vector<std::string> *out) const {
    return parse_nul_list(run({L"diff", L"--cached", L"--name-only", L"-z"}), out);
}

std::string GitCli::config_get(const std::wstring &key) const {
    auto r = run({L"config", key});
    if (r.exit_code != 0) return "";
    std::string s = r.out;
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
    return s;
}

} // namespace gitfs
