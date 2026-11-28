/**
 * @file skip_worktree.cpp
 *
 * SkipWorktreeManager 实现。全量操作 = ls-files（取 stage-0 路径列表）+
 * update-index -z --stdin（批量设/清位）。冲突条目（stage>0）不设位。
 */

#include "skip_worktree.h"
#include "mount.h"
#include <windows.h>
#include <algorithm>
#include <map>

namespace gitfs {

namespace {

/// UTF-8 → 宽字符（跳过无效字节，与 checkout.cpp 同实现）
std::wstring utf8_to_wide_skip(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

/// 去尾部空白（hash 输出行）
std::string trim_ascii(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' '))
        s.pop_back();
    return s;
}

/// 按行拆分（hash-object 输出，每行一个 40-hex）
std::vector<std::string> split_lines(const std::string &s) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t eol = s.find('\n', pos);
        if (eol == std::string::npos) eol = s.size();
        std::string line = trim_ascii(s.substr(pos, eol - pos));
        pos = eol + 1;
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

} // namespace

int scan_masked_modifications(const std::wstring &repo,
                              const std::wstring &data_root,
                              const std::vector<std::string> &paths,
                              std::vector<std::string> *out,
                              std::string *err) {
    out->clear();
    auto fail = [&](const std::string &m) {
        if (err) *err = m;
        return -1;
    };
    GitCli cli(repo);

    // index blob 哈希（stage 0；stage>0 冲突条目不属于本检测范围）
    std::vector<GitCli::IndexEntry> entries;
    if (!cli.ls_files(&entries))
        return fail("ls-files 失败");
    std::map<std::string, std::string> index_sha;
    for (const auto &e : entries)
        if (e.stage == 0 && index_sha.find(e.path) == index_sha.end())
            index_sha[e.path] = e.sha;

    // 候选筛选：定位内容文件（挂载点实体优先，其次 cow 实体）
    struct Candidate {
        std::string path;   // 相对路径（UTF-8）
        std::wstring disk;  // 待哈希的真实文件
        bool batch;         // 可走 --stdin-paths 批处理（挂载点实体 + 普通路径）
    };
    std::vector<Candidate> cands;
    for (const auto &p : paths) {
        if (p.empty()) continue;
        std::wstring root_path = repo + L"\\" + utf8_to_wide_skip(p);
        DWORD a = GetFileAttributesW(root_path.c_str());
        bool real = a != INVALID_FILE_ATTRIBUTES &&
                    !(a & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    !(a & FILE_ATTRIBUTE_DIRECTORY);
        if (!real) {
            std::wstring cow_path = data_root + L"\\cow\\" + utf8_to_wide_skip(p);
            DWORD ca = GetFileAttributesW(cow_path.c_str());
            if (ca == INVALID_FILE_ATTRIBUTES ||
                (ca & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
                continue;   // 占位符 / 缺失 / 白障 / 目录：无本地内容
            cands.push_back({p, cow_path, false});
            continue;
        }
        bool batch = p.find_first_of("\r\n") == std::string::npos;
        cands.push_back({p, root_path, batch});
    }
    if (cands.empty()) return 0;

    // 1) 批处理挂载点实体（相对路径 → filter 路径与 checkout 一致）
    std::vector<std::string> hashes(cands.size());
    std::vector<size_t> batch_idx;
    std::string stdin_text;
    for (size_t i = 0; i < cands.size(); i++) {
        if (!cands[i].batch) continue;
        batch_idx.push_back(i);
        stdin_text += cands[i].path;
        stdin_text.push_back('\n');
    }
    if (!batch_idx.empty()) {
        auto r = cli.run({L"hash-object", L"--stdin-paths"}, &stdin_text);
        if (r.exit_code != 0)
            return fail("hash-object --stdin-paths 失败: " + r.err);
        std::vector<std::string> lines = split_lines(r.out);
        if (lines.size() != batch_idx.size())
            return fail("hash-object 输出行数不匹配（路径含特殊字符？）");
        for (size_t k = 0; k < lines.size(); k++)
            hashes[batch_idx[k]] = lines[k];
    }

    // 2) cow 实体逐个哈希（--path 显式给 filter 路径；数量少，可接受）
    for (size_t i = 0; i < cands.size(); i++) {
        if (cands[i].batch) continue;
        std::wstring path_arg = L"--path=" + utf8_to_wide_skip(cands[i].path);
        auto r = cli.run({L"hash-object", path_arg, L"--", cands[i].disk});
        if (r.exit_code != 0)
            return fail("hash-object 失败（" + cands[i].path + "）: " + r.err);
        hashes[i] = trim_ascii(r.out);
    }

    // 3) 比较：内容与 index blob 不一致，或 index 无条目（未跟踪文件）
    for (size_t i = 0; i < cands.size(); i++) {
        auto it = index_sha.find(cands[i].path);
        if (it == index_sha.end() || hashes[i] != it->second)
            out->push_back(cands[i].path);
    }

    // 4) 虚拟删除：用户在视图里删掉的路径——删除记录（数据根
    //    meta/deleted/<rel>，跨卸载保持）或同一会话内的 ProjFS tombstone。
    //    内容已与 index 不一致（文件不存在）→ 必须报出，否则 checkout 会
    //    静默复活用户删掉的文件（原生 git 同等状态下会拒绝切换）。
    for (const auto &p : paths) {
        if (p.empty()) continue;
        std::wstring rel = utf8_to_wide_skip(p);
        bool deleted =
            GetFileAttributesW((data_root + L"\\meta\\deleted\\" + rel).c_str()) !=
                INVALID_FILE_ATTRIBUTES ||
            is_projfs_tombstone(repo + L"\\" + rel);
        if (!deleted)
            continue;
        if (std::find(out->begin(), out->end(), p) == out->end())
            out->push_back(p);
    }
    return 0;
}

namespace {

/// 取 index 全部 stage-0 路径（UTF-8 相对路径）
bool all_tracked_paths(GitCli *cli, std::vector<std::string> *paths,
                       std::string *err) {
    std::vector<GitCli::IndexEntry> entries;
    if (!cli->ls_files(&entries)) {
        if (err) *err = "ls-files 失败";
        return false;
    }
    paths->clear();
    for (const auto &e : entries)
        if (e.stage == 0)
            paths->push_back(e.path);
    return true;
}

} // namespace

GitCliOptions SkipWorktreeManager::bypass_options(GitCliOptions options) {
    // 仅内部位管理实例携带此策略；普通masked检测不放行。
    options.environment.push_back({L"FASTGIT_HOOK_BYPASS", L"1"});
    return options;
}

int SkipWorktreeManager::set_all(std::string *err) {
    std::vector<std::string> paths;
    if (!all_tracked_paths(&cli_, &paths, err))
        return -1;
    if (paths.empty()) return 0;
    if (!cli_.update_index_skip_worktree(paths, true)) {
        if (err) *err = "update-index --skip-worktree 失败";
        return -1;
    }
    return 0;
}

int SkipWorktreeManager::clear_all(std::string *err) {
    std::vector<std::string> paths;
    if (!all_tracked_paths(&cli_, &paths, err))
        return -1;
    if (paths.empty()) return 0;
    if (!cli_.update_index_skip_worktree(paths, false)) {
        if (err) *err = "update-index --no-skip-worktree 失败";
        return -1;
    }
    return 0;
}

int SkipWorktreeManager::set_paths(const std::vector<std::string> &paths,
                                   bool set, std::string *err) {
    if (paths.empty()) return 0;
    if (!cli_.update_index_skip_worktree(paths, set)) {
        if (err) *err = set ? "update-index --skip-worktree 失败"
                            : "update-index --no-skip-worktree 失败";
        return -1;
    }
    return 0;
}

int SkipWorktreeManager::count_skip(std::string *err) {
    auto r = cli_.run({L"ls-files", L"-v"});
    if (r.exit_code != 0) {
        if (err) *err = r.err.empty() ? "ls-files -v 失败" : r.err;
        return -1;
    }
    int n = 0;
    size_t pos = 0;
    const std::string &s = r.out;
    while (pos < s.size()) {
        size_t eol = s.find('\n', pos);
        if (eol == std::string::npos) eol = s.size();
        std::string line = s.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.size() >= 2 && line[0] == 'S' && line[1] == ' ')
            n++;
    }
    return n;
}

} // namespace gitfs
