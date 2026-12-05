/**
 * @file cowgit_config.cpp
 */

#include "cowgit_config.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <unordered_set>

namespace cowgit {

namespace {

std::string trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    std::size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    return s.substr(i);
}

void parse_toml_string_array(const std::string &content,
                             const std::string &key,
                             std::vector<std::string> *out) {
    std::istringstream iss(content);
    std::string line;
    bool collecting = false;
    std::string buf;
    while (std::getline(iss, line)) {
        // Strip comments outside quotes (simple scan)
        bool in_q = false;
        for (std::size_t i = 0; i < line.size(); ++i) {
            if (line[i] == '"' || line[i] == '\'') in_q = !in_q;
            if (!in_q && line[i] == '#') {
                line.resize(i);
                break;
            }
        }
        std::string t = trim(line);
        if (t.empty()) continue;
        if (!collecting) {
            const std::size_t eq = t.find('=');
            if (eq == std::string::npos) continue;
            if (trim(t.substr(0, eq)) != key) continue;
            buf = trim(t.substr(eq + 1));
            collecting = true;
        } else {
            buf += " " + t;
        }
        if (collecting && buf.find(']') != std::string::npos) {
            // Normalize single quotes to double quotes for json array helper
            std::string j = "{\"k\": " + buf + "}";
            for (char &c : j) {
                if (c == '\'') c = '"';
            }
            std::vector<std::string> items;
            if (json::get_string_array(j, "k", &items)) {
                for (auto &it : items) out->push_back(std::move(it));
            }
            collecting = false;
            buf.clear();
        }
    }
}

void extract_cursor_worktrees_paths(const std::string &content,
                                    std::vector<std::string> *out) {
    // Support explicit `"share_ignored"` / `"copy"` arrays OR simple `cp` commands in `"setup-worktree"`.
    std::vector<std::string> arr;
    if (json::get_string_array(content, "share_ignored", &arr)) {
        for (auto &s : arr) out->push_back(std::move(s));
    }
    if (json::get_string_array(content, "copy", &arr)) {
        for (auto &s : arr) out->push_back(std::move(s));
    }
    if (json::get_string_array(content, "setup-worktree", &arr)) {
        for (const auto &cmd : arr) {
            // Heuristic: detect `$ROOT_WORKTREE_PATH/<rel>` references
            const std::string marker = "$ROOT_WORKTREE_PATH/";
            std::size_t pos = 0;
            while ((pos = cmd.find(marker, pos)) != std::string::npos) {
                pos += marker.size();
                std::size_t end = pos;
                while (end < cmd.size() &&
                       !std::isspace(static_cast<unsigned char>(cmd[end])) &&
                       cmd[end] != '"' && cmd[end] != '\'' && cmd[end] != ';') {
                    ++end;
                }
                if (end > pos) {
                    out->push_back(cmd.substr(pos, end - pos));
                }
                pos = end;
            }
        }
    }
}

} // namespace

RepoCowgitConfig load_repo_config(const fs::path &repo_root) {
    RepoCowgitConfig cfg;
    std::string txt;
    const fs::path toml_path = repo_root / ".cowgit.toml";
    if (read_text_file(toml_path, &txt)) {
        cfg.source_file = to_generic_string(toml_path);
        parse_toml_string_array(txt, "share_ignored", &cfg.share_ignored);
        return cfg;
    }
    const fs::path cursor_path = repo_root / ".cursor" / "worktrees.json";
    if (read_text_file(cursor_path, &txt)) {
        cfg.source_file = to_generic_string(cursor_path);
        extract_cursor_worktrees_paths(txt, &cfg.share_ignored);
    }
    return cfg;
}

std::vector<std::string> normalize_share_ignored(const std::vector<std::string> &raw_paths,
                                                 const fs::path &base_repo) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const auto &raw : raw_paths) {
        std::string p = raw;
        for (char &c : p) {
            if (c == '\\') c = '/';
        }
        while (!p.empty() && p.front() == '/') p.erase(p.begin());
        while (!p.empty() && p.back() == '/') p.pop_back();
        if (p.empty() || p == "." || p == ".git" || p.rfind(".git/", 0) == 0) continue;
        if (p.find("..") != std::string::npos) continue;
        std::error_code ec;
        if (!base_repo.empty() && !fs::exists(base_repo / p, ec)) continue;
        if (seen.insert(p).second) {
            out.push_back(std::move(p));
        }
    }
    return out;
}

} // namespace cowgit
