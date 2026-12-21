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

void parse_toml_string(const std::string &content,
                       const std::string &key,
                       std::string *out) {
    if (!out) return;
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        bool in_q = false;
        char q_char = '\0';
        for (std::size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];
            if (!in_q && (c == '"' || c == '\'')) {
                in_q = true;
                q_char = c;
            } else if (in_q && c == q_char && (i == 0 || line[i - 1] != '\\')) {
                in_q = false;
            } else if (!in_q && c == '#') {
                line.resize(i);
                break;
            }
        }
        const std::string t = trim(line);
        if (t.empty() || t[0] == '[') continue;
        const std::size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        if (trim(t.substr(0, eq)) != key) continue;
        std::string rhs = trim(t.substr(eq + 1));
        if (rhs.size() >= 2 && rhs.front() == '\'' && rhs.back() == '\'') {
            *out = rhs.substr(1, rhs.size() - 2);
            return;
        }
        if (rhs.size() >= 2 && rhs.front() == '"' && rhs.back() == '"') {
            std::string parsed;
            if (json::get_string("{\"k\":" + rhs + "}", "k", &parsed)) {
                *out = parsed;
            } else {
                *out = rhs.substr(1, rhs.size() - 2);
            }
            return;
        }
    }
}

bool is_same_or_subpath(const fs::path &cand, const fs::path &root) {
    const std::string c = to_generic_string(normalize_abs_path(cand));
    const std::string r = to_generic_string(normalize_abs_path(root));
    if (r.empty() || c.empty()) return false;
#ifdef _WIN32
    auto to_low = [](std::string s) {
        for (char &ch : s) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        return s;
    };
    const std::string cl = to_low(c);
    const std::string rl = to_low(r);
#else
    const std::string &cl = c;
    const std::string &rl = r;
#endif
    if (cl == rl) return true;
    const std::string prefix = (rl.back() == '/') ? rl : (rl + "/");
    return cl.rfind(prefix, 0) == 0;
}

std::string expand_home_prefix(const std::string &raw) {
    if (raw.empty() || raw[0] != '~') return raw;
    if (raw.size() > 1 && raw[1] != '/' && raw[1] != '\\') return raw;
    const char *home = std::getenv("HOME");
#ifdef _WIN32
    if (!home || !*home) home = std::getenv("USERPROFILE");
#endif
    if (!home || !*home) return raw;
    return std::string(home) + raw.substr(1);
}

std::string unquote_toml_value(std::string rhs) {
    rhs = trim(rhs);
    if (rhs.size() >= 2 && rhs.front() == '\'' && rhs.back() == '\'') {
        return rhs.substr(1, rhs.size() - 2);
    }
    if (rhs.size() >= 2 && rhs.front() == '"' && rhs.back() == '"') {
        std::string parsed;
        if (json::get_string("{\"k\":" + rhs + "}", "k", &parsed)) {
            return parsed;
        }
        return rhs.substr(1, rhs.size() - 2);
    }
    return rhs;
}

void parse_toml_env_sections(const std::string &content,
                             std::vector<std::string> *raw_specs_out) {
    if (!raw_specs_out) return;
    std::istringstream iss(content);
    std::string line;
    std::string cur_env_name;
    std::string cur_mount;
    std::string cur_source;

    auto flush_section = [&]() {
        if (cur_env_name.empty()) return;
        const std::string mnt = cur_mount.empty() ? cur_env_name : cur_mount;
        if (!mnt.empty() && !cur_source.empty()) {
            raw_specs_out->push_back(mnt + "=" + cur_source);
        }
        cur_env_name.clear();
        cur_mount.clear();
        cur_source.clear();
    };

    while (std::getline(iss, line)) {
        bool in_q = false;
        char q_char = '\0';
        for (std::size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];
            if (!in_q && (c == '"' || c == '\'')) {
                in_q = true;
                q_char = c;
            } else if (in_q && c == q_char && (i == 0 || line[i - 1] != '\\')) {
                in_q = false;
            } else if (!in_q && c == '#') {
                line.resize(i);
                break;
            }
        }
        const std::string t = trim(line);
        if (t.empty()) continue;
        if (t.front() == '[' && t.back() == ']') {
            flush_section();
            const std::string sec = trim(t.substr(1, t.size() - 2));
            if (sec.rfind("env.", 0) == 0 && sec.size() > 4) {
                cur_env_name = trim(sec.substr(4));
            }
            continue;
        }
        if (cur_env_name.empty()) continue;
        const std::size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = trim(t.substr(0, eq));
        const std::string v = unquote_toml_value(t.substr(eq + 1));
        if (k == "mount" || k == "path") cur_mount = v;
        else if (k == "image" || k == "source") cur_source = v;
    }
    flush_section();
}

bool parse_toml_bool(const std::string &content,
                     const std::string &key,
                     bool *out) {
    std::string raw;
    parse_toml_string(content, key, &raw);
    if (raw.empty()) return false;
    std::string low = trim(raw);
    for (char &c : low) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (low == "true" || low == "1" || low == "yes") {
        if (out) *out = true;
        return true;
    }
    if (low == "false" || low == "0" || low == "no") {
        if (out) *out = false;
        return true;
    }
    return false;
}

void merge_env_submounts(std::vector<std::string> *base_list,
                         const std::vector<std::string> &overrides) {
    if (!base_list) return;
    for (const auto &ov : overrides) {
        const std::size_t eq = ov.find('=');
        if (eq == std::string::npos) continue;
        const std::string prefix = ov.substr(0, eq);
        bool replaced = false;
        for (auto &cur : *base_list) {
            const std::size_t ceq = cur.find('=');
            if (ceq != std::string::npos && cur.substr(0, ceq) == prefix) {
                cur = ov;
                replaced = true;
                break;
            }
        }
        if (!replaced) base_list->push_back(ov);
    }
}

} // namespace

fs::path global_user_config_path() {
    if (const char *env_cfg = std::getenv("PLYFS_CONFIG")) {
        if (*env_cfg) return fs::path(expand_home_prefix(env_cfg));
    }
#ifdef _WIN32
    if (const char *appdata = std::getenv("APPDATA")) {
        if (*appdata) return fs::path(appdata) / "PlyFS" / "config.toml";
    }
    return get_user_home_dir() / ".config" / "plyfs" / "config.toml";
#else
    if (const char *xdg = std::getenv("XDG_CONFIG_HOME")) {
        if (*xdg) return fs::path(xdg) / "plyfs" / "config.toml";
    }
    return get_user_home_dir() / ".config" / "plyfs" / "config.toml";
#endif
}

GlobalUserConfig load_global_user_config() {
    GlobalUserConfig gcfg;
    const fs::path p = global_user_config_path();
    std::string txt;
    if (!read_text_file(p, &txt)) return gcfg;
    gcfg.source_file = to_generic_string(p);
    parse_toml_string(txt, "mount_base", &gcfg.mount_base);
    parse_toml_string(txt, "upper_mode", &gcfg.upper_mode);
    if (gcfg.upper_mode.empty()) {
        parse_toml_string(txt, "upper_backend", &gcfg.upper_mode);
    }
    parse_toml_string(txt, "frontend", &gcfg.frontend);
    if (gcfg.frontend.empty()) {
        parse_toml_string(txt, "default_frontend", &gcfg.frontend);
    }
    std::vector<std::string> raw_dirs;
    parse_toml_string_array(txt, "shim_dirs", &raw_dirs);
    for (auto &d : raw_dirs) {
        std::string exp = expand_home_prefix(trim(d));
        if (!exp.empty()) gcfg.shim_dirs.push_back(to_generic_string(normalize_abs_path(exp)));
    }
    return gcfg;
}

fs::path resolve_local_repo_config_path(const fs::path &repo_root) {
    if (repo_root.empty()) return {};
    std::error_code ec;
    const fs::path dot_git = repo_root / ".git";
    if (fs::is_directory(dot_git, ec)) {
        return dot_git / "cowgit.toml";
    }
    if (fs::is_regular_file(dot_git, ec)) {
        std::string txt;
        if (read_text_file(dot_git, &txt)) {
            const std::string prefix = "gitdir:";
            std::string first_line = txt;
            const auto nl = first_line.find_first_of("\r\n");
            if (nl != std::string::npos) first_line.resize(nl);
            first_line = trim(first_line);
            if (first_line.rfind(prefix, 0) == 0) {
                fs::path gd(trim(first_line.substr(prefix.size())));
                if (!gd.is_absolute()) gd = normalize_abs_path(repo_root / gd);
                else gd = normalize_abs_path(gd);
                std::string commondir_txt;
                if (read_text_file(gd / "commondir", &commondir_txt)) {
                    const auto cnl = commondir_txt.find_first_of("\r\n");
                    if (cnl != std::string::npos) commondir_txt.resize(cnl);
                    fs::path cd(trim(commondir_txt));
                    if (!cd.empty()) {
                        gd = cd.is_absolute() ? normalize_abs_path(cd) : normalize_abs_path(gd / cd);
                    }
                }
                if (fs::is_directory(gd, ec)) {
                    return gd / "cowgit.toml";
                }
            }
        }
    }
    return {};
}

bool is_dir_in_global_shim_dirs(const fs::path &dir) {
    const GlobalUserConfig gcfg = load_global_user_config();
    if (gcfg.shim_dirs.empty()) return false;
    const fs::path abs_dir = normalize_abs_path(dir);
    for (const auto &sd : gcfg.shim_dirs) {
        if (is_same_or_subpath(abs_dir, fs::path(sd))) return true;
    }
    return false;
}

std::string resolve_upper_backend(const std::string &explicit_opt,
                                  const std::string &repo_cfg_mode,
                                  const std::string &resolved_frontend) {
    auto norm = [](std::string s) -> std::string {
        s = trim(std::move(s));
        for (char &c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        if (s == "disk" || s == "local" || s == "dir") {
#ifdef _WIN32
            s = "ntfs";
#else
            s = "posix";
#endif
        }
        return s;
    };
    std::string chosen = norm(explicit_opt);
    if (chosen.empty() || chosen == "auto") {
        if (const char *env_u = std::getenv("COWGIT_UPPER_BACKEND")) {
            const std::string ev = norm(env_u);
            if (!ev.empty() && ev != "auto") chosen = ev;
        }
    }
    if (chosen.empty() || chosen == "auto") {
        const std::string rc = norm(repo_cfg_mode);
        if (!rc.empty() && rc != "auto") chosen = rc;
    }
    if (chosen.empty() || chosen == "auto") {
#if defined(_WIN32) && defined(PLYFS_HAVE_SLAB_BACKEND)
        if (norm(resolved_frontend) == "winfsp") {
            return "slab";
        }
#else
        (void)resolved_frontend;
#endif
        return "";
    }
    return chosen;
}

RepoCowgitConfig load_repo_config(const fs::path &repo_root) {
    RepoCowgitConfig cfg;
    std::string txt;

    // Layer 1 (lowest file layer): tracked `.cowgit.toml` or `.cursor/worktrees.json`
    const fs::path toml_path = repo_root / ".cowgit.toml";
    if (read_text_file(toml_path, &txt)) {
        cfg.source_file = to_generic_string(toml_path);
        parse_toml_string_array(txt, "share_ignored", &cfg.share_ignored);
        parse_toml_string_array(txt, "scratch_paths", &cfg.scratch_paths);
        parse_toml_string_array(txt, "scratch", &cfg.scratch_paths);
        bool np = false;
        if (parse_toml_bool(txt, "no_profile", &np)) cfg.no_profile = np;
        parse_toml_string(txt, "mount_base", &cfg.mount_base);
        parse_toml_string(txt, "upper_mode", &cfg.upper_mode);
        if (cfg.upper_mode.empty()) {
            parse_toml_string(txt, "upper_backend", &cfg.upper_mode);
        }
        parse_toml_string(txt, "frontend", &cfg.frontend);
        if (cfg.frontend.empty()) {
            parse_toml_string(txt, "default_frontend", &cfg.frontend);
        }
        bool en = false;
        if (parse_toml_bool(txt, "enabled", &en)) {
            cfg.enabled_set = true;
            cfg.enabled = en;
        }
        std::vector<std::string> raw_envs;
        parse_toml_env_sections(txt, &raw_envs);
        cfg.env_submounts = normalize_env_submounts(raw_envs, repo_root);
    } else {
        const fs::path cursor_path = repo_root / ".cursor" / "worktrees.json";
        if (read_text_file(cursor_path, &txt)) {
            cfg.source_file = to_generic_string(cursor_path);
            extract_cursor_worktrees_paths(txt, &cfg.share_ignored);
        }
    }

    // Layer 2: machine-local global user config (`~/.config/plyfs/config.toml`)
    const GlobalUserConfig gcfg = load_global_user_config();
    if (!gcfg.source_file.empty()) {
        cfg.global_source_file = gcfg.source_file;
        if (!gcfg.mount_base.empty()) cfg.mount_base = gcfg.mount_base;
        if (!gcfg.upper_mode.empty()) cfg.upper_mode = gcfg.upper_mode;
        if (!gcfg.frontend.empty()) cfg.frontend = gcfg.frontend;
    }

    // Layer 3 (highest file layer): untracked per-repo `.git/cowgit.toml`
    const fs::path local_path = resolve_local_repo_config_path(repo_root);
    std::string local_txt;
    if (!local_path.empty() && read_text_file(local_path, &local_txt)) {
        cfg.local_source_file = to_generic_string(local_path);
        if (cfg.source_file.empty()) cfg.source_file = cfg.local_source_file;
        std::vector<std::string> local_share;
        parse_toml_string_array(local_txt, "share_ignored", &local_share);
        std::vector<std::string> local_scratch;
        parse_toml_string_array(local_txt, "scratch_paths", &local_scratch);
        parse_toml_string_array(local_txt, "scratch", &local_scratch);
        cfg.scratch_paths.insert(cfg.scratch_paths.end(), local_scratch.begin(), local_scratch.end());
        bool local_np = false;
        if (parse_toml_bool(local_txt, "no_profile", &local_np)) cfg.no_profile = local_np;
        cfg.share_ignored.insert(cfg.share_ignored.end(), local_share.begin(), local_share.end());

        std::string local_mb;
        parse_toml_string(local_txt, "mount_base", &local_mb);
        if (!local_mb.empty()) cfg.mount_base = local_mb;

        std::string local_um;
        parse_toml_string(local_txt, "upper_mode", &local_um);
        if (local_um.empty()) parse_toml_string(local_txt, "upper_backend", &local_um);
        if (!local_um.empty()) cfg.upper_mode = local_um;

        std::string local_fe;
        parse_toml_string(local_txt, "frontend", &local_fe);
        if (local_fe.empty()) parse_toml_string(local_txt, "default_frontend", &local_fe);
        if (!local_fe.empty()) cfg.frontend = local_fe;

        bool local_en = false;
        if (parse_toml_bool(local_txt, "enabled", &local_en)) {
            cfg.enabled_set = true;
            cfg.enabled = local_en;
        }

        std::vector<std::string> local_raw_envs;
        parse_toml_env_sections(local_txt, &local_raw_envs);
        if (!local_raw_envs.empty()) {
            merge_env_submounts(&cfg.env_submounts, normalize_env_submounts(local_raw_envs, repo_root));
        }
    }

    return cfg;
}

bool resolve_entry_mount_point(const fs::path &base_repo,
                               const fs::path &default_store_mount,
                               const RepoCowgitConfig &rcfg,
                               const std::string &entry_id,
                               const std::string &explicit_path,
                               fs::path *mount_point_out,
                               std::string *err_out) {
    if (!mount_point_out) return false;
    if (!explicit_path.empty()) {
        *mount_point_out = normalize_abs_path(explicit_path);
        return true;
    }
    if (!rcfg.mount_base.empty()) {
        const fs::path raw_mb(expand_home_prefix(rcfg.mount_base));
        const fs::path abs_mb = raw_mb.is_absolute()
                                    ? normalize_abs_path(raw_mb)
                                    : normalize_abs_path(base_repo / raw_mb);
        if (is_same_or_subpath(abs_mb, base_repo)) {
            if (err_out) {
                *err_out = "mount_base cannot be inside base_repo "
                           "(would cause recursive overlay mount); use a sibling path like '../_cowgit_mounts': " +
                           to_generic_string(abs_mb);
            }
            return false;
        }
        std::error_code ec;
        fs::create_directories(abs_mb, ec);
        if (ec) {
            if (err_out) *err_out = "failed creating mount_base directory: " + ec.message();
            return false;
        }
        *mount_point_out = abs_mb / entry_id;
        return true;
    }
    *mount_point_out = default_store_mount;
    return true;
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

std::vector<std::string> normalize_env_submounts(const std::vector<std::string> &raw_specs,
                                                 const fs::path &base_repo) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen_prefixes;
    for (const auto &raw : raw_specs) {
        const std::size_t eq = raw.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 >= raw.size()) continue;
        std::string prefix = trim(raw.substr(0, eq));
        std::string src_raw = trim(raw.substr(eq + 1));
        for (char &c : prefix) {
            if (c == '\\') c = '/';
        }
        while (!prefix.empty() && prefix.front() == '/') prefix.erase(prefix.begin());
        while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
        if (prefix.empty() || prefix == "." || prefix == ".git" || prefix.rfind(".git/", 0) == 0) continue;
        if (prefix.find("..") != std::string::npos) continue;

        src_raw = expand_home_prefix(src_raw);
        if (src_raw.empty()) continue;
        const fs::path sp(src_raw);
        const fs::path abs_src = (sp.is_absolute() || base_repo.empty())
                                     ? normalize_abs_path(sp)
                                     : normalize_abs_path(base_repo / sp);
        std::error_code ec;
        if (!fs::exists(abs_src, ec)) continue;
        if (seen_prefixes.insert(prefix).second) {
            out.push_back(prefix + "=" + to_generic_string(abs_src));
        }
    }
    return out;
}

} // namespace cowgit
