#include "env_profiles.h"
#include "env_rpc.h"

#include <algorithm>
#include <set>

namespace plyfs_env {

namespace {
std::string strip_toml_comment(const std::string &line) {
    bool in_str = false;
    bool esc = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (esc) { esc = false; continue; }
        if (c == '\\' && in_str) { esc = true; continue; }
        if (c == '"') { in_str = !in_str; continue; }
        if (c == '#' && !in_str) return line.substr(0, i);
    }
    return line;
}

std::string key_name_of_line(const std::string &line) {
    std::string code = trim(strip_toml_comment(line));
    auto eq = code.find('=');
    if (eq == std::string::npos) return "";
    return trim(code.substr(0, eq));
}

std::vector<std::string> split_preserving_lines(const std::string &text, std::string &eol_out) {
    eol_out = (text.find("\r\n") != std::string::npos) ? "\r\n" : "\n";
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) {
            std::string l = text.substr(pos);
            if (!l.empty() && l.back() == '\r') l.pop_back();
            lines.push_back(std::move(l));
            break;
        }
        std::string l = text.substr(pos, nl - pos);
        if (!l.empty() && l.back() == '\r') l.pop_back();
        lines.push_back(std::move(l));
        pos = nl + 1;
    }
    return lines;
}

std::string join_lines_eol(const std::vector<std::string> &lines, const std::string &eol) {
    std::string out;
    for (const auto &l : lines) {
        out += l;
        out += eol;
    }
    return out;
}
}  // namespace

fs::path bind_cowgit_toml(
    const fs::path &repo_root,
    const std::string &env_name,
    const std::string &mount_rel,
    const fs::path &image_path) {
    check_env_name(env_name);
    std::string clean_mount = check_mount_path(mount_rel);
    fs::path toml_path = repo_root / ".cowgit.toml";
    if (is_symlink_or_reparse(toml_path)) {
        throw EnvError("refusing to modify symlinked .cowgit.toml");
    }

    std::error_code ec;
    fs::path resolved_img = fs::weakly_canonical(image_path, ec);
    if (ec) resolved_img = fs::absolute(image_path);
    std::string img_str = to_generic_utf8(resolved_img);

    std::string existing;
    if (fs::exists(toml_path, ec)) {
        existing = read_file_bytes(toml_path);
    }

    std::string eol = "\n";
    std::vector<std::string> lines;
    if (!existing.empty()) {
        lines = split_preserving_lines(existing, eol);
    }

    std::string target_hdr = "[env." + env_name + "]";
    std::vector<size_t> matches;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (trim(strip_toml_comment(lines[i])) == target_hdr) {
            matches.push_back(i);
        }
    }
    if (matches.size() > 1) {
        throw EnvError("duplicate section header in .cowgit.toml: " + target_hdr);
    }

    std::string mount_line = "mount = " + json_quote(clean_mount);
    std::string image_line = "image = " + json_quote(img_str);

    if (matches.empty()) {
        if (!lines.empty() && !lines.back().empty()) lines.push_back("");
        lines.push_back(target_hdr);
        lines.push_back(mount_line);
        lines.push_back(image_line);
    } else {
        size_t sec_start = matches[0];
        size_t sec_end = lines.size();
        for (size_t i = sec_start + 1; i < lines.size(); ++i) {
            std::string code = trim(strip_toml_comment(lines[i]));
            if (!code.empty() && code.front() == '[') {
                sec_end = i;
                break;
            }
        }
        std::vector<std::string> kept_body;
        for (size_t i = sec_start + 1; i < sec_end; ++i) {
            std::string k = key_name_of_line(lines[i]);
            if (k == "mount" || k == "path" || k == "image" || k == "source") {
                continue;
            }
            kept_body.push_back(lines[i]);
        }
        std::vector<std::string> rebuilt;
        rebuilt.insert(rebuilt.end(), lines.begin(), lines.begin() + static_cast<ptrdiff_t>(sec_start + 1));
        rebuilt.push_back(mount_line);
        rebuilt.push_back(image_line);
        rebuilt.insert(rebuilt.end(), kept_body.begin(), kept_body.end());
        rebuilt.insert(rebuilt.end(), lines.begin() + static_cast<ptrdiff_t>(sec_end), lines.end());
        lines = std::move(rebuilt);
    }

    atomic_write_string(toml_path, join_lines_eol(lines, eol));
    return toml_path;
}

Json detect_ecosystem_profile(const fs::path &repo_root) {
    std::error_code ec;
    fs::path repo = fs::weakly_canonical(repo_root, ec);
    if (ec) repo = fs::absolute(repo_root);

    Json profiles = Json::array();
    auto has_file = [&](const char *name) {
        return fs::exists(repo / name, ec);
    };

    if (has_file("Cargo.toml")) {
        Json p = Json::object();
        p.set("id", "rust");
        p.set("mode", "scratch_mode");
        Json sp = Json::array();
        sp.push_back("target");
        p.set("scratch_paths", std::move(sp));
        Json hints = Json::object();
        hints.set("CARGO_TARGET_DIR", "~/.cache/cargo-target");
        p.set("env_hints", std::move(hints));
        p.set("guidance", "Use per-worktree --scratch target or shared host CARGO_TARGET_DIR; avoid --share-ignored target on multi-worktree Cargo builds (#48).");
        profiles.push_back(std::move(p));
    }

    if (has_file("pom.xml") || has_file("build.gradle") || has_file("build.gradle.kts")) {
        Json p = Json::object();
        p.set("id", "java");
        p.set("mode", "layered_m2");
        p.set("m2_lower", "~/.m2/repository");
        p.set("m2_upper_policy", "per-worktree-snapshot-isolation");
        Json sp = Json::array();
        sp.push_back("target");
        sp.push_back("build");
        sp.push_back(".gradle");
        p.set("scratch_paths", std::move(sp));
        p.set("guidance", "Layer read-only Release JARs from ~/.m2/repository below per-worktree upper so concurrent -SNAPSHOT builds never poison each other.");
        profiles.push_back(std::move(p));
    }

    if (has_file("package.json")) {
        Json p = Json::object();
        p.set("id", "node");
        p.set("mode", "immutable_cas_submount");
        p.set("submount", "node_modules");
        p.set("registry_proxy", "root-cas-http");
        p.set("guidance", "Seal node_modules into PLYIDX02 + CAS segments or use root CAS registry proxy + reflink dedup.");
        profiles.push_back(std::move(p));
    }

    if (has_file("pyproject.toml") || has_file("requirements.txt") || has_file("uv.lock")) {
        Json p = Json::object();
        p.set("id", "python");
        p.set("mode", "immutable_venv_reflink");
        p.set("submount", ".venv");
        p.set("symlinks", true);
        p.set("guidance", "Index .venv with PLYIDX02 (D/F/L symlinks enabled) and mount read-only lower + thin CoW upper.");
        profiles.push_back(std::move(p));
    }

    std::string archetype = "generic";
    if (profiles.as_array().size() == 1) {
        archetype = profiles.as_array()[0].get("id")->as_string();
    } else if (profiles.as_array().size() >= 2) {
        archetype = "polyglot";
    }

    Json res = Json::object();
    res.set("repo", path_utf8(repo));
    res.set("archetype", archetype);
    res.set("profiles", std::move(profiles));
    return res;
}

fs::path apply_profile_to_cowgit_toml(const fs::path &repo_root, const Json &prof) {
    fs::path toml_path = repo_root / ".cowgit.toml";
    if (is_symlink_or_reparse(toml_path)) {
        throw EnvError("refusing to modify symlinked .cowgit.toml");
    }

    std::vector<std::string> scratch;
    std::set<std::string> seen;
    bool has_rust = false, has_java = false;
    std::string rust_target_dir = "~/.cache/cargo-target";
    std::string java_m2_lower = "~/.m2/repository";

    if (const auto *profs = prof.get("profiles"); profs && profs->is_array()) {
        for (const auto &p : profs->as_array()) {
            std::string id = p.get("id") ? p.get("id")->as_string() : "";
            if (id == "rust") {
                has_rust = true;
                if (const auto *h = p.get("env_hints"); h && h->get("CARGO_TARGET_DIR")) {
                    rust_target_dir = h->get("CARGO_TARGET_DIR")->as_string();
                }
            } else if (id == "java") {
                has_java = true;
                if (const auto *m = p.get("m2_lower")) java_m2_lower = m->as_string();
            }
            if (const auto *sp = p.get("scratch_paths"); sp && sp->is_array()) {
                for (const auto &item : sp->as_array()) {
                    if (seen.insert(item.as_string()).second) {
                        scratch.push_back(item.as_string());
                    }
                }
            }
        }
    }

    std::string archetype = prof.get("archetype") ? prof.get("archetype")->as_string() : "generic";
    std::vector<std::string> block;
    block.push_back("# BEGIN plyfs-env v2 profile");
    block.push_back("[env.v2]");
    block.push_back("archetype = " + json_quote(archetype));
    if (!scratch.empty()) {
        std::string arr = "[";
        for (size_t i = 0; i < scratch.size(); ++i) {
            if (i > 0) arr += ", ";
            arr += json_quote(scratch[i]);
        }
        arr += "]";
        block.push_back("scratch_paths = " + arr);
    }
    if (has_rust) {
        block.push_back("[env.v2.rust]");
        block.push_back("mode = \"scratch_mode\"");
        block.push_back("recommended_cargo_target_dir = " + json_quote(rust_target_dir));
    }
    if (has_java) {
        block.push_back("[env.v2.java]");
        block.push_back("mode = \"layered_m2\"");
        block.push_back("m2_lower = " + json_quote(java_m2_lower));
        block.push_back("snapshot_isolation = true");
    }
    block.push_back("# END plyfs-env v2 profile");

    std::error_code ec;
    std::string existing = fs::exists(toml_path, ec) ? read_file_bytes(toml_path) : "";
    std::string eol = "\n";
    std::vector<std::string> lines;
    if (!existing.empty()) lines = split_preserving_lines(existing, eol);

    int begin_idx = -1, end_idx = -1;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (trim(lines[i]) == "# BEGIN plyfs-env v2 profile") begin_idx = static_cast<int>(i);
        if (trim(lines[i]) == "# END plyfs-env v2 profile" && begin_idx >= 0) {
            end_idx = static_cast<int>(i);
            break;
        }
    }

    if (begin_idx >= 0 && end_idx >= begin_idx) {
        std::vector<std::string> rebuilt;
        rebuilt.insert(rebuilt.end(), lines.begin(), lines.begin() + begin_idx);
        rebuilt.insert(rebuilt.end(), block.begin(), block.end());
        rebuilt.insert(rebuilt.end(), lines.begin() + end_idx + 1, lines.end());
        lines = std::move(rebuilt);
    } else {
        if (!lines.empty() && !lines.back().empty()) lines.push_back("");
        lines.insert(lines.end(), block.begin(), block.end());
    }

    atomic_write_string(toml_path, join_lines_eol(lines, eol));
    return toml_path;
}

Json compute_status(
    const fs::path &target_path,
    const fs::path &store_root,
    bool with_du,
    const std::string &sock_path,
    int limit) {
    std::error_code ec;
    fs::path p = fs::weakly_canonical(target_path, ec);
    if (ec) p = fs::absolute(target_path);

    int env_count = 0;
    if (fs::is_directory(store_root, ec)) {
        for (const auto &ent : fs::directory_iterator(store_root, ec)) {
            if (ent.is_regular_file(ec) && ent.path().extension() == ".json") {
                ++env_count;
            }
        }
    }

    Json res = Json::object();
    res.set("path", path_utf8(p));
    res.set("store", path_utf8(store_root));
    res.set("profile", detect_ecosystem_profile(p));
    res.set("store_envs", env_count);

    if (with_du) {
        uint64_t store_b = physical_dir_bytes(store_root);
        uint64_t path_b = physical_dir_bytes(p);
        Json du = Json::object();
        du.set("store_bytes", store_b);
        du.set("store_human", human_bytes(store_b));
        du.set("path_bytes", path_b);
        du.set("path_human", human_bytes(path_b));
        res.set("du", std::move(du));
    }

    if (!sock_path.empty()) {
        auto ping = control_sock_rpc(sock_path, "PING");
        auto dirty = control_sock_rpc(sock_path, "UPPER_DIRTY_LIST", {{"limit", std::to_string(limit)}});
        Json ping_j = Json::object();
        for (const auto &kv : ping) ping_j.set(kv.first, kv.second);
        uint64_t dirty_total = 0;
        uint64_t dirty_bytes = 0;
        if (dirty.count("total")) {
            try { dirty_total = std::stoull(dirty["total"]); } catch (...) {}
        }
        if (dirty.count("total_bytes")) {
            try { dirty_bytes = std::stoull(dirty["total_bytes"]); } catch (...) {}
        }
        Json ov = Json::object();
        ov.set("ping", std::move(ping_j));
        ov.set("dirty_total", dirty_total);
        ov.set("dirty_bytes", dirty_bytes);
        ov.set("dirty_human", human_bytes(dirty_bytes));
        res.set("overlay", std::move(ov));
    }
    return res;
}

}  // namespace plyfs_env
