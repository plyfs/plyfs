/**
 * @file cowgit_profiles.cpp
 *
 * Built-in declarative Ecosystem Profiles (Rust, Node/TS, Python, CMake, Go).
 */

#include "cowgit_profiles.h"
#include "cowgit_store.h"

#include <algorithm>
#include <unordered_set>

namespace cowgit {

namespace {

struct DeclarativeProfile {
    const char *name;
    std::vector<const char *> markers;
    std::vector<std::pair<const char *, const char *>> lockfile_bindings; // lockfile -> mount_target
    std::vector<const char *> scratch_paths;
    std::vector<std::pair<const char *, const char *>> env_vars;
};

const std::vector<DeclarativeProfile> &builtin_profiles() {
    static const std::vector<DeclarativeProfile> kProfiles = {
        {
            "rust",
            {"Cargo.toml"},
            {{"Cargo.lock", ""}},
            {"target"},
            {{"CARGO_INCREMENTAL", "1"}},
        },
        {
            "node",
            {"package.json"},
            {
                {"pnpm-lock.yaml", "node_modules"},
                {"package-lock.json", "node_modules"},
                {"yarn.lock", "node_modules"},
                {"bun.lock", "node_modules"},
                {"bun.lockb", "node_modules"},
            },
            {".next", ".nuxt", ".turbo", ".vite"},
            {{"NEXT_TELEMETRY_DISABLED", "1"}},
        },
        {
            "python",
            {"pyproject.toml", "requirements.txt", "setup.py", "Pipfile"},
            {
                {"uv.lock", ".venv"},
                {"poetry.lock", ".venv"},
                {"pdm.lock", ".venv"},
                {"requirements.txt", ".venv"},
            },
            {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"},
            {{"PYTHONDONTWRITEBYTECODE", "1"}},
        },
        {
            "cmake",
            {"CMakeLists.txt"},
            {},
            {"build", "cmake-build-debug", "cmake-build-release"},
            {},
        },
        {
            "go",
            {"go.mod"},
            {{"go.sum", ""}},
            {".gocache"},
            {},
        },
    };
    return kProfiles;
}

std::string sanitize_scratch_dirname(const std::string &prefix) {
    std::string out;
    out.reserve(prefix.size());
    for (char c : prefix) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty() || out == "." || out == "..") out = "scratch";
    return out;
}

} // namespace

std::vector<std::string> normalize_scratch_prefixes(const std::vector<std::string> &raw_prefixes) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const auto &raw : raw_prefixes) {
        std::string p = raw;
        for (char &c : p) {
            if (c == '\\') c = '/';
        }
        while (!p.empty() && p.front() == '/') p.erase(p.begin());
        while (!p.empty() && p.back() == '/') p.pop_back();
        if (p.empty() || p == "." || p == ".git" || p.rfind(".git/", 0) == 0) continue;
        if (p.find("..") != std::string::npos) continue;
        if (seen.insert(p).second) {
            out.push_back(std::move(p));
        }
    }
    return out;
}

ProfileDetectionResult detect_ecosystem_profiles(const fs::path &repo_root,
                                                 bool disabled) {
    ProfileDetectionResult res;
    res.disabled = disabled;
    if (disabled || repo_root.empty()) return res;

    std::error_code ec;
    std::unordered_set<std::string> seen_scratch;
    std::unordered_set<std::string> seen_env_keys;

    for (const auto &prof : builtin_profiles()) {
        bool matched = false;
        for (const char *marker : prof.markers) {
            if (fs::exists(repo_root / marker, ec)) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;
        res.matched_profiles.emplace_back(prof.name);
        for (const char *sp : prof.scratch_paths) {
            if (seen_scratch.insert(sp).second) {
                res.scratch_paths.emplace_back(sp);
            }
        }
        for (const auto &lb : prof.lockfile_bindings) {
            EnvBindingHint hint;
            hint.profile_name = prof.name;
            hint.lockfile = lb.first;
            hint.mount_target = lb.second;
            hint.lockfile_present = fs::exists(repo_root / lb.first, ec);
            if (hint.lockfile_present) {
                res.env_bindings.push_back(std::move(hint));
            }
        }
        for (const auto &ev : prof.env_vars) {
            if (seen_env_keys.insert(ev.first).second) {
                res.env_vars.emplace_back(ev.first, ev.second);
            }
        }
    }
    return res;
}

std::vector<std::string> materialize_scratch_submounts(const std::vector<std::string> &prefixes,
                                                       const fs::path &store_dir) {
    std::vector<std::string> out;
    const std::vector<std::string> norm = normalize_scratch_prefixes(prefixes);
    if (norm.empty() || store_dir.empty()) return out;
    const fs::path scratch_root = store_dir / "scratch";
    std::error_code ec;
    fs::create_directories(scratch_root, ec);
    for (const auto &p : norm) {
        const fs::path host_dir = normalize_abs_path(scratch_root / sanitize_scratch_dirname(p));
        fs::create_directories(host_dir, ec);
        out.push_back(p + "=" + to_generic_string(host_dir));
    }
    return out;
}

} // namespace cowgit
