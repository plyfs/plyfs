/**
 * @file cowgit_profiles.cpp
 *
 * Built-in declarative Ecosystem Profiles (Rust, Node/TS, Python, CMake, Go)
 * and lockfile-hash-keyed `plyfs env` auto-resolution (Phase 2 & Phase 3).
 */

#include "cowgit_profiles.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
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

// Compact FIPS 180-4 SHA-256 implementation (zero external deps).
class Sha256Ctx {
public:
    void update(const std::uint8_t *data, std::size_t len) {
        for (std::size_t i = 0; i < len; ++i) {
            buf_[buf_len_++] = data[i];
            if (buf_len_ == 64) {
                compress(buf_);
                bit_len_ += 512;
                buf_len_ = 0;
            }
        }
    }

    std::string final_hex() {
        const std::uint64_t total_bits = bit_len_ + static_cast<std::uint64_t>(buf_len_) * 8u;
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56) {
            while (buf_len_ < 64) buf_[buf_len_++] = 0;
            compress(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56) buf_[buf_len_++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf_[buf_len_++] = static_cast<std::uint8_t>((total_bits >> (i * 8)) & 0xffu);
        }
        compress(buf_);

        char hex[65];
        for (std::size_t i = 0; i < 8; ++i) {
            std::snprintf(hex + i * 8, 9, "%08x", h_[i]);
        }
        hex[64] = '\0';
        return std::string(hex, 64);
    }

private:
    static inline std::uint32_t rotr(std::uint32_t x, std::uint32_t n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const std::uint8_t block[64]) {
        static constexpr std::uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        std::uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    std::uint32_t h_[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::uint8_t buf_[64]{};
    std::size_t buf_len_ = 0;
    std::uint64_t bit_len_ = 0;
};

bool lookup_lockindex_entry(const fs::path &store_root,
                            const std::string &sha256_hex,
                            std::string *source_path_out,
                            std::string *mount_target_out,
                            std::string *env_name_out) {
    if (store_root.empty() || sha256_hex.size() != 64) return false;
    std::error_code ec;

    auto try_parse_json = [&](const fs::path &jp, bool require_sha_match) -> bool {
        std::string txt;
        if (!read_text_file(jp, &txt)) return false;
        if (require_sha_match) {
            std::string file_sha;
            if (!json::get_string(txt, "lockfile_sha256", &file_sha) || file_sha != sha256_hex) {
                return false;
            }
        }
        std::string src;
        if (!json::get_string(txt, "source_path", &src) || src.empty()) {
            json::get_string(txt, "image_path", &src);
        }
        if (src.empty() || !fs::exists(fs::path(src), ec)) return false;
        if (source_path_out) *source_path_out = src;
        std::string mt;
        if (json::get_string(txt, "mount_target", &mt) && !mt.empty() && mount_target_out) {
            *mount_target_out = mt;
        }
        std::string nm;
        if (json::get_string(txt, "name", &nm) && env_name_out) {
            *env_name_out = nm;
        }
        return true;
    };

    // Primary O(1) lookup: <env_store>/lockindex/<sha256>.json
    const fs::path direct = store_root / "lockindex" / (sha256_hex + ".json");
    if (fs::is_regular_file(direct, ec) && try_parse_json(direct, false)) {
        return true;
    }

    // Fallback scan: <env_store>/*.json captured by plyfs-env.py with lockfile_sha256
    if (fs::is_directory(store_root, ec)) {
        for (const auto &de : fs::directory_iterator(store_root, ec)) {
            if (!de.is_regular_file(ec)) continue;
            if (de.path().extension() != ".json") continue;
            if (try_parse_json(de.path(), true)) return true;
        }
    }
    return false;
}

} // namespace

std::string sha256_hex_bytes(const void *data, std::size_t len) {
    Sha256Ctx ctx;
    if (data && len > 0) {
        ctx.update(static_cast<const std::uint8_t *>(data), len);
    }
    return ctx.final_hex();
}

bool sha256_hex_file(const fs::path &path, std::string *hex_out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    Sha256Ctx ctx;
    std::array<char, 16384> buf{};
    while (ifs) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = ifs.gcount();
        if (n > 0) {
            ctx.update(reinterpret_cast<const std::uint8_t *>(buf.data()),
                       static_cast<std::size_t>(n));
        }
    }
    if (hex_out) *hex_out = ctx.final_hex();
    return true;
}

fs::path default_env_store_root() {
    if (const char *env_dir = std::getenv("PLYFS_ENV_STORE"); env_dir && *env_dir) {
        return normalize_abs_path(fs::path(env_dir));
    }
    const fs::path home = get_user_home_dir();
    if (home.empty()) return {};
    return normalize_abs_path(home / ".plyfs" / "store" / "env");
}

bool register_lockfile_env(const fs::path &source_path,
                           const fs::path &lockfile_path,
                           const std::string &mount_target,
                           const std::string &name,
                           std::string *sha256_out,
                           fs::path *index_file_out,
                           std::string *err_out) {
    std::error_code ec;
    const fs::path abs_src = normalize_abs_path(source_path);
    if (!fs::exists(abs_src, ec)) {
        if (err_out) *err_out = "env source path does not exist: " + abs_src.string();
        return false;
    }
    const fs::path abs_lock = normalize_abs_path(lockfile_path);
    if (!fs::is_regular_file(abs_lock, ec)) {
        if (err_out) *err_out = "lockfile does not exist: " + abs_lock.string();
        return false;
    }
    std::string sha256;
    if (!sha256_hex_file(abs_lock, &sha256)) {
        if (err_out) *err_out = "failed reading lockfile: " + abs_lock.string();
        return false;
    }

    std::string norm_mount = mount_target;
    for (char &c : norm_mount) {
        if (c == '\\') c = '/';
    }
    while (!norm_mount.empty() && norm_mount.front() == '/') norm_mount.erase(norm_mount.begin());
    while (!norm_mount.empty() && norm_mount.back() == '/') norm_mount.pop_back();
    if (norm_mount.empty()) {
        // Infer default mount_target from lockfile name if recognized.
        const std::string lname = abs_lock.filename().string();
        for (const auto &prof : builtin_profiles()) {
            for (const auto &lb : prof.lockfile_bindings) {
                if (lname == lb.first && lb.second[0] != '\0') {
                    norm_mount = lb.second;
                    break;
                }
            }
            if (!norm_mount.empty()) break;
        }
        if (norm_mount.empty() && fs::is_directory(abs_src, ec)) {
            norm_mount = abs_src.filename().string();
        }
    }
    if (norm_mount.empty() || norm_mount == "." || norm_mount == ".git" ||
        norm_mount.find("..") != std::string::npos || norm_mount.find('=') != std::string::npos) {
        if (err_out) *err_out = "invalid or missing --mount target for lockfile env registration";
        return false;
    }

    const fs::path store = default_env_store_root();
    if (store.empty()) {
        if (err_out) *err_out = "cannot resolve PlyFS env store root (set PLYFS_ENV_STORE)";
        return false;
    }
    const fs::path idx_dir = store / "lockindex";
    fs::create_directories(idx_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating env lockindex dir: " + ec.message();
        return false;
    }

    const std::string env_name = name.empty() ? abs_src.filename().string() : name;
    const fs::path idx_file = idx_dir / (sha256 + ".json");
    std::ostringstream os;
    os << "{\n"
       << "  \"lockfile_sha256\": " << json::quote(sha256) << ",\n"
       << "  \"lockfile_name\": " << json::quote(abs_lock.filename().string()) << ",\n"
       << "  \"mount_target\": " << json::quote(norm_mount) << ",\n"
       << "  \"source_path\": " << json::quote(to_generic_string(abs_src)) << ",\n"
       << "  \"name\": " << json::quote(env_name) << "\n"
       << "}\n";

    if (!write_text_file_atomic(idx_file, os.str(), err_out)) {
        return false;
    }
    if (sha256_out) *sha256_out = sha256;
    if (index_file_out) *index_file_out = idx_file;
    return true;
}

std::vector<LockfileEnvMatch> resolve_auto_env_matches(const fs::path &repo_root,
                                                       const std::string &git_common_dir,
                                                       const std::string &git_ref,
                                                       bool disabled) {
    std::vector<LockfileEnvMatch> out;
    if (disabled || repo_root.empty()) return out;

    const fs::path store = default_env_store_root();
    const bool use_git_ref = (!git_common_dir.empty() && !git_ref.empty() && git_ref != "HEAD");
    std::error_code ec;
    std::unordered_set<std::string> seen_lockfiles;

    for (const auto &prof : builtin_profiles()) {
        for (const auto &lb : prof.lockfile_bindings) {
            const std::string lf = lb.first;
            if (!seen_lockfiles.insert(lf).second) continue;

            std::string sha256;
            if (use_git_ref) {
                auto r = run_process({"git", "--git-dir", git_common_dir, "show", git_ref + ":" + lf});
                if (r.exit_code != 0) continue;
                sha256 = sha256_hex_bytes(r.stdout_str.data(), r.stdout_str.size());
            } else {
                const fs::path lf_path = repo_root / lf;
                if (!fs::is_regular_file(lf_path, ec)) continue;
                if (!sha256_hex_file(lf_path, &sha256)) continue;
            }

            LockfileEnvMatch m;
            m.profile_name = prof.name;
            m.lockfile = lf;
            m.lockfile_sha256 = sha256;
            m.mount_target = lb.second;

            std::string idx_src, idx_mt, idx_name;
            if (lookup_lockindex_entry(store, sha256, &idx_src, &idx_mt, &idx_name)) {
                m.matched = true;
                m.source_path = idx_src;
                if (!idx_mt.empty()) m.mount_target = idx_mt;
                m.env_name = idx_name;
            }
            out.push_back(std::move(m));
        }
    }
    return out;
}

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
