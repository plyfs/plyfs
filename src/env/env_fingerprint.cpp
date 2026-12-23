#include "env_fingerprint.h"
#include "env_devdrive.h"

#include <cstring>

#if defined(__linux__)
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <sys/clonefile.h>
#endif

namespace plyfs_env {

namespace {

std::string detect_os_name() {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "posix";
#endif
}

std::string detect_arch_name() {
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "aarch64";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#else
    return "unknown";
#endif
}

std::string detect_fuse_backend() {
#if defined(_WIN32)
    return "winfsp";
#elif defined(__APPLE__)
    return "apfs-clone";
#elif defined(__linux__)
    std::error_code ec;
    if (fs::exists("/dev/fuse", ec)) return "fuse3";
    return "overlayfs";
#else
    return "none";
#endif
}

bool fs_supports_reflink(const std::string &fs_lower) {
    return fs_lower == "btrfs" || fs_lower == "xfs" || fs_lower == "apfs" ||
           fs_lower == "refs" || fs_lower == "bcachefs" || fs_lower == "zfs";
}

}  // namespace

HostEnvelope probe_host_envelope(const fs::path &probe_path) {
    HostEnvelope env;
    env.os = detect_os_name();
    env.arch = detect_arch_name();
    env.fuse_backend = detect_fuse_backend();
    env.cache_schema_ver = kCacheSchemaVersion;

    std::error_code ec;
    fs::path p = probe_path.empty() ? fs::current_path(ec) : probe_path;
    try {
        Json dd = devdrive_status(p);
        if (const Json *fsj = dd.get("filesystem"); fsj && fsj->is_string()) {
            env.fs_type = fsj->as_string();
        }
    } catch (...) {
        env.fs_type = "unknown";
    }
    std::string fs_low = env.fs_type;
    for (char &c : fs_low) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    env.reflink_support = fs_supports_reflink(fs_low);

    const std::string seed = env.os + "|" + env.arch + "|" + env.fs_type + "|" +
                             (env.reflink_support ? "1" : "0") + "|" +
                             env.fuse_backend + "|v" + std::to_string(env.cache_schema_ver);
    env.config_hash = sha256_hex_bytes(seed.data(), seed.size()).substr(0, 16);
    return env;
}

Json host_envelope_to_json(const HostEnvelope &env) {
    Json o = Json::object();
    o.set("os", env.os);
    o.set("arch", env.arch);
    o.set("fs_type", env.fs_type);
    o.set("reflink_support", env.reflink_support);
    o.set("fuse_backend", env.fuse_backend);
    o.set("cache_schema_ver", env.cache_schema_ver);
    o.set("config_hash", env.config_hash);
    Json chain = Json::array();
    for (CloneStrategy s : recommended_clone_chain(env)) {
        chain.push_back(clone_strategy_name(s));
    }
    o.set("clone_fallback_chain", std::move(chain));
    return o;
}

const char *clone_strategy_name(CloneStrategy s) noexcept {
    switch (s) {
    case CloneStrategy::Overlay: return "overlay";
    case CloneStrategy::Reflink: return "reflink";
    case CloneStrategy::Copy: return "copy";
    }
    return "copy";
}

std::vector<CloneStrategy> recommended_clone_chain(const HostEnvelope &env) {
    std::vector<CloneStrategy> chain;
    if (env.fuse_backend != "none") {
        chain.push_back(CloneStrategy::Overlay);
    }
    if (env.reflink_support) {
        chain.push_back(CloneStrategy::Reflink);
    }
    chain.push_back(CloneStrategy::Copy);
    return chain;
}

bool clone_file_with_fallback(const fs::path &src,
                              const fs::path &dst,
                              CloneStrategy *used_strategy_out,
                              std::string *err_out) {
    std::error_code ec;
    if (!fs::is_regular_file(src, ec)) {
        if (err_out) *err_out = "source file does not exist: " + path_utf8(src);
        return false;
    }
    fs::create_directories(dst.parent_path(), ec);

#if defined(__linux__) && defined(FICLONE)
    {
        int sfd = ::open(src.c_str(), O_RDONLY | O_CLOEXEC);
        if (sfd >= 0) {
            int dfd = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (dfd >= 0) {
                int rc = ::ioctl(dfd, FICLONE, sfd);
                ::close(dfd);
                ::close(sfd);
                if (rc == 0) {
                    if (used_strategy_out) *used_strategy_out = CloneStrategy::Reflink;
                    return true;
                }
                fs::remove(dst, ec);
            } else {
                ::close(sfd);
            }
        }
    }
#elif defined(__APPLE__)
    {
        fs::remove(dst, ec);
        if (::clonefile(src.c_str(), dst.c_str(), 0) == 0) {
            if (used_strategy_out) *used_strategy_out = CloneStrategy::Reflink;
            return true;
        }
    }
#endif

    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        if (err_out) *err_out = "copy fallback failed: " + ec.message();
        return false;
    }
    if (used_strategy_out) *used_strategy_out = CloneStrategy::Copy;
    return true;
}

bool verify_file_sha256_invariant(const fs::path &file_path,
                                  const std::string &expected_sha256_hex,
                                  bool strict,
                                  std::string *actual_hex_out) {
    const std::string actual = sha256_hex_file(file_path);
    if (actual_hex_out) *actual_hex_out = actual;
    const bool ok = (actual == expected_sha256_hex);
    if (!ok && strict) {
        throw EnvError("InvariantGuard SHA-256 mismatch on " + path_utf8(file_path) +
                       " (expected " + expected_sha256_hex + ", got " + actual + ")");
    }
    return ok;
}

}  // namespace plyfs_env
