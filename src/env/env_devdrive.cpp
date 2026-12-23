#include "env_devdrive.h"

#include <fstream>
#include <sstream>

namespace plyfs_env {

namespace {
#if !defined(_WIN32) && !defined(__APPLE__)
std::string detect_linux_fstype(const fs::path &target) {
    std::error_code ec;
    fs::path p = fs::weakly_canonical(target, ec);
    if (ec) p = fs::absolute(target);
    std::string ps = to_generic_utf8(p);

    std::ifstream in("/proc/mounts");
    if (!in) return "unknown";
    std::string line;
    size_t best_len = 0;
    std::string best_fs = "unknown";
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string dev, mp, fstype;
        if (!(iss >> dev >> mp >> fstype)) continue;
        bool match = (ps == mp) || (mp == "/") || starts_with(ps, mp + "/");
        if (match && mp.size() > best_len) {
            best_len = mp.size();
            best_fs = fstype;
        }
    }
    return best_fs;
}
#endif
}  // namespace

Json devdrive_status(const fs::path &path) {
    std::error_code ec;
    fs::path p = fs::weakly_canonical(path, ec);
    if (ec) p = fs::absolute(path);

    std::string os = os_name_lower();
    std::string arch = arch_name_lower();
    std::string filesystem = "unknown";
    bool reflink = false;
    std::string api = "fuse3_cow_overlay";
    std::string profile = "fuse3_overlay_plus_slab_auto_park";

#if defined(_WIN32)
    filesystem = "refs_or_ntfs";
    reflink = true;
    api = "FSCTL_DUPLICATE_EXTENTS_TO_FILE (ReFS Dev Drive)";
    profile = "refs_devdrive_plus_virtual_slab_auto_park";
#elif defined(__APPLE__)
    filesystem = "apfs";
    reflink = true;
    api = "clonefile(2)";
    profile = "apfs_clonefile_plus_auto_park";
#else
    filesystem = detect_linux_fstype(p);
    if (filesystem == "xfs" || filesystem == "btrfs" ||
        filesystem == "bcachefs" || filesystem == "ocfs2") {
        reflink = true;
        api = "ioctl(FICLONE / FIDEDUPERANGE)";
        profile = "xfs_reflink_plus_slab_auto_park";
    } else {
        reflink = false;
        api = "fuse3_cow_overlay";
        profile = "fuse3_overlay_plus_slab_auto_park";
    }
#endif

    Json res = Json::object();
    res.set("ok", true);
    res.set("path", path_utf8(p));
    res.set("os", os);
    res.set("arch", arch);
    res.set("filesystem", filesystem);
    res.set("reflink_capable", reflink);
    res.set("native_clone_api", api);
    res.set("recommended_profile", profile);
    return res;
}

Json devdrive_plan(const fs::path &path, int slab_kib, int idle_days, int quota_gib) {
    Json st = devdrive_status(path);
    std::string rec = st.get("recommended_profile")->as_string();

    Json hot_small = Json::object();
    hot_small.set("threshold_kib", slab_kib);
    hot_small.set("engine", "PlyFS SlabUpper / PLYIDX02");
    hot_small.set("benefit", "Avoids small-file inode/MFT amplification on node_modules and .venv");

    Json hot_large = Json::object();
    hot_large.set("threshold_kib", slab_kib);
    hot_large.set("engine", st.get("native_clone_api")->as_string());
    hot_large.set("benefit", "Zero-copy CoW clones and block dedup for JAR/APK/wheel/binary artifacts");

    Json cold = Json::object();
    cold.set("idle_days", idle_days);
    cold.set("format", "squashfs-zstd");
    cold.set("soft_quota_gib", quota_gib);

    Json tiers = Json::object();
    tiers.set("hot_small_files", std::move(hot_small));
    tiers.set("hot_large_files", std::move(hot_large));
    tiers.set("cold_auto_park", std::move(cold));

    Json env_vars = Json::object();
    env_vars.set("npm_config_cache", "D:\\packages\\npm");
    env_vars.set("CARGO_HOME", "D:\\packages\\cargo");
    env_vars.set("PIP_CACHE_DIR", "D:\\packages\\pip");

    Json win_hints = Json::object();
    win_hints.set("volume_fs", "ReFS (Windows Dev Drive)");
    win_hints.set("defender_mode", "performance_async_av");
    win_hints.set("env_vars", std::move(env_vars));

    std::string toml =
        "[env.devdrive]\n"
        "profile = " + json_quote(rec) + "\n"
        "slab_threshold_kib = " + std::to_string(slab_kib) + "\n"
        "auto_park_idle_days = " + std::to_string(idle_days) + "\n"
        "soft_quota_gib = " + std::to_string(quota_gib) + "\n"
        "cold_format = \"squashfs-zstd\"\n";

    Json res = Json::object();
    res.set("ok", true);
    res.set("status", std::move(st));
    res.set("hybrid_tiers", std::move(tiers));
    res.set("windows_devdrive_hints", std::move(win_hints));
    res.set("toml_snippet", toml);
    return res;
}

}  // namespace plyfs_env
