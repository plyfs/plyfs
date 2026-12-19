#pragma once

/**
 * @file unmount_dump.h
 * @brief Pure cross-platform helpers for RAM-disk unmount confirmation and `--dump-to <dir>` export.
 *
 * Kept strictly scoped to `unmount` (separate from Uninstall). Zero driver/service dependencies.
 */

#include <cctype>
#include <cstdint>
#include <filesystem>
#include <istream>
#include <ostream>
#include <string>

namespace plyfs::unmount_dump {

enum class RamdiskUnmountAction {
    Proceed,
    DumpAndProceed,
    Cancel,
};

struct DumpResult {
    bool ok = false;
    uint64_t files_copied = 0;
    uint64_t dirs_created = 0;
    uint64_t bytes_copied = 0;
    std::string error;
};

namespace detail {

inline std::string to_lower_ascii(const std::string &s) {
    std::string out = s;
    for (char &c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

inline std::string trim_ascii(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

inline bool starts_with(const std::string &s, const char *prefix) {
    return s.rfind(prefix, 0) == 0;
}

inline bool contains(const std::string &s, const char *needle) {
    return s.find(needle) != std::string::npos;
}

inline bool is_path_inside_or_equal(const std::filesystem::path &child,
                                     const std::filesystem::path &parent) {
    std::error_code ec;
    const auto c_norm = std::filesystem::weakly_canonical(child, ec);
    if (ec) return false;
    const auto p_norm = std::filesystem::weakly_canonical(parent, ec);
    if (ec) return false;
    auto c_it = c_norm.begin();
    auto p_it = p_norm.begin();
    for (; p_it != p_norm.end(); ++p_it, ++c_it) {
        if (c_it == c_norm.end()) return false;
        if (*c_it != *p_it) return false;
    }
    return true;
}

} // namespace detail

/// Heuristic detection for RAM-backed / volatile mounts (memfs, ramfs, ramdisk, tmpfs).
inline bool is_ram_backed_hint(const std::string &source,
                               const std::string &upper_mode = {},
                               const std::string &mount_point = {}) {
    const std::string u = detail::to_lower_ascii(detail::trim_ascii(upper_mode));
    if (u == "ram" || u == "mem" || u == "memfs" || u == "ramfs" || u == "ramdisk" || u == "tmpfs") {
        return true;
    }

    const std::string s = detail::to_lower_ascii(detail::trim_ascii(source));
    if (detail::starts_with(s, "mem://") ||
        detail::starts_with(s, "ram://") ||
        detail::starts_with(s, "ramdisk://") ||
        detail::starts_with(s, "tmpfs://") ||
        detail::starts_with(s, "memfs:") ||
        detail::starts_with(s, "ramfs:") ||
        s == "memfs" || s == "ramfs" || s == "ramdisk" || s == "tmpfs") {
        return true;
    }
    if (detail::contains(s, "#backend=memfs") ||
        detail::contains(s, "#backend=ramfs") ||
        detail::contains(s, "#backend=ramdisk") ||
        detail::contains(s, "#backend=tmpfs")) {
        return true;
    }

    (void)mount_point;
    return false;
}

/// Decides how to proceed when unmounting a mount that may be RAM-backed.
/// - Non-RAM mounts always proceed without prompting.
/// - `--dump-to <dir>` always dumps before unmounting.
/// - `-f` / `--force` skips confirmation and proceeds immediately.
/// - Non-interactive stdin without `--dump-to` or `-f` cancels safely to avoid accidental data loss.
inline RamdiskUnmountAction decide_ramdisk_unmount_action(bool is_ram_backed,
                                                          bool force_skip,
                                                          bool has_dump_dir,
                                                          bool interactive_tty,
                                                          std::istream &in,
                                                          std::ostream &out,
                                                          std::string *prompted_dump_dir_out,
                                                          bool zh) {
    if (prompted_dump_dir_out) prompted_dump_dir_out->clear();
    if (!is_ram_backed) return RamdiskUnmountAction::Proceed;
    if (has_dump_dir) return RamdiskUnmountAction::DumpAndProceed;
    if (force_skip) return RamdiskUnmountAction::Proceed;

    if (!interactive_tty) {
        if (zh) {
            out << "检测到 RAM 盘/内存挂载；非交互模式下已取消卸载以防数据丢失。\n"
                << "请使用 `--dump-to <目录>` 先导出数据，或加 `-f` / `--force` 确认丢弃并卸载。\n";
        } else {
            out << "Detected RAM-backed mount; aborting unmount in non-interactive mode to prevent data loss.\n"
                << "Pass `--dump-to <dir>` to export contents first, or `-f` / `--force` to discard and unmount.\n";
        }
        return RamdiskUnmountAction::Cancel;
    }

    if (zh) {
        out << "警告: 即将卸载 RAM 盘/内存挂载，未导出的内存数据将丢失！\n"
            << "请选择操作: [d <导出目录>] 先导出再卸载 / [y] 丢弃并卸载 / [n] 取消 (默认 n): ";
    } else {
        out << "Warning: Unmounting a RAM-backed mount will discard unsaved in-memory data!\n"
            << "Choose action: [d <dir>] dump then unmount / [y] discard & unmount / [n] cancel (default n): ";
    }
    out.flush();

    std::string line;
    if (!std::getline(in, line)) {
        return RamdiskUnmountAction::Cancel;
    }
    line = detail::trim_ascii(line);
    if (line.empty()) return RamdiskUnmountAction::Cancel;

    const std::string low = detail::to_lower_ascii(line);
    if (low == "y" || low == "yes") {
        return RamdiskUnmountAction::Proceed;
    }
    if (low.size() > 2 && low[0] == 'd' && std::isspace(static_cast<unsigned char>(low[1]))) {
        std::string dir = detail::trim_ascii(line.substr(2));
        if (!dir.empty()) {
            if (prompted_dump_dir_out) *prompted_dump_dir_out = dir;
            return RamdiskUnmountAction::DumpAndProceed;
        }
    }
    return RamdiskUnmountAction::Cancel;
}

/// Safely copies all regular files and directories from `mount_dir` to `dump_dir` before unmount.
/// Rejects empty paths, missing mount directories, and dumping into a subdirectory of `mount_dir`.
inline DumpResult dump_mount_directory(const std::filesystem::path &mount_dir,
                                       const std::filesystem::path &dump_dir) {
    namespace fs = std::filesystem;
    DumpResult res;
    if (mount_dir.empty()) {
        res.error = "mount directory is empty";
        return res;
    }
    if (dump_dir.empty()) {
        res.error = "dump directory is empty";
        return res;
    }
    std::error_code ec;
    if (!fs::is_directory(mount_dir, ec)) {
        res.error = "mount directory does not exist or is not accessible: " + mount_dir.string();
        return res;
    }
    if (detail::is_path_inside_or_equal(dump_dir, mount_dir)) {
        res.error = "dump directory cannot be inside or equal to mount directory: " + dump_dir.string();
        return res;
    }

    fs::create_directories(dump_dir, ec);
    if (ec) {
        res.error = "failed to create dump directory '" + dump_dir.string() + "': " + ec.message();
        return res;
    }

    for (auto it = fs::recursive_directory_iterator(
             mount_dir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        const fs::path src = it->path();
        std::error_code rel_ec;
        const fs::path rel = fs::relative(src, mount_dir, rel_ec);
        if (rel_ec || rel.empty()) continue;

        const fs::path dst = dump_dir / rel;
        if (it->is_directory(rel_ec)) {
            fs::create_directories(dst, rel_ec);
            if (!rel_ec) {
                ++res.dirs_created;
            }
        } else if (it->is_regular_file(rel_ec)) {
            fs::create_directories(dst.parent_path(), rel_ec);
            if (rel_ec) {
                res.error = "failed to create parent directory for '" + dst.string() + "': " + rel_ec.message();
                return res;
            }
            const uint64_t sz = it->file_size(rel_ec);
            rel_ec.clear();
            fs::copy_file(src, dst, fs::copy_options::overwrite_existing, rel_ec);
            if (rel_ec) {
                res.error = "failed to copy '" + src.string() + "' -> '" + dst.string() + "': " + rel_ec.message();
                return res;
            }
            ++res.files_copied;
            res.bytes_copied += sz;
        }
    }
    if (ec) {
        res.error = "error enumerating mount directory '" + mount_dir.string() + "': " + ec.message();
        return res;
    }

    res.ok = true;
    return res;
}

} // namespace plyfs::unmount_dump
