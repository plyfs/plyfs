#include "env_dedup.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <ctime>
#include <set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace plyfs_env {

std::vector<std::pair<uint64_t, uint64_t>> compute_refs_aligned_chunks(
    uint64_t file_size,
    uint64_t cluster_size,
    uint64_t max_chunk) {
    std::vector<std::pair<uint64_t, uint64_t>> chunks;
    if (file_size == 0 || cluster_size == 0) return chunks;
    uint64_t aligned_max = std::max(cluster_size, (max_chunk / cluster_size) * cluster_size);
    uint64_t offset = 0;
    while (offset < file_size) {
        uint64_t rem = file_size - offset;
        uint64_t chunk = std::min(rem, aligned_max);
        uint64_t aligned_chunk = ((chunk + cluster_size - 1) / cluster_size) * cluster_size;
        chunks.emplace_back(offset, aligned_chunk);
        offset += chunk;
    }
    return chunks;
}

namespace {
#if defined(__linux__)
constexpr unsigned long kFiDedupeRange = 0xC0189436UL;
constexpr int32_t kFileDedupeRangeSame = 0;

struct LinuxDedupeInfo {
    int64_t dest_fd;
    uint64_t dest_offset;
    uint64_t bytes_deduped;
    int32_t status;
    uint32_t reserved;
};

struct LinuxDedupeRange {
    uint64_t src_offset;
    uint64_t src_length;
    uint16_t dest_count;
    uint16_t reserved1;
    uint32_t reserved2;
    LinuxDedupeInfo info[1];
};

std::pair<uint64_t, int> dedupe_pair_linux(const fs::path &src, const fs::path &dst, uint64_t size) {
    int sfd = ::open(src.c_str(), O_RDONLY);
    if (sfd < 0) return {0, errno};
    int dfd = ::open(dst.c_str(), O_RDWR);
    if (dfd < 0) {
        int e = errno;
        ::close(sfd);
        return {0, e};
    }

    uint64_t total_saved = 0;
    uint64_t offset = 0;
    int err = 0;
    while (offset < size) {
        uint64_t chunk = std::min<uint64_t>(size - offset, kDedupMaxChunkBytes);
        LinuxDedupeRange req{};
        req.src_offset = offset;
        req.src_length = chunk;
        req.dest_count = 1;
        req.info[0].dest_fd = dfd;
        req.info[0].dest_offset = offset;
        if (::ioctl(sfd, kFiDedupeRange, &req) != 0) {
            err = errno;
            break;
        }
        if (req.info[0].status == kFileDedupeRangeSame) {
            total_saved += req.info[0].bytes_deduped;
        } else if (req.info[0].status < 0) {
            err = -req.info[0].status;
            break;
        } else {
            // DIFFERS
            break;
        }
        offset += chunk;
    }
    ::close(dfd);
    ::close(sfd);
    return {total_saved, err};
}
#endif

#if defined(_WIN32)
std::pair<uint64_t, int> dedupe_pair_windows(const fs::path &src, const fs::path &dst, uint64_t size) {
    std::wstring root_w = src.root_path().wstring();
    if (root_w.empty()) return {0, EOPNOTSUPP};
    if (root_w.back() != L'\\') root_w.push_back(L'\\');

    wchar_t fs_name[64]{};
    if (!GetVolumeInformationW(root_w.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs_name, 64)) {
        return {0, EOPNOTSUPP};
    }
    std::wstring fs_upper(fs_name);
    for (auto &ch : fs_upper) ch = static_cast<wchar_t>(towupper(ch));
    if (fs_upper != L"REFS") {
        return {0, EOPNOTSUPP};
    }

    DWORD spc = 0, bps = 0, fc = 0, tc = 0;
    if (!GetDiskFreeSpaceW(root_w.c_str(), &spc, &bps, &fc, &tc) || spc == 0 || bps == 0) {
        return {0, EIO};
    }
    uint64_t cluster_size = static_cast<uint64_t>(spc) * static_cast<uint64_t>(bps);

    // Re-verify exact content match before cloning
    if (blake2b_hex_file(src, 32) != blake2b_hex_file(dst, 32)) {
        return {0, 0};
    }

    HANDLE hs = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hs == INVALID_HANDLE_VALUE) return {0, EACCES};
    HANDLE hd = CreateFileW(dst.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hd == INVALID_HANDLE_VALUE) {
        CloseHandle(hs);
        return {0, EACCES};
    }

    DWORD src_attrs = GetFileAttributesW(src.c_str());
    if (src_attrs != INVALID_FILE_ATTRIBUTES && (src_attrs & FILE_ATTRIBUTE_SPARSE_FILE)) {
        DWORD br = 0;
        DeviceIoControl(hd, kFsctlSetSparse, nullptr, 0, nullptr, 0, &br, nullptr);
    }

    auto chunks = compute_refs_aligned_chunks(size, cluster_size, kDedupMaxChunkBytes);
    int err = 0;
    for (const auto &ch : chunks) {
        DuplicateExtentsData req{};
        req.file_handle = hs;
        req.source_file_offset = static_cast<int64_t>(ch.first);
        req.target_file_offset = static_cast<int64_t>(ch.first);
        req.byte_count = static_cast<int64_t>(ch.second);
        DWORD br = 0;
        if (!DeviceIoControl(hd, kFsctlDuplicateExtentsToFile, &req, sizeof(req),
                             nullptr, 0, &br, nullptr)) {
            DWORD gle = GetLastError();
            if (gle == 50 || gle == 1) err = EOPNOTSUPP;
            else err = static_cast<int>(gle);
            break;
        }
    }

    CloseHandle(hd);
    CloseHandle(hs);
    return {err == 0 ? size : 0, err};
}
#endif
}  // namespace

Json dedup_directory(const DedupOptions &opts) {
    auto t0 = std::chrono::steady_clock::now();
    std::error_code ec;
    fs::path root = fs::weakly_canonical(opts.target, ec);
    if (ec) root = fs::absolute(opts.target);
    if (!fs::is_directory(root, ec)) {
        throw EnvError("dedup target is not a directory: " + path_utf8(root));
    }

    double now = static_cast<double>(std::time(nullptr));
    uint64_t scanned = 0, skipped_small = 0, skipped_cooldown = 0, skipped_hardlink = 0;

    std::set<std::pair<uint64_t, uint64_t>> seen_inodes;
    std::map<std::pair<uint64_t, uint64_t>, std::vector<fs::path>> size_buckets;

    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code sec;
        auto st = fs::symlink_status(it->path(), sec);
        if (sec || fs::is_symlink(st) || !fs::is_regular_file(st)) continue;
        ++scanned;

        uint64_t dev = 0, ino = 0, sz = 0;
        double mtime = 0.0;
#ifdef _WIN32
        sz = fs::file_size(it->path(), sec);
        auto ft = fs::last_write_time(it->path(), sec);
        auto age = std::chrono::duration<double>(fs::file_time_type::clock::now() - ft).count();
        mtime = now - age;
        BY_HANDLE_FILE_INFORMATION bhfi{};
        HANDLE hf = CreateFileW(it->path().c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            if (GetFileInformationByHandle(hf, &bhfi)) {
                dev = bhfi.dwVolumeSerialNumber;
                ino = (uint64_t(bhfi.nFileIndexHigh) << 32) | uint64_t(bhfi.nFileIndexLow);
            }
            CloseHandle(hf);
        }
#else
        struct stat pst{};
        if (::lstat(it->path().c_str(), &pst) != 0) continue;
        dev = static_cast<uint64_t>(pst.st_dev);
        ino = static_cast<uint64_t>(pst.st_ino);
        sz = static_cast<uint64_t>(pst.st_size);
        mtime = static_cast<double>(pst.st_mtime);
#endif
        if (sz < opts.min_size) {
            ++skipped_small;
            continue;
        }
        if (opts.cooldown_sec > 0.0 && (now - mtime) < opts.cooldown_sec) {
            ++skipped_cooldown;
            continue;
        }
        if (ino != 0 && !seen_inodes.insert({dev, ino}).second) {
            ++skipped_hardlink;
            continue;
        }
        size_buckets[{dev, sz}].push_back(it->path());
    }

    uint64_t duplicate_groups = 0, deduped_files = 0, saved_bytes = 0;
    bool unsupported_fs = false;
    std::vector<std::string> errors;

    for (auto &kv : size_buckets) {
        if (kv.second.size() < 2) continue;
        uint64_t sz = kv.first.second;
        std::map<std::string, std::vector<fs::path>> by_hash;
        for (const auto &fp : kv.second) {
            try {
                by_hash[blake2b_hex_file(fp, 32)].push_back(fp);
            } catch (const std::exception &e) {
                if (errors.size() < 10) errors.push_back(path_utf8(fp.filename()) + ": " + e.what());
            }
        }
        for (auto &hkv : by_hash) {
            auto &group = hkv.second;
            if (group.size() < 2) continue;
            std::sort(group.begin(), group.end());
            ++duplicate_groups;
            const fs::path &src = group[0];
            for (size_t i = 1; i < group.size(); ++i) {
                const fs::path &dst = group[i];
                if (opts.dry_run) {
                    ++deduped_files;
                    saved_bytes += sz;
                    continue;
                }
                if (unsupported_fs) break;
                uint64_t saved = 0;
                int err = EOPNOTSUPP;
#if defined(__linux__)
                auto r = dedupe_pair_linux(src, dst, sz);
                saved = r.first;
                err = r.second;
#elif defined(_WIN32)
                auto r = dedupe_pair_windows(src, dst, sz);
                saved = r.first;
                err = r.second;
#else
                err = EOPNOTSUPP;
#endif
                if (err == 0 && saved > 0) {
                    ++deduped_files;
                    saved_bytes += saved;
                } else if (err == EOPNOTSUPP || err == ENOTSUP || err == EXDEV) {
                    unsupported_fs = true;
                } else if (err != 0 && errors.size() < 10) {
                    errors.push_back(path_utf8(dst.filename()) + ": errno=" + std::to_string(err));
                }
            }
        }
    }

    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();

    Json errs = Json::array();
    for (const auto &e : errors) errs.push_back(e);

    Json res = Json::object();
    res.set("ok", true);
    res.set("root", path_utf8(root));
    res.set("platform", platform_system_name());
    res.set("dry_run", opts.dry_run);
    res.set("cooldown_sec", opts.cooldown_sec);
    res.set("min_size", opts.min_size);
    res.set("scanned", scanned);
    res.set("skipped_small", skipped_small);
    res.set("skipped_cooldown", skipped_cooldown);
    res.set("skipped_hardlink", skipped_hardlink);
    res.set("duplicate_groups", duplicate_groups);
    res.set("deduped_files", deduped_files);
    res.set("saved_bytes", saved_bytes);
    res.set("unsupported_fs", unsupported_fs);
    res.set("errors", std::move(errs));
    res.set("elapsed_ms", static_cast<int64_t>(elapsed_ms));
    return res;
}

}  // namespace plyfs_env
