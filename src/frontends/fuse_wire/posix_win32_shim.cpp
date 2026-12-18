/**
 * @file posix_win32_shim.cpp
 * @brief Pure-MIT Win32 implementation of POSIX filesystem syscalls for Drop-in
 *        FUSE3 programs on Windows (`plyfs_posix_win32.h`).
 */

#ifdef _WIN32

#define PLYFS_FUSE_KEEP_HOST_STAT 1
#define PLYFS_FUSE_NO_POSIX_SHIM  1

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <io.h>
#include <mutex>
#include <sys/stat.h>
#include <string>
#include <unordered_map>
#include <vector>

#include "vfsbridge/plyfs_vfs_c.h"

#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#define DT_DIR     4
#define DT_REG     8
#define DT_LNK     10
#endif

#ifndef LOCK_SH
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
#endif

#ifndef S_IFMT
#define S_IFMT  0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#endif

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

namespace {

constexpr int kLinuxODirectory = 0x010000;
constexpr int kLinuxONofollow  = 0x020000;
constexpr int kLinuxOCloexec   = 0x080000;
constexpr int kLinuxOPath      = 0x200000;

constexpr int kAtFdcwdConst           = -100;
constexpr int kAtSymlinkNofollowConst = 0x100;
constexpr int kAtRemovedirConst       = 0x200;
constexpr int kAtSymlinkFollowConst   = 0x400;
constexpr int kAtEmptyPathConst       = 0x1000;

struct ManagedFdEntry {
    HANDLE raw_handle = INVALID_HANDLE_VALUE;
    std::wstring wpath;
    int flags = 0;
    bool is_o_path = false;
    bool is_dir = false;
    bool is_symlink = false;
    bool cloexec = false;
};

std::mutex &fd_table_mutex() {
    static std::mutex mu;
    return mu;
}

std::unordered_map<int, ManagedFdEntry> &fd_table() {
    static std::unordered_map<int, ManagedFdEntry> tbl;
    return tbl;
}

void fd_table_register(int fd, ManagedFdEntry entry) {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lk(fd_table_mutex());
    fd_table()[fd] = std::move(entry);
}

void fd_table_unregister(int fd) {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lk(fd_table_mutex());
    fd_table().erase(fd);
}

bool fd_table_lookup(int fd, ManagedFdEntry *out) {
    if (fd < 0 || !out) return false;
    std::lock_guard<std::mutex> lk(fd_table_mutex());
    auto it = fd_table().find(fd);
    if (it == fd_table().end()) return false;
    *out = it->second;
    return true;
}

int win32_err_to_errno(DWORD err) noexcept {
    switch (err) {
    case ERROR_SUCCESS:            return 0;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:      return ENOENT;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_PRIVILEGE_NOT_HELD: return EACCES;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:        return EEXIST;
    case ERROR_DIR_NOT_EMPTY:      return ENOTEMPTY;
    case ERROR_DIRECTORY:          return ENOTDIR;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:        return ENOMEM;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:   return ENOSPC;
    case ERROR_WRITE_PROTECT:      return EROFS;
    case ERROR_INVALID_HANDLE:     return EBADF;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME:       return EINVAL;
    case ERROR_FILENAME_EXCED_RANGE: return ENAMETOOLONG;
    case ERROR_NOT_SAME_DEVICE:    return EXDEV;
    case ERROR_NOT_SUPPORTED:      return ENOTSUP;
    default:                       return EIO;
    }
}

int set_win_errno(DWORD err) noexcept {
    errno = win32_err_to_errno(err);
    return -1;
}

bool utf8_to_wide(const char *u8, std::wstring *out) {
    if (!u8 || !out) return false;
    out->clear();
    if (u8[0] == '\0') return true;
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, u8, -1, nullptr, 0);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n - 1));
    ::MultiByteToWideChar(CP_UTF8, 0, u8, -1, &(*out)[0], n);
    return true;
}

std::string wide_to_utf8(const wchar_t *w, int wlen = -1) {
    if (!w || wlen == 0) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w, wlen, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, wlen, &out[0], n, nullptr, nullptr);
    if (wlen < 0 && !out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

bool lookup_fd_wpath(int fd, std::wstring *out_w, ManagedFdEntry *meta_out = nullptr) {
    if (!out_w || fd < 0) {
        errno = EBADF;
        return false;
    }
    ManagedFdEntry meta{};
    if (fd_table_lookup(fd, &meta) && !meta.wpath.empty()) {
        // Verify handle is still the exact same live OS handle in CRT
        const intptr_t raw = ::_get_osfhandle(fd);
        if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
            fd_table_unregister(fd);
            errno = EBADF;
            return false;
        }
        if (meta.raw_handle == INVALID_HANDLE_VALUE ||
            reinterpret_cast<HANDLE>(raw) == meta.raw_handle) {
            *out_w = meta.wpath;
            if (meta_out) *meta_out = std::move(meta);
            return true;
        }
        fd_table_unregister(fd);
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return false;
    }
    std::wstring base(1024u, L'\0');
    DWORD len = ::GetFinalPathNameByHandleW(
        reinterpret_cast<HANDLE>(raw), base.data(), static_cast<DWORD>(base.size()), FILE_NAME_NORMALIZED);
    if (len == 0) {
        set_win_errno(::GetLastError());
        return false;
    }
    if (len >= base.size()) {
        base.resize(len + 1u);
        len = ::GetFinalPathNameByHandleW(
            reinterpret_cast<HANDLE>(raw), base.data(), static_cast<DWORD>(base.size()), FILE_NAME_NORMALIZED);
        if (len == 0) {
            set_win_errno(::GetLastError());
            return false;
        }
    }
    base.resize(len);
    if (base.size() >= 4u && base.compare(0, 4, L"\\\\?\\") == 0) {
        base.erase(0, 4);
    }
    *out_w = std::move(base);
    if (meta_out) {
        meta_out->wpath = *out_w;
    }
    return true;
}

bool try_resolve_proc_fd_path_w(const char *path, std::wstring *out) {
    if (!path || !out) return false;
    const char *num_start = nullptr;
    if (std::strncmp(path, "/proc/self/fd/", 14) == 0) {
        num_start = path + 14;
    } else if (std::strncmp(path, "/proc/", 6) == 0) {
        const char *p = path + 6;
        while (*p >= '0' && *p <= '9') ++p;
        if (p > path + 6 && std::strncmp(p, "/fd/", 4) == 0) {
            num_start = p + 4;
        }
    }
    if (!num_start || *num_start < '0' || *num_start > '9') return false;
    char *endp = nullptr;
    const long fd_val = std::strtol(num_start, &endp, 10);
    if (!endp || (*endp != '\0' && *endp != '/')) return false;

    std::wstring base_w;
    if (!lookup_fd_wpath(static_cast<int>(fd_val), &base_w)) {
        return true; // Matched /proc/self/fd/<n> but fd invalid; errno already EBADF, caller checks out->empty()
    }
    if (*endp == '\0') {
        *out = std::move(base_w);
        return true;
    }
    // Optional trailing subpath after /proc/self/fd/<n>/...
    std::wstring tail_w;
    if (!utf8_to_wide(endp, &tail_w)) {
        errno = EINVAL;
        return true;
    }
    for (wchar_t &c : tail_w) {
        if (c == L'/') c = L'\\';
    }
    while (base_w.size() > 3 && base_w.back() == L'\\') base_w.pop_back();
    *out = base_w + tail_w;
    return true;
}

/**
 * Resolves a POSIX UTF-8 path to a Win32 wide path.
 * Supports Linux `/proc/self/fd/<n>` virtual path resolution and `PLYFS_POSIX_ROOT`
 * rebasing for unmodified Linux passthrough filesystems.
 */
bool resolve_posix_path_w(const char *path, std::wstring *out) {
    if (!path || !out) {
        errno = EINVAL;
        return false;
    }
    out->clear();
    if (try_resolve_proc_fd_path_w(path, out)) {
        return !out->empty();
    }
    std::wstring wpath;
    if (!utf8_to_wide(path, &wpath)) {
        errno = EINVAL;
        return false;
    }
    for (wchar_t &c : wpath) {
        if (c == L'/') c = L'\\';
    }

    const bool is_drive_abs = (wpath.size() >= 2 && wpath[1] == L':');
    const bool is_unc = (wpath.size() >= 2 && wpath[0] == L'\\' && wpath[1] == L'\\');
    if (!is_drive_abs && !is_unc && !wpath.empty() && wpath[0] == L'\\') {
        const DWORD need = ::GetEnvironmentVariableW(L"PLYFS_POSIX_ROOT", nullptr, 0);
        if (need > 1) {
            std::wstring root(need, L'\0');
            const DWORD got = ::GetEnvironmentVariableW(L"PLYFS_POSIX_ROOT", &root[0], need);
            if (got > 0 && got < need) {
                root.resize(got);
                for (wchar_t &c : root) {
                    if (c == L'/') c = L'\\';
                }
                while (root.size() > 3 && root.back() == L'\\') root.pop_back();
                if (wpath == L"\\") {
                    *out = root;
                    return true;
                }
                while (!root.empty() && root.back() == L'\\') root.pop_back();
                *out = root + wpath;
                return true;
            }
        }
    }

    *out = std::move(wpath);
    return true;
}

void filetime_to_timespec(const FILETIME &ft, struct plyfs_fuse_timespec *ts, int64_t *sec_out) noexcept {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100ns) {
        ts->tv_sec = 0;
        ts->tv_nsec = 0;
        if (sec_out) *sec_out = 0;
        return;
    }
    const uint64_t since = uli.QuadPart - kEpochDiff100ns;
    ts->tv_sec = static_cast<int64_t>(since / 10000000ULL);
    ts->tv_nsec = static_cast<int64_t>((since % 10000000ULL) * 100ULL);
    if (sec_out) *sec_out = ts->tv_sec;
}

uint32_t attrs_to_posix_mode(DWORD attrs, bool is_symlink) noexcept {
    if (is_symlink) return S_IFLNK | 0777u;
    const bool ro = (attrs & FILE_ATTRIBUTE_READONLY) != 0;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
        return S_IFDIR | (ro ? 0555u : 0755u);
    }
    return S_IFREG | (ro ? 0444u : 0644u);
}

void fill_stat_from_bhfi(const BY_HANDLE_FILE_INFORMATION &info,
                         bool is_symlink,
                         struct plyfs_fuse_stat *st) noexcept {
    std::memset(st, 0, sizeof(*st));
    const uint64_t fsz = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    const uint64_t ino = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    st->st_dev = info.dwVolumeSerialNumber;
    st->st_ino = ino ? ino : 1ULL;
    st->st_mode = attrs_to_posix_mode(info.dwFileAttributes, is_symlink);
    st->st_nlink = info.nNumberOfLinks ? info.nNumberOfLinks : ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2u : 1u);
    st->st_size = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0LL : static_cast<int64_t>(fsz);
    st->st_blksize = 4096;
    st->st_blocks = (st->st_size + 511LL) / 512LL;
    filetime_to_timespec(info.ftLastAccessTime, &st->st_atim, &st->st_atime_sec);
    filetime_to_timespec(info.ftLastWriteTime, &st->st_mtim, &st->st_mtime_sec);
    filetime_to_timespec(info.ftCreationTime, &st->st_ctim, &st->st_ctime_sec);
}

bool is_reparse_symlink_handle(HANDLE h, DWORD attrs) noexcept {
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return false;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))) {
        return tag.ReparseTag == IO_REPARSE_TAG_SYMLINK ||
               tag.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT;
    }
    return false;
}

} // namespace

struct plyfs_win_dirent {
    uint64_t d_ino;
    int64_t  d_off;
    unsigned char d_type;
    char d_name[260];
};

struct plyfs_win_DIR {
    std::vector<plyfs_win_dirent> entries;
    size_t pos = 0;
    int owned_fd = -1;
    std::wstring dir_wpath;
};

extern "C" {

PLYFS_SDK_API int plyfs_win_open(const char *path, int flags, ...);

static int stat_path_impl(const char *path, struct plyfs_fuse_stat *st, bool follow_symlinks) {
    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;

    DWORD open_flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_symlinks) {
        open_flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    HANDLE h = ::CreateFileW(
        wpath.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        open_flags,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        // Fallback to GetFileAttributesExW if sharing/open failed on root or system volume
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!::GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) {
            return set_win_errno(::GetLastError());
        }
        std::memset(st, 0, sizeof(*st));
        const uint64_t fsz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        st->st_ino = 1ULL;
        st->st_mode = attrs_to_posix_mode(fad.dwFileAttributes, false);
        st->st_nlink = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2u : 1u;
        st->st_size = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0LL : static_cast<int64_t>(fsz);
        st->st_blksize = 4096;
        st->st_blocks = (st->st_size + 511LL) / 512LL;
        filetime_to_timespec(fad.ftLastAccessTime, &st->st_atim, &st->st_atime_sec);
        filetime_to_timespec(fad.ftLastWriteTime, &st->st_mtim, &st->st_mtime_sec);
        filetime_to_timespec(fad.ftCreationTime, &st->st_ctim, &st->st_ctime_sec);
        return 0;
    }

    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = ::GetFileInformationByHandle(h, &info);
    const bool sym = (!follow_symlinks && ok) ? is_reparse_symlink_handle(h, info.dwFileAttributes) : false;
    const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    if (!ok) return set_win_errno(err);

    fill_stat_from_bhfi(info, sym, st);
    return 0;
}

PLYFS_SDK_API int plyfs_win_stat(const char *path, struct plyfs_fuse_stat *st) {
    return stat_path_impl(path, st, true);
}

PLYFS_SDK_API int plyfs_win_lstat(const char *path, struct plyfs_fuse_stat *st) {
    return stat_path_impl(path, st, false);
}

PLYFS_SDK_API int plyfs_win_fstat(int fd, struct plyfs_fuse_stat *st) {
    if (!st) {
        errno = EINVAL;
        return -1;
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(h, &info)) {
        return set_win_errno(::GetLastError());
    }
    fill_stat_from_bhfi(info, is_reparse_symlink_handle(h, info.dwFileAttributes), st);
    return 0;
}

PLYFS_SDK_API int plyfs_win_statvfs(const char *path, struct plyfs_fuse_statvfs *st) {
    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;

    ULARGE_INTEGER avail{}, total{}, free_bytes{};
    if (!::GetDiskFreeSpaceExW(wpath.c_str(), &avail, &total, &free_bytes)) {
        // Retry with parent directory if path is a file
        const size_t sep = wpath.find_last_of(L"\\/");
        if (sep == std::wstring::npos ||
            !::GetDiskFreeSpaceExW(wpath.substr(0, sep + 1u).c_str(), &avail, &total, &free_bytes)) {
            return set_win_errno(::GetLastError());
        }
    }
    std::memset(st, 0, sizeof(*st));
    constexpr uint64_t kBsz = 4096ULL;
    st->f_bsize = kBsz;
    st->f_frsize = kBsz;
    st->f_blocks = total.QuadPart / kBsz;
    st->f_bfree = free_bytes.QuadPart / kBsz;
    st->f_bavail = avail.QuadPart / kBsz;
    st->f_files = 1048576ULL;
    st->f_ffree = 524288ULL;
    st->f_favail = 524288ULL;
    st->f_namemax = 255ULL;
    return 0;
}

static plyfs_win_DIR *opendir_w_impl(std::wstring wpath, int owned_fd) {
    if (wpath.empty()) {
        errno = ENOENT;
        return nullptr;
    }
    while (wpath.size() > 3 && wpath.back() == L'\\') wpath.pop_back();
    const std::wstring pattern = (wpath.back() == L'\\') ? (wpath + L"*") : (wpath + L"\\*");

    WIN32_FIND_DATAW fd{};
    HANDLE fh = ::FindFirstFileW(pattern.c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) {
        set_win_errno(::GetLastError());
        return nullptr;
    }

    auto *dir = new plyfs_win_DIR();
    dir->owned_fd = owned_fd;
    dir->dir_wpath = std::move(wpath);
    uint64_t synthetic_ino = 100ULL;
    do {
        plyfs_win_dirent ent{};
        ent.d_ino = synthetic_ino++;
        ent.d_off = static_cast<int64_t>(dir->entries.size() + 1u);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
            (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT)) {
            ent.d_type = DT_LNK;
        } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ent.d_type = DT_DIR;
        } else {
            ent.d_type = DT_REG;
        }
        const std::string name_u8 = wide_to_utf8(fd.cFileName);
        if (name_u8.size() < sizeof(ent.d_name)) {
            std::memcpy(ent.d_name, name_u8.data(), name_u8.size() + 1u);
            dir->entries.push_back(ent);
        }
    } while (::FindNextFileW(fh, &fd));
    ::FindClose(fh);
    return dir;
}

PLYFS_SDK_API plyfs_win_DIR *plyfs_win_opendir(const char *path) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return nullptr;
    return opendir_w_impl(std::move(wpath), -1);
}

PLYFS_SDK_API plyfs_win_DIR *plyfs_win_fdopendir(int fd) {
    std::wstring wpath;
    if (!lookup_fd_wpath(fd, &wpath)) return nullptr;
    const DWORD attrs = ::GetFileAttributesW(wpath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        set_win_errno(::GetLastError());
        return nullptr;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        errno = ENOTDIR;
        return nullptr;
    }
    return opendir_w_impl(std::move(wpath), fd);
}

PLYFS_SDK_API int plyfs_win_dirfd(plyfs_win_DIR *dirp) {
    if (!dirp) {
        errno = EINVAL;
        return -1;
    }
    if (dirp->owned_fd >= 0) return dirp->owned_fd;
    if (!dirp->dir_wpath.empty()) {
        const std::string u8 = wide_to_utf8(dirp->dir_wpath.c_str());
        const int fd = plyfs_win_open(u8.c_str(), kLinuxOPath | kLinuxODirectory);
        if (fd >= 0) {
            dirp->owned_fd = fd;
            return fd;
        }
    }
    errno = ENOTSUP;
    return -1;
}

PLYFS_SDK_API struct plyfs_win_dirent *plyfs_win_readdir(plyfs_win_DIR *dirp) {
    if (!dirp) {
        errno = EBADF;
        return nullptr;
    }
    if (dirp->pos >= dirp->entries.size()) return nullptr;
    return &dirp->entries[dirp->pos++];
}

PLYFS_SDK_API int plyfs_win_closedir(plyfs_win_DIR *dirp) {
    if (!dirp) {
        errno = EBADF;
        return -1;
    }
    const int owned = dirp->owned_fd;
    delete dirp;
    if (owned >= 0) {
        fd_table_unregister(owned);
        ::_close(owned);
    }
    return 0;
}

PLYFS_SDK_API long plyfs_win_telldir(plyfs_win_DIR *dirp) {
    return dirp ? static_cast<long>(dirp->pos) : -1L;
}

PLYFS_SDK_API void plyfs_win_seekdir(plyfs_win_DIR *dirp, long loc) {
    if (!dirp) return;
    if (loc < 0) dirp->pos = 0;
    else if (static_cast<size_t>(loc) > dirp->entries.size()) dirp->pos = dirp->entries.size();
    else dirp->pos = static_cast<size_t>(loc);
}

PLYFS_SDK_API void plyfs_win_rewinddir(plyfs_win_DIR *dirp) {
    if (dirp) dirp->pos = 0;
}

PLYFS_SDK_API int plyfs_win_open(const char *path, int flags, ...) {
    int mode = 0644;
    const bool want_o_path = (flags & kLinuxOPath) != 0;
    const bool want_nofollow = (flags & kLinuxONofollow) != 0;
    const bool want_dir = (flags & kLinuxODirectory) != 0;
    const bool want_cloexec = ((flags & kLinuxOCloexec) != 0) || ((flags & _O_NOINHERIT) != 0);

    // Detect creation intent whether caller passed Windows _O_CREAT (0x0100)
    // or Linux/PLYFS O_CREAT (0x0040, which MSVC CRT misinterprets as _O_TEMPORARY!).
    const bool want_creat = !want_o_path && (((flags & _O_CREAT) != 0) || ((flags & 0x0040) != 0));
    if (want_creat) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;

    const int acc = flags & (_O_RDONLY | _O_WRONLY | _O_RDWR);
    // Disambiguate Linux/PLYFS O_* (O_CREAT=0x0040, O_EXCL=0x0080, O_TRUNC=0x0200, O_APPEND=0x0400)
    // from MinGW CRT _O_* (_O_CREAT=0x0100, _O_TRUNC=0x0200, _O_EXCL=0x0400, _O_APPEND=0x0008).
    const bool linux_creat = ((flags & 0x0040) != 0) && ((flags & _O_CREAT) == 0);
    const bool want_trunc  = !want_o_path && ((flags & _O_TRUNC) != 0);
    const bool want_excl   = !want_o_path && (linux_creat ? ((flags & 0x0080) != 0) : ((flags & _O_EXCL) != 0));
    const bool want_append = !want_o_path && (((flags & _O_APPEND) != 0) || (linux_creat && ((flags & 0x0400) != 0)));

    DWORD existing_attrs = ::GetFileAttributesW(wpath.c_str());
    const bool exists = (existing_attrs != INVALID_FILE_ATTRIBUTES);
    const bool existing_is_dir = exists && ((existing_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);

    // O_PATH: open handle for path/stat/dirfd reference without requiring data read/write access.
    if (want_o_path) {
        DWORD cf_flags = FILE_FLAG_BACKUP_SEMANTICS;
        if (want_nofollow) cf_flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        HANDLE h = ::CreateFileW(
            wpath.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            cf_flags,
            nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return set_win_errno(::GetLastError());
        }
        BY_HANDLE_FILE_INFORMATION bhfi{};
        const BOOL got_info = ::GetFileInformationByHandle(h, &bhfi);
        const bool is_dir = got_info ? ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) : existing_is_dir;
        const bool is_sym = (want_nofollow && got_info) ? is_reparse_symlink_handle(h, bhfi.dwFileAttributes) : false;
        if (want_dir && !is_dir) {
            ::CloseHandle(h);
            errno = ENOTDIR;
            return -1;
        }
        int crt_flags = _O_RDONLY | _O_BINARY | (want_cloexec ? _O_NOINHERIT : 0);
        const int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(h), crt_flags);
        if (fd == -1) {
            ::CloseHandle(h);
            errno = EMFILE;
            return -1;
        }
        ManagedFdEntry meta{};
        meta.raw_handle = h;
        meta.wpath = wpath;
        meta.flags = flags;
        meta.is_o_path = true;
        meta.is_dir = is_dir;
        meta.is_symlink = is_sym;
        meta.cloexec = want_cloexec;
        fd_table_register(fd, std::move(meta));
        return fd;
    }

    // Opening an existing directory with O_RDONLY or O_DIRECTORY
    if ((want_dir || existing_is_dir) && !want_creat && !want_trunc) {
        if (want_dir && exists && !existing_is_dir) {
            errno = ENOTDIR;
            return -1;
        }
        if (existing_is_dir && acc != _O_RDONLY) {
            errno = EISDIR;
            return -1;
        }
        DWORD cf_flags = FILE_FLAG_BACKUP_SEMANTICS;
        if (want_nofollow) cf_flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        HANDLE h = ::CreateFileW(
            wpath.c_str(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            cf_flags,
            nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            h = ::CreateFileW(
                wpath.c_str(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                cf_flags,
                nullptr);
        }
        if (h == INVALID_HANDLE_VALUE) {
            return set_win_errno(::GetLastError());
        }
        BY_HANDLE_FILE_INFORMATION bhfi{};
        if (::GetFileInformationByHandle(h, &bhfi)) {
            if (want_nofollow && is_reparse_symlink_handle(h, bhfi.dwFileAttributes)) {
                ::CloseHandle(h);
                errno = ELOOP;
                return -1;
            }
            if (want_dir && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                ::CloseHandle(h);
                errno = ENOTDIR;
                return -1;
            }
        }
        int crt_flags = _O_RDONLY | _O_BINARY | (want_cloexec ? _O_NOINHERIT : 0);
        const int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(h), crt_flags);
        if (fd == -1) {
            ::CloseHandle(h);
            errno = EMFILE;
            return -1;
        }
        ManagedFdEntry meta{};
        meta.raw_handle = h;
        meta.wpath = wpath;
        meta.flags = flags;
        meta.is_o_path = false;
        meta.is_dir = true;
        meta.cloexec = want_cloexec;
        fd_table_register(fd, std::move(meta));
        return fd;
    }

    // O_NOFOLLOW on non-O_PATH regular open rejects symlink target with ELOOP
    if (want_nofollow && exists && (existing_attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        HANDLE hp = ::CreateFileW(
            wpath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hp != INVALID_HANDLE_VALUE) {
            const bool is_sym = is_reparse_symlink_handle(hp, existing_attrs);
            ::CloseHandle(hp);
            if (is_sym) {
                errno = ELOOP;
                return -1;
            }
        }
    }

    DWORD access = 0;
    int crt_flags = _O_BINARY | (want_cloexec ? _O_NOINHERIT : 0);
    if (acc == _O_RDWR) {
        access = GENERIC_READ | GENERIC_WRITE;
        crt_flags |= _O_RDWR;
    } else if (acc == _O_WRONLY) {
        access = GENERIC_WRITE;
        crt_flags |= _O_WRONLY;
    } else {
        access = GENERIC_READ;
        crt_flags |= _O_RDONLY;
    }
    if (want_append) {
        crt_flags |= _O_APPEND;
    }

    DWORD disposition = OPEN_EXISTING;
    if (want_creat && want_excl) {
        disposition = CREATE_NEW;
    } else if (want_creat && want_trunc) {
        disposition = CREATE_ALWAYS;
    } else if (want_creat) {
        disposition = OPEN_ALWAYS;
    } else if (want_trunc) {
        disposition = TRUNCATE_EXISTING;
    }

    const DWORD attrs = (want_creat && ((mode & 0222) == 0))
                            ? FILE_ATTRIBUTE_READONLY
                            : FILE_ATTRIBUTE_NORMAL;

    // Open with full POSIX sharing (including FILE_SHARE_DELETE so open files
    // can be unlinked or renamed while held open, matching Linux semantics).
    HANDLE h = ::CreateFileW(
        wpath.c_str(),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        disposition,
        attrs,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return set_win_errno(::GetLastError());
    }
    const int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(h), crt_flags);
    if (fd == -1) {
        ::CloseHandle(h);
        errno = EMFILE;
        return -1;
    }
    ManagedFdEntry meta{};
    meta.raw_handle = h;
    meta.wpath = wpath;
    meta.flags = flags;
    meta.is_o_path = false;
    meta.is_dir = false;
    meta.cloexec = want_cloexec;
    fd_table_register(fd, std::move(meta));
    return fd;
}

PLYFS_SDK_API int plyfs_win_close(int fd) {
    fd_table_unregister(fd);
    return ::_close(fd);
}

PLYFS_SDK_API int64_t plyfs_win_pread(int fd, void *buf, size_t count, int64_t offset) {
    if (offset < 0) {
        errno = EINVAL;
        return -1;
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(static_cast<uint64_t>(offset) & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>((static_cast<uint64_t>(offset) >> 32) & 0xFFFFFFFFULL);
    const DWORD want = static_cast<DWORD>((count > 0x7FFFFFFFu) ? 0x7FFFFFFFu : count);
    DWORD got = 0;
    if (!::ReadFile(h, buf, want, &got, &ov)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_HANDLE_EOF) return 0;
        return set_win_errno(err);
    }
    return static_cast<int64_t>(got);
}

PLYFS_SDK_API int64_t plyfs_win_pwrite(int fd, const void *buf, size_t count, int64_t offset) {
    if (offset < 0) {
        errno = EINVAL;
        return -1;
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(static_cast<uint64_t>(offset) & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>((static_cast<uint64_t>(offset) >> 32) & 0xFFFFFFFFULL);
    const DWORD want = static_cast<DWORD>((count > 0x7FFFFFFFu) ? 0x7FFFFFFFu : count);
    DWORD wrote = 0;
    if (!::WriteFile(h, buf, want, &wrote, &ov)) {
        return set_win_errno(::GetLastError());
    }
    return static_cast<int64_t>(wrote);
}

PLYFS_SDK_API int64_t plyfs_win_lseek(int fd, int64_t offset, int whence) {
    return ::_lseeki64(fd, offset, whence);
}

PLYFS_SDK_API int plyfs_win_fsync(int fd) {
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    if (!::FlushFileBuffers(reinterpret_cast<HANDLE>(raw))) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_ACCESS_DENIED) return 0; // read-only handle
        return set_win_errno(err);
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_fdatasync(int fd) {
    return plyfs_win_fsync(fd);
}

PLYFS_SDK_API int plyfs_win_ftruncate(int fd, int64_t length) {
    if (length < 0) {
        errno = EINVAL;
        return -1;
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    LARGE_INTEGER cur{}, zero{}, target{};
    if (!::SetFilePointerEx(h, zero, &cur, FILE_CURRENT)) {
        return set_win_errno(::GetLastError());
    }
    target.QuadPart = length;
    if (!::SetFilePointerEx(h, target, nullptr, FILE_BEGIN) || !::SetEndOfFile(h)) {
        const DWORD err = ::GetLastError();
        ::SetFilePointerEx(h, cur, nullptr, FILE_BEGIN);
        return set_win_errno(err);
    }
    ::SetFilePointerEx(h, cur, nullptr, FILE_BEGIN);
    return 0;
}

PLYFS_SDK_API int plyfs_win_truncate(const char *path, int64_t length) {
    if (length < 0) {
        errno = EINVAL;
        return -1;
    }
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    HANDLE h = ::CreateFileW(
        wpath.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return set_win_errno(::GetLastError());
    LARGE_INTEGER target{};
    target.QuadPart = length;
    const BOOL ok = ::SetFilePointerEx(h, target, nullptr, FILE_BEGIN) && ::SetEndOfFile(h);
    const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    return ok ? 0 : set_win_errno(err);
}

PLYFS_SDK_API int plyfs_win_mkdir(const char *path, uint32_t mode) {
    (void)mode;
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    if (!::CreateDirectoryW(wpath.c_str(), nullptr)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_rmdir(const char *path) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    if (!::RemoveDirectoryW(wpath.c_str())) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_unlink(const char *path) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    const DWORD attrs = ::GetFileAttributesW(wpath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
        ::SetFileAttributesW(wpath.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if (!::DeleteFileW(wpath.c_str())) {
        const DWORD err = ::GetLastError();
        if (attrs != INVALID_FILE_ATTRIBUTES &&
            (attrs & FILE_ATTRIBUTE_DIRECTORY) &&
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (::RemoveDirectoryW(wpath.c_str())) return 0;
        }
        return set_win_errno(err);
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_rename(const char *oldpath, const char *newpath) {
    std::wstring wold, wnew;
    if (!resolve_posix_path_w(oldpath, &wold) || !resolve_posix_path_w(newpath, &wnew)) return -1;
    if (!::MoveFileExW(wold.c_str(), wnew.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_access(const char *path, int mode) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    const DWORD attrs = ::GetFileAttributesW(wpath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return set_win_errno(::GetLastError());
    if ((mode & 2) && (attrs & FILE_ATTRIBUTE_READONLY) && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_chmod(const char *path, uint32_t mode) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    const DWORD attrs = ::GetFileAttributesW(wpath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return set_win_errno(::GetLastError());
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return 0;
    const DWORD next = (mode & 0222u) ? (attrs & ~FILE_ATTRIBUTE_READONLY) : (attrs | FILE_ATTRIBUTE_READONLY);
    if (!::SetFileAttributesW(wpath.c_str(), next)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_fchmod(int fd, uint32_t mode) {
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    FILE_BASIC_INFO fbi{};
    if (!::GetFileInformationByHandleEx(reinterpret_cast<HANDLE>(raw), FileBasicInfo, &fbi, sizeof(fbi))) {
        return set_win_errno(::GetLastError());
    }
    if (fbi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    fbi.FileAttributes = (mode & 0222u)
        ? (fbi.FileAttributes & ~FILE_ATTRIBUTE_READONLY)
        : (fbi.FileAttributes | FILE_ATTRIBUTE_READONLY);
    if (!::SetFileInformationByHandle(reinterpret_cast<HANDLE>(raw), FileBasicInfo, &fbi, sizeof(fbi))) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_chown(const char *path, uint32_t uid, uint32_t gid) {
    (void)uid;
    (void)gid;
    return plyfs_win_access(path, 0);
}

PLYFS_SDK_API int plyfs_win_fchown(int fd, uint32_t uid, uint32_t gid) {
    (void)uid;
    (void)gid;
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1) {
        errno = EBADF;
        return -1;
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_lchown(const char *path, uint32_t uid, uint32_t gid) {
    return plyfs_win_chown(path, uid, gid);
}

PLYFS_SDK_API int plyfs_win_link(const char *oldpath, const char *newpath) {
    std::wstring wold, wnew;
    if (!resolve_posix_path_w(oldpath, &wold) || !resolve_posix_path_w(newpath, &wnew)) return -1;
    if (!::CreateHardLinkW(wnew.c_str(), wold.c_str(), nullptr)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_symlink(const char *target, const char *linkpath) {
    std::wstring wtarget, wlink;
    if (!utf8_to_wide(target, &wtarget) || !resolve_posix_path_w(linkpath, &wlink)) {
        errno = EINVAL;
        return -1;
    }
    for (wchar_t &c : wtarget) {
        if (c == L'/') c = L'\\';
    }
    DWORD flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    const DWORD tattrs = ::GetFileAttributesW(wtarget.c_str());
    if (tattrs != INVALID_FILE_ATTRIBUTES && (tattrs & FILE_ATTRIBUTE_DIRECTORY)) {
        flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    }
    if (!::CreateSymbolicLinkW(wlink.c_str(), wtarget.c_str(), flags)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int64_t plyfs_win_readlink(const char *path, char *buf, size_t bufsiz) {
    if (!path || !buf || bufsiz == 0) {
        errno = EINVAL;
        return -1;
    }
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return -1;
    HANDLE h = ::CreateFileW(
        wpath.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return set_win_errno(::GetLastError());

    std::vector<uint8_t> rbuf(16384u, 0u);
    DWORD bytes = 0;
    const BOOL ok = ::DeviceIoControl(
        h, FSCTL_GET_REPARSE_POINT, nullptr, 0,
        rbuf.data(), static_cast<DWORD>(rbuf.size()), &bytes, nullptr);
    const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    if (!ok) return set_win_errno(err);

    // Parse REPARSE_DATA_BUFFER (Tag + DataLength + Reserved = 8B; Symlink header = 12B)
    if (bytes < 20u) {
        errno = EINVAL;
        return -1;
    }
    uint32_t tag = 0;
    std::memcpy(&tag, rbuf.data(), 4u);
    uint16_t print_off = 0, print_len = 0, subst_off = 0, subst_len = 0;
    std::memcpy(&subst_off, rbuf.data() + 8u, 2u);
    std::memcpy(&subst_len, rbuf.data() + 10u, 2u);
    std::memcpy(&print_off, rbuf.data() + 12u, 2u);
    std::memcpy(&print_len, rbuf.data() + 14u, 2u);
    const size_t base = (tag == IO_REPARSE_TAG_SYMLINK) ? 20u : 16u;
    const uint16_t use_off = print_len ? print_off : subst_off;
    const uint16_t use_len = print_len ? print_len : subst_len;
    if (base + use_off + use_len > bytes) {
        errno = EINVAL;
        return -1;
    }
    std::string u8 = wide_to_utf8(
        reinterpret_cast<const wchar_t *>(rbuf.data() + base + use_off),
        static_cast<int>(use_len / 2u));
    for (char &c : u8) {
        if (c == '\\') c = '/';
    }
    const size_t n = (u8.size() < bufsiz) ? u8.size() : bufsiz;
    std::memcpy(buf, u8.data(), n);
    return static_cast<int64_t>(n);
}

PLYFS_SDK_API int plyfs_win_mknod(const char *path, uint32_t mode, uint64_t dev) {
    (void)dev;
    if ((mode & S_IFMT) != 0 && (mode & S_IFMT) != S_IFREG) {
        errno = ENOTSUP;
        return -1;
    }
    const int fd = plyfs_win_open(path, _O_CREAT | _O_EXCL | _O_WRONLY, static_cast<int>(mode & 0777u));
    if (fd < 0) return -1;
    ::_close(fd);
    return 0;
}

PLYFS_SDK_API int plyfs_win_mkfifo(const char *path, uint32_t mode) {
    (void)path;
    (void)mode;
    errno = ENOTSUP;
    return -1;
}

PLYFS_SDK_API int plyfs_win_flock(int fd, int operation) {
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    OVERLAPPED ov{};
    if (operation & LOCK_UN) {
        if (!::UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &ov)) {
            const DWORD err = ::GetLastError();
            if (err == ERROR_NOT_LOCKED) return 0;
            return set_win_errno(err);
        }
        return 0;
    }
    DWORD flags = 0;
    if (operation & LOCK_EX) flags |= LOCKFILE_EXCLUSIVE_LOCK;
    if (operation & LOCK_NB) flags |= LOCKFILE_FAIL_IMMEDIATELY;
    if (!::LockFileEx(h, flags, 0, MAXDWORD, MAXDWORD, &ov)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_LOCK_VIOLATION && (operation & LOCK_NB)) {
            errno = EWOULDBLOCK;
            return -1;
        }
        return set_win_errno(err);
    }
    return 0;
}

struct plyfs_win_fuse_buf_abi {
    size_t size;
    int flags;
    void *mem;
    int fd;
    int64_t pos;
};

struct plyfs_win_fuse_bufvec_abi {
    size_t count;
    size_t idx;
    size_t off;
    struct plyfs_win_fuse_buf_abi buf[1];
};

PLYFS_SDK_API int64_t plyfs_win_fuse_buf_copy(void *dst_void, void *src_void, int flags) {
    (void)flags;
    auto *dst = static_cast<plyfs_win_fuse_bufvec_abi *>(dst_void);
    auto *src = static_cast<plyfs_win_fuse_bufvec_abi *>(src_void);
    if (!dst || !src || dst->count == 0 || src->count == 0) return 0;
    constexpr int kIsFd = (1 << 1);
    constexpr int kFdSeek = (1 << 2);

    size_t copied = 0;
    size_t di = dst->idx, doff = dst->off;
    size_t si = src->idx, soff = src->off;
    std::vector<uint8_t> tmp;

    while (di < dst->count && si < src->count) {
        auto &db = dst->buf[di];
        auto &sb = src->buf[si];
        const size_t drem = (doff < db.size) ? (db.size - doff) : 0u;
        const size_t srem = (soff < sb.size) ? (sb.size - soff) : 0u;
        const size_t n = (drem < srem) ? drem : srem;
        if (n > 0) {
            const bool d_fd = (db.flags & kIsFd) != 0;
            const bool s_fd = (sb.flags & kIsFd) != 0;
            if (!d_fd && !s_fd) {
                if (!db.mem || !sb.mem) return -EINVAL;
                std::memcpy(static_cast<char *>(db.mem) + doff,
                            static_cast<const char *>(sb.mem) + soff, n);
                copied += n;
                doff += n;
                soff += n;
            } else if (!d_fd && s_fd) {
                if (!db.mem) return -EINVAL;
                const int64_t got = (sb.flags & kFdSeek)
                    ? plyfs_win_pread(sb.fd, static_cast<char *>(db.mem) + doff, n, sb.pos + static_cast<int64_t>(soff))
                    : ::_read(sb.fd, static_cast<char *>(db.mem) + doff, static_cast<unsigned int>(n));
                if (got < 0) return -errno;
                if (got == 0) break;
                copied += static_cast<size_t>(got);
                doff += static_cast<size_t>(got);
                soff += static_cast<size_t>(got);
            } else if (d_fd && !s_fd) {
                if (!sb.mem) return -EINVAL;
                const int64_t put = (db.flags & kFdSeek)
                    ? plyfs_win_pwrite(db.fd, static_cast<const char *>(sb.mem) + soff, n, db.pos + static_cast<int64_t>(doff))
                    : ::_write(db.fd, static_cast<const char *>(sb.mem) + soff, static_cast<unsigned int>(n));
                if (put < 0) return -errno;
                if (put == 0) break;
                copied += static_cast<size_t>(put);
                doff += static_cast<size_t>(put);
                soff += static_cast<size_t>(put);
            } else {
                tmp.resize(n);
                const int64_t got = (sb.flags & kFdSeek)
                    ? plyfs_win_pread(sb.fd, tmp.data(), n, sb.pos + static_cast<int64_t>(soff))
                    : ::_read(sb.fd, tmp.data(), static_cast<unsigned int>(n));
                if (got < 0) return -errno;
                if (got == 0) break;
                const int64_t put = (db.flags & kFdSeek)
                    ? plyfs_win_pwrite(db.fd, tmp.data(), static_cast<size_t>(got), db.pos + static_cast<int64_t>(doff))
                    : ::_write(db.fd, tmp.data(), static_cast<unsigned int>(got));
                if (put < 0) return -errno;
                copied += static_cast<size_t>(put);
                doff += static_cast<size_t>(put);
                soff += static_cast<size_t>(put);
            }
        }
        if (doff >= db.size) { ++di; doff = 0; }
        if (soff >= sb.size) { ++si; soff = 0; }
    }
    dst->idx = di; dst->off = doff;
    src->idx = si; src->off = soff;
    return static_cast<int64_t>(copied);
}

PLYFS_SDK_API int64_t plyfs_fuse_buf_copy(struct fuse_bufvec *dst,
                                          struct fuse_bufvec *src,
                                          int flags) {
    return plyfs_win_fuse_buf_copy(dst, src, flags);
}

namespace {

constexpr int kAtFdcwd = -100;
constexpr int kAtSymlinkNofollow = 0x100;
constexpr int kAtRemovedir = 0x200;
constexpr int kAtEmptyPath = 0x1000;

bool resolve_at_path_utf8(int dirfd, const char *path, int at_flags, std::string *out_u8) {
    if (!path || !out_u8) {
        errno = EINVAL;
        return false;
    }
    if (path[0] == '\0') {
        if ((at_flags & kAtEmptyPath) == 0) {
            errno = ENOENT;
            return false;
        }
        std::wstring base_w;
        if (!lookup_fd_wpath(dirfd, &base_w)) return false;
        *out_u8 = wide_to_utf8(base_w.c_str(), static_cast<int>(base_w.size()));
        return true;
    }
    const bool is_abs = (path[0] == '/' || path[0] == '\\') ||
                        (path[0] != '\0' && path[1] == ':');
    if (dirfd == kAtFdcwd || is_abs) {
        *out_u8 = path;
        return true;
    }
    std::wstring base;
    if (!lookup_fd_wpath(dirfd, &base)) return false;
    std::string dir_u8 = wide_to_utf8(base.c_str(), static_cast<int>(base.size()));
    while (dir_u8.size() > 3 && (dir_u8.back() == '/' || dir_u8.back() == '\\')) dir_u8.pop_back();
    if (std::strcmp(path, ".") == 0) {
        *out_u8 = std::move(dir_u8);
        return true;
    }
    if (!dir_u8.empty() && (dir_u8.back() == '/' || dir_u8.back() == '\\')) {
        *out_u8 = dir_u8 + path;
    } else {
        *out_u8 = dir_u8 + "/" + path;
    }
    return true;
}

FILETIME timespec_to_filetime(const struct plyfs_fuse_timespec &ts) noexcept {
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    const uint64_t sec = (ts.tv_sec > 0) ? static_cast<uint64_t>(ts.tv_sec) : 0ULL;
    const uint64_t nsec = (ts.tv_nsec > 0) ? static_cast<uint64_t>(ts.tv_nsec) : 0ULL;
    const uint64_t total = kEpochDiff100ns + sec * 10000000ULL + (nsec / 100ULL);
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(total & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((total >> 32) & 0xFFFFFFFFULL);
    return ft;
}

} // namespace

PLYFS_SDK_API int plyfs_win_openat(int dirfd, const char *path, int flags, ...) {
    int mode = 0644;
    if (((flags & kLinuxOPath) == 0) && (((flags & _O_CREAT) != 0) || ((flags & 0x0040) != 0))) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, 0, &full)) return -1;
    return plyfs_win_open(full.c_str(), flags, mode);
}

PLYFS_SDK_API int plyfs_win_mkdirat(int dirfd, const char *path, uint32_t mode) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, 0, &full)) return -1;
    return plyfs_win_mkdir(full.c_str(), mode);
}

PLYFS_SDK_API int plyfs_win_symlinkat(const char *target, int newdirfd, const char *linkpath) {
    std::string full;
    if (!resolve_at_path_utf8(newdirfd, linkpath, 0, &full)) return -1;
    return plyfs_win_symlink(target, full.c_str());
}

PLYFS_SDK_API int plyfs_win_mkfifoat(int dirfd, const char *path, uint32_t mode) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, 0, &full)) return -1;
    return plyfs_win_mkfifo(full.c_str(), mode);
}

PLYFS_SDK_API int plyfs_win_mknodat(int dirfd, const char *path, uint32_t mode, uint64_t dev) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, 0, &full)) return -1;
    return plyfs_win_mknod(full.c_str(), mode, dev);
}

PLYFS_SDK_API int plyfs_win_fstatat(int dirfd, const char *path, struct plyfs_fuse_stat *st, int flags) {
    if (path && path[0] == '\0' && (flags & kAtEmptyPath)) {
        return plyfs_win_fstat(dirfd, st);
    }
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, flags, &full)) return -1;
    const bool follow_symlinks = (flags & kAtSymlinkNofollow) == 0;
    return stat_path_impl(full.c_str(), st, follow_symlinks);
}

PLYFS_SDK_API int plyfs_win_unlinkat(int dirfd, const char *path, int flags) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, 0, &full)) return -1;
    if (flags & kAtRemovedir) return plyfs_win_rmdir(full.c_str());
    return plyfs_win_unlink(full.c_str());
}

PLYFS_SDK_API int plyfs_win_renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    std::string f1, f2;
    if (!resolve_at_path_utf8(olddirfd, oldpath, 0, &f1)) return -1;
    if (!resolve_at_path_utf8(newdirfd, newpath, 0, &f2)) return -1;
    return plyfs_win_rename(f1.c_str(), f2.c_str());
}

PLYFS_SDK_API int plyfs_win_renameat2(int olddirfd, const char *oldpath,
                                      int newdirfd, const char *newpath,
                                      unsigned int flags) {
    if (flags == 0u) {
        return plyfs_win_renameat(olddirfd, oldpath, newdirfd, newpath);
    }
    constexpr unsigned int kRenameNoreplace = (1u << 0);
    if (flags == kRenameNoreplace) {
        std::string f1, f2;
        if (!resolve_at_path_utf8(olddirfd, oldpath, 0, &f1)) return -1;
        if (!resolve_at_path_utf8(newdirfd, newpath, 0, &f2)) return -1;
        std::wstring w1, w2;
        if (!resolve_posix_path_w(f1.c_str(), &w1) || !resolve_posix_path_w(f2.c_str(), &w2)) return -1;
        if (::GetFileAttributesW(w2.c_str()) != INVALID_FILE_ATTRIBUTES) {
            errno = EEXIST;
            return -1;
        }
        if (!::MoveFileExW(w1.c_str(), w2.c_str(), 0)) {
            return set_win_errno(::GetLastError());
        }
        return 0;
    }
    errno = EINVAL;
    return -1;
}

PLYFS_SDK_API int plyfs_win_linkat(int olddirfd, const char *oldpath,
                                   int newdirfd, const char *newpath, int flags) {
    std::string f1, f2;
    if (!resolve_at_path_utf8(olddirfd, oldpath, flags, &f1)) return -1;
    if (!resolve_at_path_utf8(newdirfd, newpath, 0, &f2)) return -1;
    return plyfs_win_link(f1.c_str(), f2.c_str());
}

PLYFS_SDK_API int64_t plyfs_win_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz) {
    std::string full;
    // Linux allows readlinkat(fd, "", buf, bufsiz) on an O_PATH symlink fd without AT_EMPTY_PATH
    const int flags = (path && path[0] == '\0') ? kAtEmptyPath : 0;
    if (!resolve_at_path_utf8(dirfd, path, flags, &full)) return -1;
    return plyfs_win_readlink(full.c_str(), buf, bufsiz);
}

PLYFS_SDK_API int plyfs_win_fchmodat(int dirfd, const char *path, uint32_t mode, int flags) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, flags, &full)) return -1;
    return plyfs_win_chmod(full.c_str(), mode);
}

PLYFS_SDK_API int plyfs_win_fchownat(int dirfd, const char *path, uint32_t uid, uint32_t gid, int flags) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, flags, &full)) return -1;
    return plyfs_win_chown(full.c_str(), uid, gid);
}

PLYFS_SDK_API int plyfs_win_fstatvfs(int fd, struct plyfs_fuse_statvfs *st) {
    std::wstring wpath;
    if (!lookup_fd_wpath(fd, &wpath)) return -1;
    const std::string u8 = wide_to_utf8(wpath.c_str(), static_cast<int>(wpath.size()));
    return plyfs_win_statvfs(u8.c_str(), st);
}

PLYFS_SDK_API int plyfs_win_fchdir(int fd) {
    std::wstring wpath;
    if (!lookup_fd_wpath(fd, &wpath)) return -1;
    if (!::SetCurrentDirectoryW(wpath.c_str())) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_dup(int oldfd) {
    const int nfd = ::_dup(oldfd);
    if (nfd < 0) return -1;
    ManagedFdEntry meta{};
    if (fd_table_lookup(oldfd, &meta)) {
        meta.raw_handle = reinterpret_cast<HANDLE>(::_get_osfhandle(nfd));
        meta.cloexec = false;
        fd_table_register(nfd, std::move(meta));
    }
    return nfd;
}

PLYFS_SDK_API int plyfs_win_dup2(int oldfd, int newfd) {
    if (oldfd == newfd) {
        if (::_get_osfhandle(oldfd) == -1) { errno = EBADF; return -1; }
        return newfd;
    }
    fd_table_unregister(newfd);
    const int rc = ::_dup2(oldfd, newfd);
    if (rc < 0) return -1;
    ManagedFdEntry meta{};
    if (fd_table_lookup(oldfd, &meta)) {
        meta.raw_handle = reinterpret_cast<HANDLE>(::_get_osfhandle(newfd));
        meta.cloexec = false;
        fd_table_register(newfd, std::move(meta));
    }
    return newfd;
}

PLYFS_SDK_API int plyfs_win_fcntl(int fd, int cmd, ...) {
    constexpr int kFDupfd        = 0;
    constexpr int kFGetfd        = 1;
    constexpr int kFSetfd        = 2;
    constexpr int kFGetfl        = 3;
    constexpr int kFSetfl        = 4;
    constexpr int kFDupfdCloexec = 1030;
    constexpr int kFdCloexec     = 1;

    if (::_get_osfhandle(fd) == -1) {
        errno = EBADF;
        return -1;
    }
    ManagedFdEntry meta{};
    const bool has_meta = fd_table_lookup(fd, &meta);
    if (cmd == kFGetfd) {
        return (has_meta && meta.cloexec) ? kFdCloexec : 0;
    }
    if (cmd == kFSetfd) {
        va_list ap;
        va_start(ap, cmd);
        const int arg = va_arg(ap, int);
        va_end(ap);
        meta.cloexec = (arg & kFdCloexec) != 0;
        fd_table_register(fd, std::move(meta));
        return 0;
    }
    if (cmd == kFGetfl) {
        return has_meta ? meta.flags : 0;
    }
    if (cmd == kFSetfl) {
        va_list ap;
        va_start(ap, cmd);
        const int arg = va_arg(ap, int);
        va_end(ap);
        meta.flags = (meta.flags & (_O_RDONLY | _O_WRONLY | _O_RDWR)) | (arg & ~(_O_RDONLY | _O_WRONLY | _O_RDWR));
        fd_table_register(fd, std::move(meta));
        return 0;
    }
    if (cmd == kFDupfd || cmd == kFDupfdCloexec) {
        const int nfd = plyfs_win_dup(fd);
        if (nfd >= 0 && cmd == kFDupfdCloexec) {
            ManagedFdEntry nm{};
            if (fd_table_lookup(nfd, &nm)) {
                nm.cloexec = true;
                fd_table_register(nfd, std::move(nm));
            }
        }
        return nfd;
    }
    errno = EINVAL;
    return -1;
}

PLYFS_SDK_API int plyfs_win_posix_fallocate(int fd, int64_t offset, int64_t len) {
    if (offset < 0 || len < 0) return EINVAL;
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) return EBADF;
    HANDLE h = reinterpret_cast<HANDLE>(raw);
    LARGE_INTEGER cur{};
    if (!::GetFileSizeEx(h, &cur)) return win32_err_to_errno(::GetLastError());
    const int64_t target = offset + len;
    if (target <= cur.QuadPart) return 0;
    FILE_END_OF_FILE_INFO eof{};
    eof.EndOfFile.QuadPart = target;
    if (!::SetFileInformationByHandle(h, FileEndOfFileInfo, &eof, sizeof(eof))) {
        return win32_err_to_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_utimensat(int dirfd, const char *path,
                                      const struct plyfs_fuse_timespec times[2],
                                      int flags) {
    std::string full;
    if (!resolve_at_path_utf8(dirfd, path, flags, &full)) return -1;
    std::wstring wpath;
    if (!resolve_posix_path_w(full.c_str(), &wpath)) return -1;

    DWORD cflags = FILE_FLAG_BACKUP_SEMANTICS;
    if (flags & kAtSymlinkNofollow) cflags |= FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE h = ::CreateFileW(
        wpath.c_str(),
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        cflags,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return set_win_errno(::GetLastError());

    FILETIME now_ft{};
    ::GetSystemTimeAsFileTime(&now_ft);
    FILETIME atime_ft{}, mtime_ft{};
    const FILETIME *p_atime = nullptr;
    const FILETIME *p_mtime = nullptr;

    if (!times) {
        p_atime = &now_ft;
        p_mtime = &now_ft;
    } else {
        if (times[0].tv_nsec == PLYFS_UTIME_NOW) {
            p_atime = &now_ft;
        } else if (times[0].tv_nsec != PLYFS_UTIME_OMIT) {
            atime_ft = timespec_to_filetime(times[0]);
            p_atime = &atime_ft;
        }
        if (times[1].tv_nsec == PLYFS_UTIME_NOW) {
            p_mtime = &now_ft;
        } else if (times[1].tv_nsec != PLYFS_UTIME_OMIT) {
            mtime_ft = timespec_to_filetime(times[1]);
            p_mtime = &mtime_ft;
        }
    }

    const BOOL ok = ::SetFileTime(h, nullptr, p_atime, p_mtime);
    const DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    return ok ? 0 : set_win_errno(err);
}

/* ------------------------------------------------------------------ */
/*  Extended Linux Compat Primitives (xattr, mmap, iovec, ioctl)      */
/* ------------------------------------------------------------------ */

static bool verify_path_exists_for_xattr(const char *path) {
    std::wstring wpath;
    if (!resolve_posix_path_w(path, &wpath)) return false;
    if (::GetFileAttributesW(wpath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        set_win_errno(::GetLastError());
        return false;
    }
    return true;
}

PLYFS_SDK_API int64_t plyfs_win_getxattr(const char *path, const char *name, void *value, size_t size) {
    (void)name; (void)value; (void)size;
    if (!verify_path_exists_for_xattr(path)) return -1;
    errno = ENODATA;
    return -1;
}

PLYFS_SDK_API int64_t plyfs_win_fgetxattr(int fd, const char *name, void *value, size_t size) {
    (void)name; (void)value; (void)size;
    if (::_get_osfhandle(fd) == -1) { errno = EBADF; return -1; }
    errno = ENODATA;
    return -1;
}

PLYFS_SDK_API int64_t plyfs_win_listxattr(const char *path, char *list, size_t size) {
    (void)list; (void)size;
    if (!verify_path_exists_for_xattr(path)) return -1;
    return 0;
}

PLYFS_SDK_API int64_t plyfs_win_flistxattr(int fd, char *list, size_t size) {
    (void)list; (void)size;
    if (::_get_osfhandle(fd) == -1) { errno = EBADF; return -1; }
    return 0;
}

PLYFS_SDK_API int plyfs_win_setxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    (void)name; (void)value; (void)size; (void)flags;
    if (!verify_path_exists_for_xattr(path)) return -1;
    errno = ENOTSUP;
    return -1;
}

PLYFS_SDK_API int plyfs_win_fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) {
    (void)name; (void)value; (void)size; (void)flags;
    if (::_get_osfhandle(fd) == -1) { errno = EBADF; return -1; }
    errno = ENOTSUP;
    return -1;
}

PLYFS_SDK_API int plyfs_win_removexattr(const char *path, const char *name) {
    (void)name;
    if (!verify_path_exists_for_xattr(path)) return -1;
    errno = ENODATA;
    return -1;
}

PLYFS_SDK_API int plyfs_win_fremovexattr(int fd, const char *name) {
    (void)name;
    if (::_get_osfhandle(fd) == -1) { errno = EBADF; return -1; }
    errno = ENODATA;
    return -1;
}

namespace {
struct MmapRecord {
    HANDLE mapping = nullptr;
    bool is_view = false;
    size_t length = 0;
};
std::mutex &mmap_mutex() {
    static std::mutex mu;
    return mu;
}
std::unordered_map<void *, MmapRecord> &mmap_table() {
    static std::unordered_map<void *, MmapRecord> tbl;
    return tbl;
}
DWORD prot_to_win32(int prot) noexcept {
    constexpr int kProtRead = 1, kProtWrite = 2, kProtExec = 4;
    if ((prot & (kProtRead | kProtWrite | kProtExec)) == 0) return PAGE_NOACCESS;
    if (prot & kProtExec) return (prot & kProtWrite) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    return (prot & kProtWrite) ? PAGE_READWRITE : PAGE_READONLY;
}
} // namespace

PLYFS_SDK_API void *plyfs_win_mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset) {
    void *const kMapFailed = reinterpret_cast<void *>(-1);
    constexpr int kMapShared    = 0x01;
    constexpr int kMapPrivate   = 0x02;
    constexpr int kMapAnonymous = 0x20;
    if (length == 0) {
        errno = EINVAL;
        return kMapFailed;
    }
    if ((flags & kMapAnonymous) != 0 || fd < 0) {
        void *p = ::VirtualAlloc(addr, length, MEM_COMMIT | MEM_RESERVE, prot_to_win32(prot));
        if (!p) {
            set_win_errno(::GetLastError());
            return kMapFailed;
        }
        std::lock_guard<std::mutex> lk(mmap_mutex());
        mmap_table()[p] = MmapRecord{nullptr, false, length};
        return p;
    }
    const intptr_t raw = ::_get_osfhandle(fd);
    if (raw == -1 || reinterpret_cast<HANDLE>(raw) == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return kMapFailed;
    }
    const bool want_write = (prot & 2) != 0;
    const bool is_private = (flags & kMapPrivate) != 0;
    const DWORD fl_protect = want_write ? (is_private ? PAGE_WRITECOPY : PAGE_READWRITE) : PAGE_READONLY;
    HANDLE hmap = ::CreateFileMappingW(reinterpret_cast<HANDLE>(raw), nullptr, fl_protect, 0, 0, nullptr);
    if (!hmap) {
        set_win_errno(::GetLastError());
        return kMapFailed;
    }
    DWORD access = want_write ? (is_private ? FILE_MAP_COPY : FILE_MAP_WRITE) : FILE_MAP_READ;
    if ((flags & kMapShared) && want_write) access = FILE_MAP_WRITE;
    const DWORD off_hi = static_cast<DWORD>(static_cast<uint64_t>(offset) >> 32);
    const DWORD off_lo = static_cast<DWORD>(static_cast<uint64_t>(offset) & 0xFFFFFFFFULL);
    void *view = ::MapViewOfFile(hmap, access, off_hi, off_lo, length);
    if (!view) {
        const DWORD err = ::GetLastError();
        ::CloseHandle(hmap);
        set_win_errno(err);
        return kMapFailed;
    }
    std::lock_guard<std::mutex> lk(mmap_mutex());
    mmap_table()[view] = MmapRecord{hmap, true, length};
    return view;
}

PLYFS_SDK_API int plyfs_win_munmap(void *addr, size_t length) {
    (void)length;
    if (!addr) return 0;
    MmapRecord rec{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(mmap_mutex());
        auto it = mmap_table().find(addr);
        if (it != mmap_table().end()) {
            rec = it->second;
            mmap_table().erase(it);
            found = true;
        }
    }
    if (!found) {
        if (::UnmapViewOfFile(addr)) return 0;
        if (::VirtualFree(addr, 0, MEM_RELEASE)) return 0;
        return set_win_errno(::GetLastError());
    }
    if (rec.is_view) {
        ::UnmapViewOfFile(addr);
        if (rec.mapping) ::CloseHandle(rec.mapping);
        return 0;
    }
    return ::VirtualFree(addr, 0, MEM_RELEASE) ? 0 : set_win_errno(::GetLastError());
}

PLYFS_SDK_API int plyfs_win_mprotect(void *addr, size_t len, int prot) {
    DWORD oldp = 0;
    if (!::VirtualProtect(addr, len, prot_to_win32(prot), &oldp)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

PLYFS_SDK_API int plyfs_win_msync(void *addr, size_t length, int flags) {
    (void)flags;
    if (!::FlushViewOfFile(addr, length)) {
        return set_win_errno(::GetLastError());
    }
    return 0;
}

struct plyfs_win_iovec_abi {
    void *iov_base;
    size_t iov_len;
};

PLYFS_SDK_API int64_t plyfs_win_readv(int fd, const void *iov_ptr, int iovcnt) {
    if (!iov_ptr || iovcnt < 0) { errno = EINVAL; return -1; }
    const auto *iov = static_cast<const plyfs_win_iovec_abi *>(iov_ptr);
    int64_t total = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if (iov[i].iov_len == 0) continue;
        const int r = ::_read(fd, iov[i].iov_base, static_cast<unsigned int>(iov[i].iov_len));
        if (r < 0) return total > 0 ? total : -1;
        total += r;
        if (static_cast<size_t>(r) < iov[i].iov_len) break;
    }
    return total;
}

PLYFS_SDK_API int64_t plyfs_win_writev(int fd, const void *iov_ptr, int iovcnt) {
    if (!iov_ptr || iovcnt < 0) { errno = EINVAL; return -1; }
    const auto *iov = static_cast<const plyfs_win_iovec_abi *>(iov_ptr);
    int64_t total = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if (iov[i].iov_len == 0) continue;
        const int w = ::_write(fd, iov[i].iov_base, static_cast<unsigned int>(iov[i].iov_len));
        if (w < 0) return total > 0 ? total : -1;
        total += w;
        if (static_cast<size_t>(w) < iov[i].iov_len) break;
    }
    return total;
}

PLYFS_SDK_API int64_t plyfs_win_preadv(int fd, const void *iov_ptr, int iovcnt, int64_t offset) {
    if (!iov_ptr || iovcnt < 0 || offset < 0) { errno = EINVAL; return -1; }
    const auto *iov = static_cast<const plyfs_win_iovec_abi *>(iov_ptr);
    int64_t total = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if (iov[i].iov_len == 0) continue;
        const int64_t r = plyfs_win_pread(fd, iov[i].iov_base, iov[i].iov_len, offset + total);
        if (r < 0) return total > 0 ? total : -1;
        total += r;
        if (static_cast<size_t>(r) < iov[i].iov_len) break;
    }
    return total;
}

PLYFS_SDK_API int64_t plyfs_win_pwritev(int fd, const void *iov_ptr, int iovcnt, int64_t offset) {
    if (!iov_ptr || iovcnt < 0 || offset < 0) { errno = EINVAL; return -1; }
    const auto *iov = static_cast<const plyfs_win_iovec_abi *>(iov_ptr);
    int64_t total = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if (iov[i].iov_len == 0) continue;
        const int64_t w = plyfs_win_pwrite(fd, iov[i].iov_base, iov[i].iov_len, offset + total);
        if (w < 0) return total > 0 ? total : -1;
        total += w;
        if (static_cast<size_t>(w) < iov[i].iov_len) break;
    }
    return total;
}

PLYFS_SDK_API int plyfs_win_ioctl(int fd, unsigned long request, ...) {
    (void)request;
    if (::_get_osfhandle(fd) == -1) {
        errno = EBADF;
        return -1;
    }
    errno = ENOTTY;
    return -1;
}

} // extern "C"

#endif /* _WIN32 */
