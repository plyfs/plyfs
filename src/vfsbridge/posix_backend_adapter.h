#pragma once

#include "backend.h"
#include "vfsbridge.h"
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace plyfs {

inline constexpr int64_t kPosixUtimeOmit = (std::numeric_limits<int64_t>::min)();
inline constexpr int64_t kPosixUtimeNow  = (std::numeric_limits<int64_t>::min)() + 1;

struct PosixStatVfs {
    uint64_t bsize = 4096;
    uint64_t frsize = 4096;
    uint64_t blocks = 0;
    uint64_t bfree = 0;
    uint64_t bavail = 0;
    uint64_t files = 0;
    uint64_t ffree = 0;
    uint64_t favail = 0;
    uint64_t namemax = 255;
};

struct PosixStat {
    uint64_t size = 0;
    uint64_t blocks = 0;
    int64_t atime_ns = 0;
    int64_t mtime_ns = 0;
    int64_t ctime_ns = 0;
    uint32_t mode = 0;
    uint32_t nlink = 1;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t ino = 0;
    bool is_dir = false;
    bool is_symlink = false;
};

struct PosixDirEntry {
    std::string name;
    uint64_t ino = 0;
    uint32_t mode = 0;
    uint64_t size = 0;
    int64_t atime_ns = 0;
    int64_t mtime_ns = 0;
    int64_t ctime_ns = 0;
    bool is_dir = false;
};

/**
 * 纯 POSIX 语义文件系统接口（FA14.04）。
 *
 * 供 Linux 用户态文件系统移植（如 ext2 / btrfs-progs / squashfuse）直接实现：
 *   - 所有路径为 UTF-8 且以 '/' 分隔（相对根目录，无前导 '/'）；
 *   - 所有返回值为 0（成功）或正 errno（如 ENOENT / EEXIST / ENOSPC）；
 *   - 零 Win32 类型、零 std::wstring、零 FILETIME。
 */
class PosixFsOps {
public:
    virtual ~PosixFsOps() = default;

    virtual int stat(const char *path, PosixStat *out) = 0;
    virtual int open(const char *path, bool writeable, void **fh_out) = 0;
    virtual int create(const char *path, uint32_t mode, void **fh_out) = 0;
    virtual int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) = 0;
    virtual int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) = 0;
    virtual int close(void *fh) = 0;
    virtual int readdir(const char *path, std::vector<PosixDirEntry> *out) = 0;
    virtual int mkdir(const char *path, uint32_t mode) = 0;
    virtual int unlink(const char *path) = 0;
    virtual int rmdir(const char *path) = 0;
    virtual int rename(const char *from, const char *to) = 0;

    virtual int truncate(const char *path, uint64_t size) {
        (void)path;
        (void)size;
        return ENOTSUP;
    }
    virtual int ftruncate(void *fh, uint64_t size) {
        (void)fh;
        (void)size;
        return ENOTSUP;
    }
    virtual int flush(void *fh) {
        (void)fh;
        return 0;
    }
    virtual int fsync(void *fh, bool datasync) {
        (void)fh;
        (void)datasync;
        return 0;
    }
    virtual int chmod(const char *path, uint32_t mode) {
        (void)path;
        (void)mode;
        return ENOTSUP;
    }
    virtual int chown(const char *path, uint32_t uid, uint32_t gid) {
        (void)path;
        (void)uid;
        (void)gid;
        return ENOTSUP;
    }
    virtual int utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
        (void)path;
        (void)atime_ns;
        (void)mtime_ns;
        return ENOTSUP;
    }
    virtual int statfs(PosixStatVfs *out) {
        (void)out;
        return ENOTSUP;
    }
    virtual int access(const char *path, int mask) {
        (void)path;
        (void)mask;
        return ENOTSUP;
    }
    virtual int link(const char *target, const char *linkpath) {
        (void)target;
        (void)linkpath;
        return ENOTSUP;
    }
    virtual int symlink(const char *target, const char *linkpath) {
        (void)target;
        (void)linkpath;
        return ENOTSUP;
    }
    virtual int readlink(const char *path, std::string *target_out) {
        (void)path;
        (void)target_out;
        return ENOTSUP;
    }

    virtual bool is_readonly() const = 0;
    virtual std::string root_utf8() const = 0;

    /// PL01：可选缓存策略提示钩子（默认空实现）。
    virtual void configure_cache(const BackendCacheHints &hints) {
        (void)hints;
    }

    /// PL01：可选空闲缓存裁剪钩子（默认空实现）。
    virtual void trim_idle_caches(uint64_t idle_sec) {
        (void)idle_sec;
    }
};

/**
 * 将 PosixFsOps 一次性桥接为 Windows Backend 接口：
 * 集中处理 UTF-16 <-> UTF-8、'\' <-> '/'、FILETIME <-> ns、FILE_ATTRIBUTE <-> mode_t。
 */
class VFSBRIDGE_API PosixBackendAdapter final : public Backend {
public:
    explicit PosixBackendAdapter(std::unique_ptr<PosixFsOps> ops);
    ~PosixBackendAdapter() override;

    PosixFsOps *ops() const noexcept { return ops_.get(); }

    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) override;
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &path) override;
    int unlink(const std::wstring &path) override;
    int rmdir(const std::wstring &path) override;
    int rename(const std::wstring &from, const std::wstring &to) override;
    bool is_readonly() const override;
    std::wstring base_path() const override;

    int create_sparse(const std::wstring &path, uint64_t size, uint32_t attributes, FileHandle *out) override;
    int query_block(const std::wstring &path, uint64_t block_index, bool *allocated) override;
    int mark_block(const std::wstring &path, uint64_t block_index) override;
    int snapshot(const std::wstring &path, const std::wstring &snap_path) override;
    int rollback(const std::wstring &path, const std::wstring &snap_path) override;
    void configure_cache(const BackendCacheHints &hints) override;
    void trim_idle_caches(uint64_t idle_sec) override;
    int truncate(const std::wstring &path, uint64_t size) override;
    int flush(FileHandle fh) override;

private:
    std::unique_ptr<PosixFsOps> ops_;
};

} // namespace plyfs
