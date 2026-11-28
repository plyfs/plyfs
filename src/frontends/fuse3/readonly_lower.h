/**
 * @file readonly_lower.h
 *
 * FA12 LNX-2：Linux 只读目录 lower 视图封装（基于 plyfs::Path / plyfs_view）。
 *
 * 边界：
 *   - 仅支持 Linux/POSIX 只读目录 lower；不实现 COW、whiteout 或归档挂载；
 *   - 所有路径经 plyfs::Path(Filesystem, Sensitive, Posix) 解析与规范化；
 *   - 剥离写权限位并拒绝任何写标志（-EROFS）；
 *   - 过滤 Other 类型节点（FIFO/socket/设备）与含 '\' 的不兼容文件名。
 */

#pragma once

#include <plyfs/plyfs_view.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <vector>

namespace plyfs_fuse {

enum class SymlinkPolicy {
    Raw = 0,
    RejectEscape = 1,
};

struct ListDirStats {
    std::size_t filtered_other_count = 0;
    std::size_t filtered_invalid_name_count = 0;
};

class ReadonlyLower {
public:
    ReadonlyLower() = default;
    ~ReadonlyLower();

    ReadonlyLower(const ReadonlyLower &) = delete;
    ReadonlyLower &operator=(const ReadonlyLower &) = delete;

    /// 打开只读根目录 FD（O_RDONLY | O_DIRECTORY | O_CLOEXEC）。
    bool open_root(const std::string &lower_dir, std::string *err_out = nullptr);

    /// 幂等关闭根目录 FD。
    void close() noexcept;

    bool is_open() const noexcept { return root_fd_ >= 0; }
    const std::string &root_path() const noexcept { return root_path_; }
    void set_symlink_policy(SymlinkPolicy policy) noexcept {
        symlink_policy_ = policy;
    }
    SymlinkPolicy symlink_policy() const noexcept { return symlink_policy_; }

    /// 将 FUSE 传入的 POSIX 路径解析并规范化为相对段序列。
    /// 返回 0 成功，否则返回负 errno（如 -EINVAL / -EACCES / -ENOENT）。
    int resolve_segments(const char *fuse_path,
                         std::vector<std::string> *segments_out) const;

    /// 获取只读视图下的节点属性（AT_SYMLINK_NOFOLLOW，剥离写位 0222，过滤 Other）。
    int stat_path(const char *fuse_path, struct stat *st_out) const;

    /// 枚举目录并将结果经 plyfs::merge_directory_layers 归并排序。
    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out,
                 ListDirStats *stats_out = nullptr) const;

    /// 读取符号链接原始目标（不做宿主路径解析，经 plyfs::read_view_entry_symlink 校验）。
    int read_symlink(const char *fuse_path, std::string *target_out) const;

    /// 只读打开普通文件；含任何写标志均返回 -EROFS。
    int open_readonly_file(const char *fuse_path,
                           int flags,
                           int *fd_out,
                           uint64_t *size_out = nullptr) const;

    /// 线程安全位置读取（处理 EINTR 与短读；EOF 返回 0 且不修改剩余缓冲）。
    ssize_t pread_file(int fd, void *buf, size_t size, uint64_t offset) const;

    /// 返回只读挂载文件系统统计信息（f_flag |= ST_RDONLY，空闲块置 0）。
    int stat_fs(struct statvfs *st_out) const;

private:
    int open_parent_dir_fd(const std::vector<std::string> &segments,
                           int *parent_fd_out) const;

    int root_fd_ = -1;
    std::string root_path_;
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;
};

} // namespace plyfs_fuse
