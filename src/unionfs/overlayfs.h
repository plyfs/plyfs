/**
 * @file overlayfs.h
 *
 * OverlayFs — Overlay 核心引擎。
 *
 * 实现 Union View / Copy-On-Write / Whiteout / Rename 等核心语义。
 * 不直接调用 Win32 API，通过 Backend 接口操作上下两层。
 *
 * Whiteout 方案：文件标记法
 *   删除 foo.dll 时，在 upper 创建 foo.dll.wh（空文件）作为标记。
 *   readdir 时过滤 .wh 条目，同时屏蔽 lower 中对应的文件。
 */

#pragma once
#include "../vfsbridge/backend.h"
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <vector>
#include <functional>
#include <map>

/* ------------------------------------------------------------------ */
/*  Whiteout 辅助函数                                                  */
/* ------------------------------------------------------------------ */

/// 判断文件名是否为 whiteout 标记（以 .wh 结尾）
inline bool is_whiteout_name(const std::wstring &name) {
    return name.size() > 3 &&
           name.compare(name.size() - 3, 3, L".wh") == 0;
}

/// 判断文件名是否为 copy-up 内部临时文件
inline bool is_internal_tmp_name(const std::wstring &name) {
    return name.find(L".cowtmp.") != std::wstring::npos;
}

/// 构造 whiteout 标记文件名：name + ".wh"
inline std::wstring to_whiteout_name(const std::wstring &name) {
    return name + L".wh";
}

/// 从 whiteout 标记名还原原始文件名：去掉末尾 .wh
inline std::wstring from_whiteout_name(const std::wstring &wh_name) {
    return wh_name.substr(0, wh_name.size() - 3);
}

/* ------------------------------------------------------------------ */
/*  Opaque 目录辅助函数（类似 Docker overlayfs 的 trusted.overlay.opaque） */
/* ------------------------------------------------------------------ */

/// Opaque 标记文件名
inline const std::wstring &opaque_marker_name() {
    static const std::wstring name = L".opaque";
    return name;
}

/// 判断目录是否 opaque（upper 目录中存在 .opaque 标记文件）
inline bool is_opaque_dir(Backend *upper, const std::wstring &dir_path) {
    std::wstring marker = dir_path.empty() ? opaque_marker_name()
                                           : dir_path + L"\\" + opaque_marker_name();
    return upper->exists(marker);
}

/* ------------------------------------------------------------------ */
/*  LuResult — lookup 结果                                             */
/* ------------------------------------------------------------------ */
enum class Layer {
    NotFound,
    Upper,
    Lower,
    Whiteouted,   // 文件在 upper 中有 .wh 标记（视为已删除）
};

struct LookupResult {
    Layer  layer = Layer::NotFound;
    FileStat stat = {};
    int    lower_index = -1;
};

/* ------------------------------------------------------------------ */
/*  OverlayFs                                                         */
/* ------------------------------------------------------------------ */
class OverlayFs {
public:
    /// 创建 OverlayFS。传入 upper 和多个 lower 后端的所有权。
    /// lowers 从底到顶排列（lowers[0]=base 镜像，最后=最上层 patch）。
    /// lowers 可为空（单层模式）。
    OverlayFs(std::unique_ptr<Backend> upper,
              std::vector<std::unique_ptr<Backend>> lowers);

    /// 便捷构造：单 lower（向后兼容）
    OverlayFs(std::unique_ptr<Backend> upper, std::unique_ptr<Backend> lower);

    /// 查找路径在 overlay 中的位置。
    LookupResult lookup(const std::wstring &path);

    /// 打开文件。按 overlay 语义：优先 upper，回退 lower。
    /// @param for_write 若为 true 且文件在 lower 中，自动 copy-up 后再打开。
    /// @return 0 成功，errno 错误码。
    int open(const std::wstring &path, bool for_write, FileHandle *out, Layer *out_layer);

    /// 打开文件（扩展版）：额外返回来源 lower 下标（upper/白障为 -1）。
    /// **多 lower 场景必须用本函数**——只记 Layer 无法区分是哪一层，读/关会
    /// 一律打到 lowers_.back()（最上层 lower），深层文件读失败（SL-9）。
    int open_ex(const std::wstring &path, bool for_write, FileHandle *out,
                Layer *out_layer, int *out_lower_index);

    /// 按来源层取实际后端；lower_index 为 -1 时回退最上层 lower（兼容旧调用）
    Backend *backend_of(Layer layer, int lower_index) const;

    /// 路径当前可见的 lower 下标（-1 = 不在任何 lower 中；目录句柄用）
    int visible_lower_index(const std::wstring &path) const {
        return find_lower(path);
    }

    /// 创建新文件（始终在 upper 层）。
    int create(const std::wstring &path, uint32_t attributes, FileHandle *out);

    /// 统计文件信息（从已有 handle）。
    int stat_handle(FileHandle fh, Layer layer, FileStat *out);

    /// 读/写/关闭委托到对应后端。
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read);
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written);
    int close(FileHandle fh, Layer layer);

    /// 关闭句柄（按来源层精确路由；lower_index = -1 等价旧 close 行为）
    int close_at(FileHandle fh, Layer layer, int lower_index);

    /// Directory operations
    int mkdir(const std::wstring &path);

    /// Delete — 创建 whiteout（如果文件在 lower 中），从 upper 删除（如果存在）
    int delete_path(const std::wstring &path);

    /// Rename — 跨层处理
    int rename(const std::wstring &from, const std::wstring &to);

    /// Union readdir — 合并 upper + lower 视图
    int readdir(const std::wstring &path, std::vector<DirEntry> *out);

    /// 按当前可见层读取文件。供只读视图/broker 使用；不触发 copy-up。
    int read_visible(const std::wstring &path, void *buf, size_t size,
                     uint64_t offset, size_t *bytes_read);

    /// 获取后端指针（供 adapter 直接使用）
    Backend *upper_backend() const { return upper_.get(); }

    /// 获取最上层 lower 后端（不存在返回 nullptr）
    Backend *lower_backend() const {
        return lowers_.empty() ? nullptr : lowers_.back().get();
    }

    /// 获取所有 lower 后端（从底到顶）
    const std::vector<std::unique_ptr<Backend>> &lowers() const { return lowers_; }

    /// 获取当前实际提供 path 的最高优先级 lower；不存在返回 nullptr。
    Backend *visible_lower_backend(const std::wstring &path) const {
        int index = find_lower(path);
        return index < 0 ? nullptr : lowers_[(size_t)index].get();
    }

    /// 注册只读受保护路径（如 L".git"）：拒绝写打开、创建、删除、重命名（返回 EROFS）。
    void add_protected_path(const std::wstring &rel_path);

    /// 检查路径是否命中只读受保护规则（Windows 大小写不敏感）。
    bool is_protected_path(const std::wstring &rel_path) const;

    // ------------------------------------------------------------------
    // Block-level COW 支持（公开给测试和 adapter 使用）
    // ------------------------------------------------------------------

    /// 稀疏 COW 文件信息（记录 handle 对应的 lower 源）
    struct SparseCowInfo {
        std::wstring lower_path;   // lower 中的原始路径
        int lower_idx = -1;        // lowers_ 下标
    };

    /// 稀疏 COW 阈值：大于此大小的文件使用 block-level COW
    static constexpr uint64_t SPARSE_COW_THRESHOLD = 4 * 1024 * 1024;  // 4MB

    /// 稀疏 COW 块大小（必须与 NtfsBackend 的 COW_BLOCK_SIZE 一致）
    static constexpr uint64_t COW_BLOCK_SIZE = 65536;  // 64KB

    /// 稀疏 COW handle → 对应 lower 源信息
    std::map<FileHandle, SparseCowInfo> sparse_cow_handles_;

    /// 判断是否为空只读 upper（例如 NullReadOnlyUpperBackend），可跳过 upper/whiteout 查询
    bool has_empty_readonly_upper() const noexcept { return empty_ro_upper_; }

    // ------------------------------------------------------------------
    // Snapshot / Rollback
    // ------------------------------------------------------------------

    /// 对所有稀疏 COW 文件创建快照。
    /// 遍历 upper 后端中所有带 cowmap 的文件，逐个调用 backend->snapshot()。
    int snapshot_all(const std::wstring &snapshot_name);

    /// 回滚所有稀疏 COW 文件到快照状态。
    int rollback_all(const std::wstring &snapshot_name);

    /// 列出可用快照名称。
    std::vector<std::wstring> list_snapshots();

private:
    /// Copy-Up：将"最上层含有该路径的 lower"拷贝到 upper
    int copy_up(const std::wstring &path);

    /// 从高到低查找第一个存在该路径的 lower；返回其在 lowers_ 中的下标并可选回填 FileStat。
    /// 未找到返回 -1。
    int find_lower(const std::wstring &path, FileStat *out_stat = nullptr) const;

    /// 确保路径的父目录在 upper 中存在（copy-up 时自动创建）
    int ensure_parent(const std::wstring &path);

    /// 检查 path 的任一祖先目录是否在 upper 中被 opaque/whiteout/非目录遮挡
    bool is_lower_blocked_by_ancestor(const std::wstring &path) const;

    /// 将稀疏 COW 文件物化为完整实体文件并删除其 .cowmap（用于跨路径 rename 等）
    int materialize_sparse_cow(const std::wstring &path);

    /// 递归将目录及其下所有可见 lower 子项 copy-up 到 upper（用于目录 rename）
    int copy_up_dir_tree(const std::wstring &dir);

    /// 递归扫描 upper 中所有带 cowmap 后缀的文件
    int scan_cowmap_files(const std::wstring &dir, std::vector<DirEntry> *out);

    /// 递归扫描快照目录中的文件
    int scan_snap_dir(const std::wstring &snap_root, const std::wstring &rel,
                      std::vector<DirEntry> *out);

    std::unique_ptr<Backend> upper_;
    std::vector<std::unique_ptr<Backend>> lowers_;
    std::vector<std::wstring> protected_paths_lower_;
    std::array<std::mutex, 64> cow_locks_;
    std::mutex sparse_mutex_;
    std::atomic<size_t> sparse_handle_count_{0};
    std::atomic<uint64_t> tmp_seq_{0};
    bool empty_ro_upper_ = false;
};
