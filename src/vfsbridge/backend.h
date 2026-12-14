/**
 * @file backend.h
 *
 * Backend 抽象接口。
 * OverlayFS 通过此接口与不同存储后端交互：
 *   - NtfsBackend  : 基于 Win32 API 的本地目录（Phase 0-4 的 upper 和 Phase 0 的 lower）
 *   - DwarfsBackend: 基于 libdwarfs 的压缩只读镜像（Phase 1+ 的 lower）
 *
 * 所有路径均使用宽字符（std::wstring），以 Win32 习惯使用反斜杠分隔。
 * 路径相对于后端根目录，首字符不应为 '\'。
 */

#pragma once
#include <array>
#include <cerrno>
#include <cstdint>
#include <string>
#include <vector>

/* ------------------------------------------------------------------ */
/*  FileStat — 文件元数据                                              */
/* ------------------------------------------------------------------ */
struct FileStat {
    uint64_t file_size = 0;       // 文件大小（字节）
    uint64_t alloc_size = 0;      // 分配大小
    uint64_t creation_time = 0;   // FILETIME 单位（100-ns 间隔，1601-01-01 epoch）
    uint64_t last_access_time = 0;
    uint64_t last_write_time = 0;
    uint32_t attributes = 0;      // Win32 FILE_ATTRIBUTE_*
    uint64_t index_number = 0;    // 文件索引号（可选）
    bool     is_directory = false;
};

/* ------------------------------------------------------------------ */
/*  DirEntry — 目录条目                                                */
/* ------------------------------------------------------------------ */
struct DirEntry {
    std::wstring name;
    uint32_t     attributes = 0;
    uint64_t     file_size = 0;
    uint64_t     creation_time = 0;
    uint64_t     last_access_time = 0;
    uint64_t     last_write_time = 0;
};

/* ------------------------------------------------------------------ */
/*  FileHandle — 不透明文件句柄                                         */
/* ------------------------------------------------------------------ */
using FileHandle = void *;

/*
 * 可验证的、仅限本挂载生命周期的 backend 证据。它不是 FA10A ObjectDigest，
 * 也不允许用路径、时间或实现枚举冒充内容身份。
 */
struct BackendSnapshotEvidence {
    static constexpr uint32_t kSchemaVersion = 1;
    uint32_t schema_version = 0;
    std::array<uint8_t, 32> source_digest{};
    std::array<uint8_t, 32> backend_digest{};

    bool valid() const {
        auto nonzero = [](const std::array<uint8_t, 32> &digest) {
            for (uint8_t byte : digest) if (byte != 0) return true;
            return false;
        };
        return schema_version == kSchemaVersion && nonzero(source_digest) &&
               nonzero(backend_digest);
    }
    bool operator==(const BackendSnapshotEvidence &other) const {
        return schema_version == other.schema_version &&
               source_digest == other.source_digest &&
               backend_digest == other.backend_digest;
    }
    bool operator!=(const BackendSnapshotEvidence &other) const {
        return !(*this == other);
    }
};

/* ------------------------------------------------------------------ */
/*  BackendCacheHints — 前端向后端传递的缓存策略提示（PL01）           */
/* ------------------------------------------------------------------ */
struct BackendCacheHints {
    bool     prefer_zero_data_cache = false; // ProjFS 等已有 OS 占位符的前端置 true
    bool     has_data_cache_mb      = false;
    size_t   data_cache_mb          = 0;     // 显式指定数据缓存上限（MiB）
    bool     has_idle_ttl_sec       = false;
    uint64_t idle_ttl_sec           = 90;    // 空闲清理 TTL（秒），0 表示禁用
};

/* ------------------------------------------------------------------ */
/*  Backend — 抽象基类                                                 */
/* ------------------------------------------------------------------ */
class Backend {
public:
    virtual ~Backend() = default;

    /// 获取文件/目录属性。路径不存在返回错误码（如 ENOENT）。
    virtual int stat(const std::wstring &path, FileStat *out) = 0;

    /// 打开现有文件。返回的 handle 用于后续 read/write/close。
    /// @param writeable 若为 true，以读写模式打开；否则只读。
    virtual int open(const std::wstring &path, FileHandle *out, bool writeable = false) = 0;

    /// 创建新文件（CREATE_NEW）。如果文件已存在则失败。
    virtual int create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) = 0;

    /// 读取文件数据。
    virtual int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
                     size_t *bytes_read) = 0;

    /// 写入文件数据。
    virtual int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
                      size_t *bytes_written) = 0;

    /// 关闭并释放文件句柄。
    virtual int close(FileHandle fh) = 0;

    /// 读取目录内容。
    virtual int readdir(const std::wstring &path, std::vector<DirEntry> *out) = 0;

    /// 创建目录。
    virtual int mkdir(const std::wstring &path) = 0;

    /// 删除文件。
    virtual int unlink(const std::wstring &path) = 0;

    /// 删除空目录。
    virtual int rmdir(const std::wstring &path) = 0;

    /// 重命名/移动文件或目录（同一后端内）。
    virtual int rename(const std::wstring &from, const std::wstring &to) = 0;

    /// 后端是否为只读。
    virtual bool is_readonly() const = 0;

    /// 后端的根目录绝对路径（仅用于诊断/日志）。
    virtual std::wstring base_path() const = 0;

    /// 返回同一长期 reader 所见的挂载本地快照证据；默认明确不支持。
    virtual int snapshot_evidence(BackendSnapshotEvidence *out) {
        if (out) *out = {};
        return ENOTSUP;
    }

    /// 检查路径是否存在。
    bool exists(const std::wstring &path) {
        return path_exists(path);
    }

    // ------------------------------------------------------------------
    // 稀疏文件 / Block-level COW 支持
    // ------------------------------------------------------------------

    /// 创建稀疏文件（仅分配元数据，不写入数据）。
    /// 文件大小 = size，物理占用 = 0（后续 write 时按块分配）。
    /// @param path      相对路径
    /// @param size      文件逻辑大小
    /// @param attributes Win32 文件属性
    /// @param out       返回文件句柄（可写）
    /// @return 0 成功；EROFS 后端只读；其他错误码
    virtual int create_sparse(const std::wstring &path, uint64_t size,
                              uint32_t attributes, FileHandle *out) = 0;

    /// 查询文件块是否已物理写入（cowmap 检查）。
    /// @param path        相对路径
    /// @param block_index 块索引（从 0 开始）
    /// @param written     [out] true=已写入 upper, false=仍来自 lower
    /// @return 0 成功；ENOENT cowmap 不存在
    virtual int query_block(const std::wstring &path, uint64_t block_index,
                            bool *written) = 0;

    /// 标记文件块为已写入（cowmap 更新）。
    /// @param path        相对路径
    /// @param block_index 块索引
    /// @return 0 成功
    virtual int mark_block(const std::wstring &path, uint64_t block_index) = 0;

    // ------------------------------------------------------------------
    // Snapshot / Rollback 支持
    // ------------------------------------------------------------------

    /// 创建稀疏文件的快照（拷贝 cowmap + 元数据）。
    /// 快照存储在 {base_path}\.snapshots\{snapshot_name}\ 下。
    /// @param path          相对路径
    /// @param snapshot_name 快照名称
    /// @return 0 成功；ENOENT 文件无 cowmap（非稀疏 COW 文件）；EROFS 只读后端
    virtual int snapshot(const std::wstring &path,
                         const std::wstring &snapshot_name) = 0;

    /// 回滚稀疏文件到快照状态。
    /// 从 {base_path}\.snapshots\{snapshot_name}\ 恢复 cowmap + 元数据。
    /// @param path          相对路径
    /// @param snapshot_name 快照名称
    /// @return 0 成功；ENOENT 快照不存在；EROFS 只读后端
    virtual int rollback(const std::wstring &path,
                         const std::wstring &snapshot_name) = 0;

    // ------------------------------------------------------------------
    // PL01：缓存治理与空闲裁剪钩子（默认空实现，不破坏既有后端插件）
    // ------------------------------------------------------------------

    /// 前端/宿主在挂载初始化阶段向后端下发缓存策略提示（例如 ProjFS 禁用重复 data cache）。
    virtual void configure_cache(const BackendCacheHints &hints) {
        (void)hints;
    }

    /// 触发空闲缓存回收：回收超过 idle_sec 秒未访问的内存数据与冷元数据条目。
    /// idle_sec == 0 表示立即强制回收全部可回收缓存。
    virtual void trim_idle_caches(uint64_t idle_sec) {
        (void)idle_sec;
    }

    /// 可选诊断接口：返回后端当前缓存命中/块池统计摘要（用于轻量日志与诊断，默认空串）。
    virtual std::string format_cache_stats() const {
        return {};
    }

    // ------------------------------------------------------------------
    // v0.2.2：可写单层后端扩展（置尾以兼容既有 v3 vtable 槽位）
    // ------------------------------------------------------------------

    /// 截断或扩展文件至指定字节大小（单层可写非 NTFS 后端如 SFTP/exFAT/ext2 支持）。
    virtual int truncate(const std::wstring &path, uint64_t size) {
        (void)path;
        (void)size;
        return ENOTSUP;
    }

    /// 刷新已打开文件句柄的缓冲数据至底层后端（默认空操作返回 0）。
    virtual int flush(FileHandle fh) {
        (void)fh;
        return 0;
    }

    /// 快速存在性探测（置尾以兼容既有 vtable；默认回退 stat）。
    virtual bool path_exists(const std::wstring &path) {
        FileStat st;
        return 0 == stat(path, &st);
    }
};
