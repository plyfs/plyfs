/**
 * @file projfs_view_source.h
 *
 * ProjFS 挂载根的保守只读视图适配器。数据枚举/读取通过宿主前端提供的
 * 回调完成，类本身不持有 Backend 指针，也不把 ProjFS API 带进 vfsbridge。
 */

#pragma once

#include "../../vfsbridge/view_source.h"
#include <functional>
#include <map>
#include <mutex>
#include <set>

class ProjFsViewSource final : public VfsViewSource {
public:
    using ListDirectoryFn = std::function<int(
        const std::wstring &, std::vector<DirEntry> *)>;
    using ReadContentFn = std::function<int(
        const std::wstring &, void *, size_t, uint64_t, size_t *)>;
    /// 每次严格 build 均重验 application-visible root 的空/非 reparse 前提。
    using ValidateRootFn = std::function<bool()>;

    ProjFsViewSource(std::wstring root_path,
                     ListDirectoryFn list_directory,
                     ReadContentFn read_content);
    /// 受控单 lower 严格视图：只接受已由同一长期 reader 证明的 backend。
    explicit ProjFsViewSource(Backend *strict_backend,
                              const BackendSnapshotEvidence &evidence,
                              ValidateRootFn validate_root);
    ~ProjFsViewSource() override;

    int build_snapshot(ViewSnapshotSink &sink,
                       uint64_t *generation) override;
    int build_verified_snapshot(ViewSnapshotSink &sink,
                                ViewSnapshotProvenance *provenance) override;
    int read_content(const ContentId &id, void *buffer,
                     size_t size, uint64_t offset,
                     size_t *bytes_read) override;

    std::unique_ptr<ViewChangeSubscription>
    subscribe(ViewChangeSink &sink) override {
        return changes_.subscribe(sink);
    }

    /// ProjFS NotificationCallback 调用此入口；事件只更新保守状态并广播。
    void notify_change(const ViewChange &change);
    void notify_tombstone(const std::wstring &path);

    /// lower 目录 watcher 调用此入口。外部 lower 变更只在当前代际
    /// 打开临时 dirty，下一次成功 build_snapshot 后恢复可证明的 immutable。
    void notify_external_change(const ViewChange &change);

    /// 卸载时先断开回调，随后前端才释放 lower/cache。
    void detach();

private:
    struct ContentRecord {
        std::wstring path;
        FileStat stat{};
    };

    static ContentId make_content_id(const std::wstring &path,
                                     const FileStat &stat);
    static uint64_t make_source_revision(const std::wstring &path,
                                         const FileStat &stat);
    static std::wstring parent_path(const std::wstring &path);
    static std::wstring join_path(const std::wstring &parent,
                                  const std::wstring &name);
    static bool ordinal_less(const std::wstring &a,
                             const std::wstring &b);
    static bool is_under(const std::wstring &path,
                         const std::wstring &prefix);

    int walk_directory(const std::wstring &path,
                       ViewSnapshotSink &sink,
                       uint64_t generation,
                       std::set<std::wstring> *seen);
    bool is_mutable(const std::wstring &path) const;
    bool is_dirty(const std::wstring &path) const;
    int strict_walk_directory(const std::wstring &path, ViewSnapshotSink &sink,
                              std::set<std::wstring> *seen, unsigned depth = 0);
    static ContentId strict_content_id(const BackendSnapshotEvidence &evidence,
                                       const std::wstring &path,
                                       const FileStat &stat);
    static bool strict_stat_equal(const FileStat &a, const FileStat &b);

    mutable std::mutex mutex_;
    std::wstring root_path_;
    ListDirectoryFn list_directory_;
    ReadContentFn read_content_;
    std::map<ContentId, ContentRecord> content_;
    std::set<std::wstring> mutable_paths_;
    std::set<std::wstring> dirty_paths_;
    bool dirty_global_ = false;
    std::set<std::wstring> tombstones_;
    uint64_t next_generation_ = 1;
    bool detached_ = false;
    Backend *strict_backend_ = nullptr;
    BackendSnapshotEvidence strict_evidence_{};
    bool strict_mode_ = false;
    bool strict_mutation_ = false;
    uint64_t strict_epoch_ = 1;
    ValidateRootFn validate_strict_root_;
    ViewChangeDispatcher changes_;
};
