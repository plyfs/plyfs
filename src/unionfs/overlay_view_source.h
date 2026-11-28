/**
 * @file overlay_view_source.h
 *
 * OverlayFs 到 VfsViewSource 的只读适配器。
 */

#pragma once

#include "overlayfs.h"
#include "../vfsbridge/view_source.h"
#include <atomic>
#include <map>
#include <mutex>

class OverlayViewSource final : public VfsViewSource {
public:
    /// overlay 由挂载前端拥有；销毁 overlay 前必须调用 detach()。
    explicit OverlayViewSource(OverlayFs *overlay);

    int build_snapshot(ViewSnapshotSink &sink,
                       uint64_t *generation) override;
    int read_content(const ContentId &id, void *buffer,
                     size_t size, uint64_t offset,
                     size_t *bytes_read) override;

    std::unique_ptr<ViewChangeSubscription>
    subscribe(ViewChangeSink &sink) override {
        return changes_.subscribe(sink);
    }

    /// Overlay 前端在完成/开始写操作时调用；通知本身不执行任何 COW。
    void notify_change(const ViewChange &change);

    void detach();

private:
    struct ContentRecord {
        std::wstring path;
        FileStat stat{};
    };

    int walk_directory(const std::wstring &path,
                       ViewSnapshotSink &sink,
                       uint64_t generation);
    static ContentId make_content_id(const std::wstring &path,
                                     const FileStat &stat);
    static uint64_t make_source_revision(const std::wstring &path,
                                         const FileStat &stat);
    static bool same_source(const FileStat &a, const FileStat &b);

    std::mutex mutex_;
    OverlayFs *overlay_ = nullptr;
    ViewChangeDispatcher changes_;
    std::map<ContentId, ContentRecord> content_;
    std::atomic<uint64_t> next_generation_{1};
};
