/** P37-3b：ProjFsViewSource 真实回调适配器的纯单元测试。 */

#include "../src/frontends/projfs/projfs_view_source.h"

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

static int g_failed = 0;
#define ASSERT_TRUE(condition, message) do { \
    if (!(condition)) { std::printf("FAIL: %s\n", message); ++g_failed; return 1; } \
} while (0)

class Sink final : public ViewChangeSink {
public:
    void invalidate(const ViewChange &change) override {
        std::lock_guard<std::mutex> lock(mutex);
        ++count;
        last = change;
    }
    void source_unavailable() override {
        std::lock_guard<std::mutex> lock(mutex);
        ++unavailable_count;
    }
    std::mutex mutex;
    int count = 0;
    int unavailable_count = 0;
    ViewChange last{};
};

static const ViewEntry *find_entry(const std::vector<ViewEntry> &entries,
                                   const std::wstring &path) {
    for (const auto &entry : entries)
        if (entry.relative_path == path)
            return &entry;
    return nullptr;
}

int main() {
    std::printf("===== P37-3b ProjFsViewSource Tests =====\n");
    std::map<std::wstring, std::vector<DirEntry>> directories;
    directories[L""] = {
        {L"dir", FILE_ATTRIBUTE_DIRECTORY, 0, 0, 0, 1},
        {L"small.txt", FILE_ATTRIBUTE_NORMAL, 5, 0, 0, 2},
    };
    directories[L"dir"] = {
        {L"nested.bin", FILE_ATTRIBUTE_NORMAL, 6, 0, 0, 3},
    };
    std::map<std::wstring, std::string> contents{{L"small.txt", "hello"},
                                                  {L"dir\\nested.bin", "nested"}};

    auto source = std::make_shared<ProjFsViewSource>(
        L"C:\\virtual-root",
        [&](const std::wstring &path, std::vector<DirEntry> *out) {
            auto it = directories.find(path);
            if (it == directories.end()) return ENOENT;
            *out = it->second;
            return 0;
        },
        [&](const std::wstring &path, void *buffer, size_t size,
            uint64_t offset, size_t *read) {
            *read = 0;
            auto it = contents.find(path);
            if (it == contents.end()) return ENOENT;
            if (offset >= it->second.size()) return 0;
            size_t n = std::min(size,
                                it->second.size() - static_cast<size_t>(offset));
            std::memcpy(buffer, it->second.data() + offset, n);
            *read = n;
            return 0;
        });

    VectorViewSnapshotSink sink;
    uint64_t generation = 0;
    ASSERT_TRUE(source->build_snapshot(sink, &generation) == 0,
                "初始 ProjFS 快照失败");
    ASSERT_TRUE(generation != 0 &&
                    find_entry(sink.entries(), L"")->completeness ==
                        DirectoryCompleteness::Partial,
                "ProjFS 根目录未保守标记 partial");
    const ViewEntry *file = find_entry(sink.entries(), L"small.txt");
    ASSERT_TRUE(file && file->kind == ViewEntryKind::ImmutableFile,
                "lower 文件未发布为 immutable");
    ContentId id = file->content_id;
    const ViewEntry *nested = find_entry(sink.entries(), L"dir\\nested.bin");
    ASSERT_TRUE(nested && nested->kind == ViewEntryKind::ImmutableFile,
                "nested lower 文件未发布为 immutable");
    ContentId nested_id = nested->content_id;
    char buffer[16]{};
    size_t read = 0;
    ASSERT_TRUE(source->read_content(id, buffer, sizeof(buffer), 0, &read) == 0 &&
                    std::string(buffer, read) == "hello",
                "ProjFS content broker 回调内容错误");

    Sink changes;
    auto subscription = source->subscribe(changes);
    ASSERT_TRUE(subscription != nullptr, "ProjFS 变更订阅创建失败");
    source->notify_change({ViewChangeKind::Path, L"small.txt", 0});
    ASSERT_TRUE(changes.count == 1, "ProjFS 变更通知未送达");
    ASSERT_TRUE(source->read_content(id, buffer, sizeof(buffer), 0, &read) ==
                    EAGAIN,
                "dirty 文件仍返回旧 content");

    // lower 外部写入只使当前代际 dirty；新快照发布后应恢复 immutable，
    // 否则 watcher 会把所有后续 generation 永久降级为 passthrough。
    source->notify_external_change({ViewChangeKind::Path,
                                    L"dir\\nested.bin", 0});
    ASSERT_TRUE(source->read_content(nested_id, buffer, sizeof(buffer), 0, &read) ==
                    EAGAIN,
                "external dirty 未阻止旧 content");
    sink = VectorViewSnapshotSink();
    ASSERT_TRUE(source->build_snapshot(sink, &generation) == 0,
                "external dirty 后重建快照失败");
    nested = find_entry(sink.entries(), L"dir\\nested.bin");
    ASSERT_TRUE(nested && nested->kind == ViewEntryKind::ImmutableFile,
                "external dirty 清理后未恢复 immutable");

    directories[L""].erase(directories[L""].begin() + 1);
    source->notify_tombstone(L"small.txt");
    sink = VectorViewSnapshotSink();
    ASSERT_TRUE(source->build_snapshot(sink, &generation) == 0,
                "删除后的 ProjFS 快照失败");
    const ViewEntry *tombstone = find_entry(sink.entries(), L"small.txt");
    ASSERT_TRUE(tombstone && tombstone->kind == ViewEntryKind::Tombstone,
                "ProjFS tombstone 未发布");

    // merged source（非 strict backend）不具备 verified snapshot 能力，必须返回
    // ENOTSUP 而不是 EAGAIN：前者表示"能力不存在"（Worker 可回退 legacy READY），
    // 后者表示"strict source 已建立但失效"（必须 fail closed）。
    VectorViewSnapshotSink verified_sink;
    ViewSnapshotProvenance verified_provenance{};
    ASSERT_TRUE(source->build_verified_snapshot(verified_sink, &verified_provenance) == ENOTSUP,
                "merged source 的 verified snapshot 必须报 ENOTSUP 而非 EAGAIN");

    subscription->stop();
    int notifications = changes.count;
    source->notify_change({ViewChangeKind::Global, L"", 0});
    ASSERT_TRUE(changes.count == notifications,
                "停止订阅后仍收到 ProjFS 变更");
    Sink availability;
    auto active_subscription = source->subscribe(availability);
    ASSERT_TRUE(active_subscription != nullptr, "active source health 订阅创建失败");
    source->detach();
    source->detach();
    ASSERT_TRUE(availability.unavailable_count == 1 && changes.unavailable_count == 0,
                "detach 应恰好通知活跃订阅，正常 stop 不得误报 source failure");
    ASSERT_TRUE(source->build_snapshot(sink, &generation) == EAGAIN,
                "detach 后仍能构建 ProjFS 快照");

    std::printf("PASS: ProjFsViewSource 快照/内容/失效/tombstone/生命周期\n");
    return 0;
}
