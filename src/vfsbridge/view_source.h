/**
 * @file view_source.h
 *
 * 只读合并视图抽象。挂载前端/OverlayFs 通过此接口发布快照，
 * InjectFrontend 只消费快照和内容，不直接持有 Backend 指针。
 */

#pragma once

#include "backend.h"
#include "object_digest.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cerrno>
#include <memory>
#include <string>
#include <vector>

// FA11 C3：导出宏必须**跨平台可用**——POSIX 侧无 __declspec。
// Windows：dllexport/dllimport；其它平台：默认可见性（空即可）。
#ifndef VFSBRIDGE_API
#  ifdef _WIN32
#    ifdef VFSBRIDGE_BUILD
#      define VFSBRIDGE_API __declspec(dllexport)
#    else
#      define VFSBRIDGE_API __declspec(dllimport)
#    endif
#  else
#    define VFSBRIDGE_API
#  endif
#endif

enum class ViewEntryKind : uint32_t {
    Directory = 0,
    ImmutableFile = 1,
    Passthrough = 2,
    Tombstone = 3,
};

enum class DirectoryCompleteness : uint32_t {
    Partial = 0,
    Complete = 1,
};

struct ContentId {
    std::array<uint8_t, 32> bytes{};

    bool operator==(const ContentId &other) const { return bytes == other.bytes; }
    bool operator!=(const ContentId &other) const { return !(*this == other); }
    bool operator<(const ContentId &other) const { return bytes < other.bytes; }
    bool empty() const {
        for (uint8_t b : bytes) {
            if (b != 0) return false;
        }
        return true;
    }
};

struct ViewEntry {
    /// 相对于视图根的规范路径；根目录使用空字符串。
    std::wstring relative_path;
    ViewEntryKind kind = ViewEntryKind::Passthrough;
    FileStat stat{};
    ContentId content_id{};
    DirectoryCompleteness completeness = DirectoryCompleteness::Partial;
    uint64_t source_revision = 0;
    bool opaque = false;
};

/// 与 entries 在同一次 build 调用中取得的、由 source 证明的快照来源。
///
/// generation 仅保留 source 本地的诊断/新鲜度信息，绝不能转换为 runtime
/// generation ID。四个 SHA-256 摘要分别绑定 source、backend、layer 与
/// policy；任一缺失或全零时，此快照不能成为可发布的 immutable generation。
struct ViewSnapshotProvenance {
    static constexpr uint32_t kSchemaVersion = 1;

    uint32_t schema_version = 0;
    uint64_t source_generation = 0;
    std::array<uint8_t, 32> source_digest{};
    std::array<uint8_t, 32> backend_digest{};
    std::array<uint8_t, 32> layer_digest{};
    std::array<uint8_t, 32> policy_digest{};

    bool valid() const {
        const auto nonzero = [](const std::array<uint8_t, 32> &digest) {
            for (uint8_t byte : digest) {
                if (byte != 0)
                    return true;
            }
            return false;
        };
        return schema_version == kSchemaVersion &&
            nonzero(source_digest) && nonzero(backend_digest) &&
            nonzero(layer_digest) && nonzero(policy_digest);
    }
};

class ViewSnapshotSink {
public:
    virtual ~ViewSnapshotSink() = default;
    virtual int add(const ViewEntry &entry) = 0;
};

/// 单元测试和 manifest writer 使用的简单收集器。
class VectorViewSnapshotSink final : public ViewSnapshotSink {
public:
    int add(const ViewEntry &entry) override {
        entries_.push_back(entry);
        return 0;
    }

    const std::vector<ViewEntry> &entries() const { return entries_; }
    std::vector<ViewEntry> take_entries() { return std::move(entries_); }

private:
    std::vector<ViewEntry> entries_;
};

enum class ViewChangeKind : uint32_t {
    Path,
    Subtree,
    Global,
};

struct ViewChange {
    ViewChangeKind kind = ViewChangeKind::Global;
    std::wstring relative_path;
    uint64_t source_revision = 0;
};

class ViewChangeSink {
public:
    virtual ~ViewChangeSink() = default;
    virtual void invalidate(const ViewChange &change) = 0;

    /// active source 已关闭、detach 或 watcher 已失效。默认实现保持旧 sink
    /// 的源兼容；需要发布 immutable current 的消费者必须 fail closed。
    virtual void source_unavailable() {}
};

class ViewChangeSubscription {
public:
    virtual ~ViewChangeSubscription() = default;
    virtual void stop() = 0;
};

/**
 * 视图变更分发器。
 *
 * 前端回调通常来自驱动线程，而 InjectFrontend 的订阅对象又会在宿主
 * 停止流程中销毁。分发器把两者之间的生命周期和 in-flight 回调计数
 * 封装起来：stop()/close() 返回后，不会再有回调访问旧的 ViewChangeSink。
 * close() 还会向仍活跃的 sink 恰好一次报告 source_unavailable；单个订阅
 * 正常 stop() 不会被误报为 source failure。
 */
class VFSBRIDGE_API ViewChangeDispatcher {
public:
    ViewChangeDispatcher();
    ~ViewChangeDispatcher();

    ViewChangeDispatcher(const ViewChangeDispatcher &) = delete;
    ViewChangeDispatcher &operator=(const ViewChangeDispatcher &) = delete;

    std::unique_ptr<ViewChangeSubscription> subscribe(ViewChangeSink &sink);
    void publish(const ViewChange &change);
    void close();

private:
    struct State;
    std::shared_ptr<State> state_;
};

class VfsViewSource {
public:
    virtual ~VfsViewSource() = default;

    /// 输出一份逻辑上完整、单一代际的快照。
    virtual int build_snapshot(ViewSnapshotSink &sink,
                               uint64_t *generation) = 0;

    /// 输出 entries 和同次读取的、已验证来源证明。默认不支持：旧 source
    /// 只能服务既有 consumer，不能被 ViewGenerationProvider 当作生产来源。
    virtual int build_verified_snapshot(ViewSnapshotSink &sink,
                                        ViewSnapshotProvenance *provenance) {
        (void)sink;
        (void)provenance;
        return -1;
    }

    /// 只在宿主/broker 调用。ContentId 未知或源版本变化时返回错误码。
    virtual int read_content(const ContentId &id, void *buffer,
                             size_t size, uint64_t offset,
                             size_t *bytes_read) = 0;

    /// 可选的强对象摘要查询。旧 source 默认不提供，调用方必须保守回退。
    /// 摘要同时绑定版本、算法、域和逻辑长度，不能由 ContentId 替代。
    virtual int query_content_digest(const ContentId &id,
                                     ObjectDigest *digest) {
        (void)id;
        (void)digest;
        return ENOTSUP;
    }

    /// 变更订阅是可选能力；nullptr 表示调用方必须保守禁用可变范围 fast path。
    virtual std::unique_ptr<ViewChangeSubscription>
    subscribe(ViewChangeSink &sink) {
        (void)sink;
        return nullptr;
    }
};
