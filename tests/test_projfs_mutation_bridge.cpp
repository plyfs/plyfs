// SL-4.3：生产通知 helper 的映射与 source 生命周期，无挂载 / 文件 / Git 操作。
#include "frontends/projfs/projfs_mutation_bridge.h"
#include <cstdio>

using fastfs::projfs::ProjFsMutationBridge;
namespace {
unsigned total = 0, failed = 0;
void check(bool ok, const char *label) {
    ++total;
    if (!ok) ++failed;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
struct Sink final : ViewMutationSink {
    ProjFsMutationBridge *bridge = nullptr;
    std::vector<ViewMutation> events;
    unsigned unavailable = 0;
    bool getter_empty_on_close = true;
    void on_mutation(const ViewMutation &event) override { events.push_back(event); }
    void source_unavailable() override {
        ++unavailable;
        if (bridge && bridge->source()) getter_empty_on_close = false;
    }
};

void notification_mapping() {
    ProjFsMutationBridge bridge;
    check(!bridge.source(), "未准备时能力缺席");
    bridge.notify(PRJ_NOTIFICATION_NEW_FILE_CREATED, false, L"unused", L"");
    bridge.prepare();
    auto source = bridge.source();
    Sink sink;
    auto subscription = source->subscribe(sink);
    check(subscription != nullptr, "准备后可订阅生产source");

    const PRJ_NOTIFICATION changed[] = {
        PRJ_NOTIFICATION_NEW_FILE_CREATED, PRJ_NOTIFICATION_FILE_OVERWRITTEN,
        PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_MODIFIED};
    for (auto notification : changed) {
        for (bool directory : {false, true}) {
            const auto before = sink.events.size();
            bridge.notify(notification, directory, L"子目录\\file name.txt", L"ignored");
            const auto *event = sink.events.size() == before + 1 ? &sink.events.back() : nullptr;
            check(event && event->kind == ViewMutationKind::Changed &&
                  event->relative_path == L"子目录\\file name.txt" &&
                  event->scope == (directory ? ViewMutationScope::Subtree : ViewMutationScope::Path) &&
                  event->destination_path.empty(), "创建 / 覆盖 / 关闭修改按文件或目录发布Changed");
        }
    }
    for (bool directory : {false, true}) {
        const auto before = sink.events.size();
        bridge.notify(PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_DELETED, directory, L"deleted", L"");
        const auto *event = sink.events.size() == before + 1 ? &sink.events.back() : nullptr;
        check(event && event->kind == ViewMutationKind::Deleted &&
              event->relative_path == L"deleted" &&
              event->scope == (directory ? ViewMutationScope::Subtree : ViewMutationScope::Path),
              "关闭后删除按文件或目录发布Deleted");
    }
    for (bool directory : {false, true}) {
        const auto before = sink.events.size();
        bridge.notify(PRJ_NOTIFICATION_FILE_RENAMED, directory, L"old\\name", L"new\\name");
        const auto *event = sink.events.size() == before + 1 ? &sink.events.back() : nullptr;
        const auto scope = directory ? ViewMutationScope::Subtree : ViewMutationScope::Path;
        check(event && event->kind == ViewMutationKind::Renamed &&
              event->relative_path == L"old\\name" && event->destination_path == L"new\\name" &&
              event->scope == scope && event->destination_scope == scope,
              "完成改名单事件携带源 / 目标及文件或目录范围");
    }
    const auto before_missing = sink.events.size();
    bridge.notify(PRJ_NOTIFICATION_FILE_RENAMED, false, L"old", L"");
    check(sink.events.size() == before_missing, "缺目标不伪造Renamed或Deleted");

    const PRJ_NOTIFICATION ignored[] = {
        PRJ_NOTIFICATION_PRE_DELETE, PRJ_NOTIFICATION_PRE_RENAME,
        PRJ_NOTIFICATION_PRE_SET_HARDLINK, PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL,
        PRJ_NOTIFICATION_FILE_OPENED, PRJ_NOTIFICATION_HARDLINK_CREATED,
        PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_NO_MODIFICATION,
        PRJ_NOTIFICATION_FILE_CONVERTED_TO_FULL, static_cast<PRJ_NOTIFICATION>(0x7fffffff)};
    for (auto notification : ignored) {
        const auto before = sink.events.size();
        bridge.notify(notification, false, L"path", L"destination");
        bridge.notify(notification, true, L"path", L"destination");
        check(sink.events.size() == before, "PRE / 读观察 / 未支持与未知通知不发布完成");
    }
    subscription->stop();
}

void generations_and_close() {
    ProjFsMutationBridge bridge;
    Sink first;
    first.bridge = &bridge;
    bridge.prepare();
    auto old = bridge.source();
    auto old_sub = old->subscribe(first);
    bridge.notify(PRJ_NOTIFICATION_FILE_OVERWRITTEN, false, L"first", L"");
    bridge.close(); // Start / proof 失败和 unmount 复用此生产入口，退场顺序另做调用点核对。
    check(!bridge.source() && first.unavailable == 1 && first.getter_empty_on_close,
          "关闭先摘source且不可用回调可重入getter");
    bridge.close();
    bridge.notify(PRJ_NOTIFICATION_NEW_FILE_CREATED, false, L"closed", L"");
    check(first.events.size() == 1 && first.unavailable == 1 && !old->subscribe(first),
          "重复关闭幂等且关闭后拒绝发布 / 新订阅");

    bridge.prepare();
    auto next = bridge.source();
    Sink second;
    second.bridge = &bridge;
    auto next_sub = next->subscribe(second);
    check(next && next != old && next_sub && !old->subscribe(first),
          "重试建立新代且外部持有的旧source保持关闭");
    bridge.notify(PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_MODIFIED, false, L"second", L"");
    check(second.events.size() == 1 && second.events[0].relative_path == L"second" &&
          first.events.size() == 1 && first.unavailable == 1, "新代发布不复活旧代");
    bridge.prepare();
    check(second.unavailable == 1 && second.getter_empty_on_close &&
          bridge.source() != next && !next->subscribe(second), "替换代也先关闭旧source且不持getter锁");
    old_sub->stop(); next_sub->stop();
    bridge.close();
    check(first.unavailable == 1 && second.unavailable == 1, "关闭后的旧订阅可从外部停止");
}

void helper_destruction() {
    Sink sink;
    std::shared_ptr<ViewMutationSource> held;
    std::unique_ptr<ViewMutationSubscription> subscription;
    {
        ProjFsMutationBridge bridge;
        sink.bridge = &bridge;
        bridge.prepare();
        held = bridge.source();
        subscription = held->subscribe(sink);
    }
    sink.bridge = nullptr;
    check(sink.unavailable == 1 && sink.getter_empty_on_close && !held->subscribe(sink),
          "helper析构关闭活跃source，外部shared_ptr不延长发布准入");
    subscription->stop(); subscription.reset(); held.reset();
    check(sink.unavailable == 1, "helper销毁后持有者与订阅可安全释放");
}
} // namespace

int main() {
    notification_mapping(); generations_and_close(); helper_destruction();
    std::printf("SL-4.3: %u/%u PASS\n", total - failed, total);
    return failed == 0 ? 0 : 1;
}
