/**
 * @file view_mutation.h
 * 视图修改完成事件。与只读内容失效 ViewChange 相互独立。
 */
#pragma once

#include "view_source.h"

enum class ViewMutationKind : uint32_t { Changed, Deleted, Renamed };
enum class ViewMutationScope : uint32_t { Path, Subtree };

struct ViewMutation {
    ViewMutationKind kind = ViewMutationKind::Changed;
    ViewMutationScope scope = ViewMutationScope::Path;
    std::wstring relative_path;
    // 仅 Renamed 使用目标；一个事件包含两端，不拆成两次回调。
    ViewMutationScope destination_scope = ViewMutationScope::Path;
    std::wstring destination_path;
};

class ViewMutationSink {
public:
    virtual ~ViewMutationSink() = default;
    virtual void on_mutation(const ViewMutation &mutation) = 0;
    virtual void source_unavailable() = 0;
};

class ViewMutationSubscription {
public:
    virtual ~ViewMutationSubscription() = default;
    virtual void stop() = 0;
};

class ViewMutationSource {
public:
    virtual ~ViewMutationSource() = default;
    virtual std::unique_ptr<ViewMutationSubscription>
    subscribe(ViewMutationSink &sink) = 0;
};

/**
 * 发布者只提交已观察到成功完成的视图操作；读取、水合、PRE、lower 失效和
 * Global 丢事件不是修改完成。事件不证明用户意图、刷盘或 Git index 已更新。
 * 路径相对同一视图根；目录 Subtree 是候选范围，不是单个 index 路径。
 *
 * publish 同步调用 sink，不同线程可以同时进入同一 sink，顺序不保证。
 * sink 只能复制事件/投递内存工作，不在回调内调用 Git 或扫描磁盘。
 * 所有 stop/close/析构须由外部所有者串行调用，且不持有回调所需锁；
 * 禁止从本分发器的任何回调内调用这些生命周期操作或销毁 sink。
 * stop 返回后不再访问该 sink；正常 stop 不报告 source_unavailable。
 * close 关闭准入并排空全部修改回调，再向仍活跃的 sink 各报告一次不可用。
 * 排空不代替消费者工作线程退出；所有者还须收束发布线程，不能让析构与
 * 外部仍在使用该 dispatcher 对象的调用并发。
 */
class VFSBRIDGE_API ViewMutationDispatcher final : public ViewMutationSource {
public:
    ViewMutationDispatcher();
    ~ViewMutationDispatcher() override;
    ViewMutationDispatcher(const ViewMutationDispatcher &) = delete;
    ViewMutationDispatcher &operator=(const ViewMutationDispatcher &) = delete;

    std::unique_ptr<ViewMutationSubscription>
    subscribe(ViewMutationSink &sink) override;
    void publish(const ViewMutation &mutation);
    void close();

private:
    struct State;
    std::shared_ptr<State> state_;
    friend class ViewMutationSubscriptionImpl;
};
