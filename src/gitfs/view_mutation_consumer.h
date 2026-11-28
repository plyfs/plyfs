// SL-4.14：source订阅适配到唯一协调owner；未接旧CLI或真实mount。
#pragma once
#include "view_mutation_coordination.h"

namespace gitfs {
enum class MutationConsumerFailure {
    None, SourceMissing, OwnerStartFailed, SubscriptionRejected, SubscriptionException,
    SourceUnavailable, EnqueueFailed
};
struct MutationConsumerStatus {
    bool subscribed = false, stopping = false, stopped = false;
    MutationConsumerFailure failure = MutationConsumerFailure::None;
    // 输入、水位、epoch及真实事务仅来自owner，不维护第二份队列/计数。
    CoordinationStatus coordination;
    bool active() const {
        return subscribed && !stopping && !stopped && failure == MutationConsumerFailure::None &&
            coordination.failure == CoordinationCode::Ok &&
            (coordination.phase == CoordinationPhase::Running || coordination.phase == CoordinationPhase::Quiescing ||
             coordination.phase == CoordinationPhase::Leased || coordination.phase == CoordinationPhase::Reconciling);
    }
    bool drained() const {
        return failure == MutationConsumerFailure::None && coordination.failure == CoordinationCode::Ok &&
            !coordination.inflight && coordination.accepted == coordination.acknowledged;
    }
};
class ViewMutationConsumer final : private ViewMutationSink {
public:
    // 实际source默认固定UnprovenSource；仅显式传入有效ViewMutationSourceBarrier才启用屏障域。
    explicit ViewMutationConsumer(CoordinationOptions options);
    ViewMutationConsumer(CoordinationOptions options, ViewMutationSourceBarrier *barrier);
    ~ViewMutationConsumer() override;
    ViewMutationConsumer(const ViewMutationConsumer &) = delete;
    ViewMutationConsumer &operator=(const ViewMutationConsumer &) = delete;
    bool start(ViewMutationSource *source); // 单次；owner准备后锁外subscribe，支持同步回调。
    MutationConsumerStatus status() const;
    CoordinationEndpoint endpoint() const; // 仅active时提供；不从marker推断能力。
    bool wait_for_completion(uint64_t sequence, std::chrono::milliseconds timeout) const;
    bool wait_for_phase(CoordinationPhase phase, std::chrono::milliseconds timeout) const;
    // 先封Begin，订阅stop排空callback，再封owner普通准入并join。
    // 未完成输入/失败保留；停止不是成功ack屏障，须查看drained和coordination。
    MutationConsumerStatus stop();
    // start/stop/析构与source.close/析构由外部串行，禁止在callback内调用。
    // source与sink至少活到订阅排空及owner join；status/wait可并发。
private:
    void on_mutation(const ViewMutation &) override;
    void source_unavailable() override;
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace gitfs
