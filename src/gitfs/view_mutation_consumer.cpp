#include "view_mutation_consumer.h"
#include <mutex>
#include <utility>

namespace gitfs {
struct ViewMutationConsumer::State {
    explicit State(CoordinationOptions options, ViewMutationSourceBarrier *barrier)
        : owner(source_options(std::move(options), barrier)) {}
    static CoordinationOptions source_options(CoordinationOptions options, ViewMutationSourceBarrier *barrier) {
        if (barrier) {
            options.input_domain = CoordinationInputDomain::ProvenSourceBarrier;
            options.source_barrier = barrier;
        } else {
            options.input_domain = CoordinationInputDomain::UnprovenSource;
            options.source_barrier = nullptr;
        }
        return options;
    }
    mutable std::mutex mutex;
    ViewMutationCoordination owner;
    std::unique_ptr<ViewMutationSubscription> subscription;
    MutationConsumerFailure failure = MutationConsumerFailure::None;
    bool started = false, subscribed = false, stopping = false, stopped = false;
    void fail(MutationConsumerFailure value) {
        std::lock_guard lock(mutex);
        if (failure == MutationConsumerFailure::None) failure = value;
    }
};
ViewMutationConsumer::ViewMutationConsumer(CoordinationOptions options)
    : state_(std::make_unique<State>(std::move(options), nullptr)) {}
ViewMutationConsumer::ViewMutationConsumer(CoordinationOptions options, ViewMutationSourceBarrier *barrier)
    : state_(std::make_unique<State>(std::move(options), barrier)) {}
ViewMutationConsumer::~ViewMutationConsumer() { stop(); }
bool ViewMutationConsumer::start(ViewMutationSource *source) {
    auto &s = *state_;
    { std::lock_guard lock(s.mutex); if (s.started || s.stopped) return false; s.started = true; }
    if (!source) { s.fail(MutationConsumerFailure::SourceMissing); s.owner.source_unavailable(); return false; }
    if (!s.owner.start(true)) { s.fail(MutationConsumerFailure::OwnerStartFailed); return false; }
    // owner已能接收同步输入，但普通事务/Begin须等有效订阅确认。
    try { s.subscription = source->subscribe(*this); }
    catch (...) { s.fail(MutationConsumerFailure::SubscriptionException); s.owner.source_unavailable(); return false; }
    if (!s.subscription) { s.fail(MutationConsumerFailure::SubscriptionRejected); s.owner.source_unavailable(); return false; }
    {
        std::lock_guard lock(s.mutex); s.subscribed = true;
        if (s.failure != MutationConsumerFailure::None) return false;
    }
    return s.owner.confirm_subscription();
}
void ViewMutationConsumer::on_mutation(const ViewMutation &event) {
    // 不先接受/计数或锁consumer，返回时唯一owner台账已经包含原事件。
    if (!state_->owner.accept(event)) state_->fail(MutationConsumerFailure::EnqueueFailed);
}
void ViewMutationConsumer::source_unavailable() {
    state_->owner.source_unavailable(); state_->fail(MutationConsumerFailure::SourceUnavailable);
}
MutationConsumerStatus ViewMutationConsumer::status() const {
    auto &s = *state_; std::lock_guard lock(s.mutex);
    return {s.subscribed, s.stopping, s.stopped, s.failure, s.owner.status()};
}
CoordinationEndpoint ViewMutationConsumer::endpoint() const {
    return status().active() ? state_->owner.endpoint() : CoordinationEndpoint{};
}
bool ViewMutationConsumer::wait_for_completion(uint64_t sequence, std::chrono::milliseconds timeout) const {
    return state_->owner.wait_for_completion(sequence, timeout);
}
bool ViewMutationConsumer::wait_for_phase(CoordinationPhase phase, std::chrono::milliseconds timeout) const {
    return state_->owner.wait_for_phase(phase, timeout);
}
MutationConsumerStatus ViewMutationConsumer::stop() {
    auto &s = *state_;
    { std::lock_guard lock(s.mutex); if (s.stopped) return {s.subscribed, s.stopping, s.stopped, s.failure, s.owner.status()}; s.stopping = true; }
    s.owner.close_management();
    // 不能先request_close：尚在回调中的输入必须能进入同一owner台账。
    if (s.subscription) s.subscription->stop();
    s.owner.close();
    s.subscription.reset();
    { std::lock_guard lock(s.mutex); s.subscribed = false; s.stopping = false; s.stopped = true; }
    return status();
}
} // namespace gitfs
