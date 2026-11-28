#include "view_mutation_barrier.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <set>
#include <stdexcept>
#include <vector>

namespace gitfs {
namespace {
uint64_t random_epoch() {
    uint64_t value = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&value), sizeof(value), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0 || !value) {
        throw std::runtime_error("source barrier epoch RNG");
    }
    return value;
}
} // namespace

struct BarrieredViewMutationSource::State {
    struct Slot {
        ViewMutationSink *sink = nullptr;
        bool active = true;
        size_t in_flight = 0;
    };
    mutable std::mutex mutex;
    std::condition_variable drained, cv;
    std::vector<std::shared_ptr<Slot>> slots;
    std::set<uint64_t> active_seqs;
    uint64_t epoch = random_epoch();
    uint64_t published_seq = 0;
    uint64_t delivered_count = 0;
    uint64_t dropped_count = 0;
    uint64_t barrier_seq = 0;
    bool closed = false;
};

class BarrieredSubscriptionImpl final : public ViewMutationSubscription {
public:
    using State = BarrieredViewMutationSource::State;
    BarrieredSubscriptionImpl(std::shared_ptr<State> state, std::shared_ptr<State::Slot> slot)
        : state_(std::move(state)), slot_(std::move(slot)) {}
    ~BarrieredSubscriptionImpl() override { stop(); }

    void stop() override {
        if (!slot_) return;
        auto slot = std::move(slot_);
        std::unique_lock<std::mutex> lock(state_->mutex);
        slot->active = false;
        slot->sink = nullptr;
        auto &slots = state_->slots;
        slots.erase(std::remove(slots.begin(), slots.end(), slot), slots.end());
        state_->drained.wait(lock, [&] { return slot->in_flight == 0; });
    }

private:
    std::shared_ptr<State> state_;
    std::shared_ptr<State::Slot> slot_;
};

BarrieredViewMutationSource::BarrieredViewMutationSource() : state_(std::make_shared<State>()) {}
BarrieredViewMutationSource::~BarrieredViewMutationSource() { close(); }

std::unique_ptr<ViewMutationSubscription> BarrieredViewMutationSource::subscribe(ViewMutationSink &sink) {
    auto slot = std::make_shared<State::Slot>();
    slot->sink = &sink;
    auto subscription = std::make_unique<BarrieredSubscriptionImpl>(state_, slot);
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->closed) return nullptr;
    state_->slots.push_back(std::move(slot));
    return subscription;
}

void BarrieredViewMutationSource::publish(const ViewMutation &mutation) {
    std::vector<std::shared_ptr<State::Slot>> slots;
    uint64_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        if (state_->closed) return;
        if (state_->slots.empty()) {
            ++state_->dropped_count;
            state_->cv.notify_all();
            return;
        }
        slots = state_->slots;
        seq = ++state_->published_seq;
        state_->active_seqs.insert(seq);
    }
    bool delivered_any = false;
    for (const auto &slot : slots) {
        ViewMutationSink *sink = nullptr;
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            if (!slot->active || state_->closed) continue;
            ++slot->in_flight;
            sink = slot->sink;
        }
        bool ok = false;
        try {
            sink->on_mutation(mutation);
            ok = true;
        } catch (...) {
        }
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            --slot->in_flight;
            if (!ok) ++state_->dropped_count;
            else delivered_any = true;
            state_->drained.notify_all();
        }
    }
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->active_seqs.erase(seq);
        if (delivered_any) ++state_->delivered_count;
        else if (!state_->closed) ++state_->dropped_count;
        state_->cv.notify_all();
    }
}

void BarrieredViewMutationSource::report_dropped(uint64_t count) {
    if (!count) count = 1;
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->dropped_count += count;
    state_->cv.notify_all();
}

void BarrieredViewMutationSource::close() {
    std::vector<std::shared_ptr<State::Slot>> slots;
    std::vector<ViewMutationSink *> sinks;
    {
        std::unique_lock<std::mutex> lock(state_->mutex);
        if (state_->closed) return;
        slots = state_->slots;
        sinks.reserve(slots.size());
        for (const auto &slot : slots) sinks.push_back(slot->sink);
        state_->closed = true;
        state_->slots.clear();
        for (const auto &slot : slots) {
            slot->active = false;
            slot->sink = nullptr;
        }
        state_->cv.notify_all();
        state_->drained.wait(lock, [&] {
            return std::all_of(slots.begin(), slots.end(),
                               [](const auto &slot) { return slot->in_flight == 0; });
        });
    }
    for (auto *sink : sinks) {
        try {
            sink->source_unavailable();
        } catch (...) {
        }
    }
}

SourceBarrierResult BarrieredViewMutationSource::fence(std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(state_->mutex);
    if (state_->closed) {
        return {SourceBarrierCode::Closed,
                {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count, false},
                "source closed"};
    }
    if (state_->dropped_count > 0) {
        return {SourceBarrierCode::Dropped,
                {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count, false},
                "source dropped events"};
    }
    const uint64_t target = state_->published_seq;
    auto quiet_up_to_target = [&] {
        return state_->active_seqs.empty() || *state_->active_seqs.begin() > target;
    };
    const bool ready = state_->cv.wait_for(lock, timeout, [&] {
        return state_->closed || state_->dropped_count > 0 || quiet_up_to_target();
    });
    if (state_->closed) {
        return {SourceBarrierCode::Closed,
                {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count, false},
                "source closed during barrier"};
    }
    if (state_->dropped_count > 0) {
        return {SourceBarrierCode::Dropped,
                {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count, false},
                "source dropped events during barrier"};
    }
    if (!ready) {
        return {SourceBarrierCode::Timeout,
                {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count, false},
                "source barrier timeout"};
    }
    return {SourceBarrierCode::Ok,
            {state_->epoch, ++state_->barrier_seq, state_->delivered_count, 0, true},
            ""};
}

SourceBarrierSnapshot BarrieredViewMutationSource::snapshot() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return {state_->epoch, state_->barrier_seq, state_->delivered_count, state_->dropped_count,
            !state_->closed && state_->dropped_count == 0};
}

} // namespace gitfs
