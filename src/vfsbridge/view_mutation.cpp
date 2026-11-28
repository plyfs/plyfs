#include "view_mutation.h"

#include <algorithm>
#include <condition_variable>
#include <mutex>

struct ViewMutationDispatcher::State {
    struct Slot {
        ViewMutationSink *sink;
        bool active = true;
        size_t in_flight = 0;
    };
    std::mutex mutex;
    std::condition_variable drained;
    std::vector<std::shared_ptr<Slot>> slots;
    bool closed = false;
};

class ViewMutationSubscriptionImpl final : public ViewMutationSubscription {
public:
    using State = ViewMutationDispatcher::State;
    ViewMutationSubscriptionImpl(std::shared_ptr<State> state,
                                 std::shared_ptr<State::Slot> slot)
        : state_(std::move(state)), slot_(std::move(slot)) {}
    ~ViewMutationSubscriptionImpl() override { stop(); }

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

ViewMutationDispatcher::ViewMutationDispatcher() : state_(std::make_shared<State>()) {}
ViewMutationDispatcher::~ViewMutationDispatcher() { close(); }

std::unique_ptr<ViewMutationSubscription>
ViewMutationDispatcher::subscribe(ViewMutationSink &sink) {
    auto slot = std::make_shared<State::Slot>();
    slot->sink = &sink;
    auto subscription = std::make_unique<ViewMutationSubscriptionImpl>(state_, slot);
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->closed) return nullptr;
    state_->slots.push_back(std::move(slot));
    return subscription;
}

void ViewMutationDispatcher::publish(const ViewMutation &mutation) {
    std::vector<std::shared_ptr<State::Slot>> slots;
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        if (state_->closed) return;
        slots = state_->slots;
    }
    for (const auto &slot : slots) {
        ViewMutationSink *sink;
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            if (!slot->active || state_->closed) continue;
            ++slot->in_flight;
            sink = slot->sink;
        }
        try {
            sink->on_mutation(mutation);
        } catch (...) {
            // 驱动调用线程不能收到消费者异常；计数必须在异常后同样排空。
        }
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            --slot->in_flight;
            state_->drained.notify_all();
        }
    }
}

void ViewMutationDispatcher::close() {
    std::vector<std::shared_ptr<State::Slot>> slots;
    std::vector<ViewMutationSink *> sinks;
    {
        std::unique_lock<std::mutex> lock(state_->mutex);
        if (state_->closed) return;
        // 先完成可能分配内存的复制，再关闭准入，避免半关闭状态。
        slots = state_->slots;
        sinks.reserve(slots.size());
        for (const auto &slot : slots) sinks.push_back(slot->sink);
        state_->closed = true;
        state_->slots.clear();
        for (const auto &slot : slots) {
            slot->active = false;
            slot->sink = nullptr;
        }
        state_->drained.wait(lock, [&] {
            return std::all_of(slots.begin(), slots.end(),
                [](const auto &slot) { return slot->in_flight == 0; });
        });
    }
    for (auto *sink : sinks) {
        try {
            sink->source_unavailable();
        } catch (...) {
            // 一个消费者异常不能跳过其他活跃订阅的关闭通知。
        }
    }
}
