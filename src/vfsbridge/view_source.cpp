#include "view_source.h"

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace {

struct SubscriptionSlot {
    std::mutex mutex;
    std::condition_variable drained;
    ViewChangeSink *sink = nullptr;
    bool active = true;
    size_t in_flight = 0;
};

struct DispatcherState {
    std::mutex mutex;
    std::vector<std::shared_ptr<SubscriptionSlot>> slots;
    bool closed = false;
};

thread_local SubscriptionSlot *g_callback_slot = nullptr;

class DispatcherSubscription final : public ViewChangeSubscription {
public:
    DispatcherSubscription(std::weak_ptr<DispatcherState> state,
                           std::shared_ptr<SubscriptionSlot> slot)
        : state_(std::move(state)), slot_(std::move(slot)) {}

    ~DispatcherSubscription() override { stop(); }

    void stop() override {
        auto slot = slot_;
        if (!slot)
            return;
        slot_.reset();

        // 先摘掉 sink，阻止新的回调进入；再等待已经进入的回调排空。
        {
            std::lock_guard<std::mutex> lock(slot->mutex);
            slot->active = false;
            slot->sink = nullptr;
        }
        slot->drained.notify_all();

        if (g_callback_slot != slot.get()) {
            std::unique_lock<std::mutex> lock(slot->mutex);
            slot->drained.wait(lock, [&] { return slot->in_flight == 0; });
            lock.unlock();
        }

        if (auto state = state_.lock()) {
            std::lock_guard<std::mutex> state_lock(state->mutex);
            auto it = std::remove(state->slots.begin(), state->slots.end(),
                                  slot);
            state->slots.erase(it, state->slots.end());
        }
        state_.reset();
    }

private:
    std::weak_ptr<DispatcherState> state_;
    std::shared_ptr<SubscriptionSlot> slot_;
};

} // namespace

struct ViewChangeDispatcher::State : DispatcherState {};

ViewChangeDispatcher::ViewChangeDispatcher()
    : state_(std::make_shared<State>()) {}

ViewChangeDispatcher::~ViewChangeDispatcher() {
    close();
}

std::unique_ptr<ViewChangeSubscription> ViewChangeDispatcher::subscribe(
    ViewChangeSink &sink) {
    auto state = state_;
    if (!state)
        return nullptr;
    auto slot = std::make_shared<SubscriptionSlot>();
    slot->sink = &sink;
    {
        std::lock_guard<std::mutex> lock(state->mutex);
        if (state->closed)
            return nullptr;
        state->slots.push_back(slot);
    }
    return std::make_unique<DispatcherSubscription>(state, std::move(slot));
}

void ViewChangeDispatcher::publish(const ViewChange &change) {
    auto state = state_;
    if (!state)
        return;
    std::vector<std::shared_ptr<SubscriptionSlot>> slots;
    {
        std::lock_guard<std::mutex> lock(state->mutex);
        if (state->closed)
            return;
        slots = state->slots;
    }

    for (const auto &slot : slots) {
        ViewChangeSink *sink = nullptr;
        {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (!slot->active || !slot->sink)
                continue;
            ++slot->in_flight;
            sink = slot->sink;
        }
        SubscriptionSlot *previous_slot = g_callback_slot;
        g_callback_slot = slot.get();
        try {
            sink->invalidate(change);
        } catch (...) {
            // 订阅回调不应把驱动线程异常带出分发器；无论如何都要
            // 递减 in-flight，保证 stop()/close() 不永久等待。
        }
        g_callback_slot = previous_slot;
        {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->in_flight != 0)
                --slot->in_flight;
            if (slot->in_flight == 0)
                slot->drained.notify_all();
        }
    }
}

void ViewChangeDispatcher::close() {
    auto state = state_;
    if (!state)
        return;
    std::vector<std::shared_ptr<SubscriptionSlot>> slots;
    {
        std::lock_guard<std::mutex> lock(state->mutex);
        if (state->closed)
            return;
        state->closed = true;
        slots.swap(state->slots);
    }
    for (const auto &slot : slots) {
        ViewChangeSink *sink = nullptr;
        {
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->active && slot->sink) {
                ++slot->in_flight;
                sink = slot->sink;
            }
            slot->active = false;
            slot->sink = nullptr;
        }
        if (sink) {
            SubscriptionSlot *previous_slot = g_callback_slot;
            g_callback_slot = slot.get();
            try {
                sink->source_unavailable();
            } catch (...) {
                // 与普通 invalidation 一样，不能让 source 关闭路径泄漏异常。
            }
            g_callback_slot = previous_slot;
            std::lock_guard<std::mutex> lock(slot->mutex);
            if (slot->in_flight != 0)
                --slot->in_flight;
            if (slot->in_flight == 0)
                slot->drained.notify_all();
        }
        slot->drained.notify_all();
        if (g_callback_slot != slot.get()) {
            std::unique_lock<std::mutex> lock(slot->mutex);
            slot->drained.wait(lock, [&] { return slot->in_flight == 0; });
        }
    }
}
