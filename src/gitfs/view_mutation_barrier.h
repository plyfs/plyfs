#pragma once
#include "../vfsbridge/view_mutation.h"
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

namespace gitfs {

struct SourceBarrierSnapshot {
    uint64_t source_epoch = 0;
    uint64_t barrier_sequence = 0;
    uint64_t delivered_count = 0;
    uint64_t dropped_count = 0;
    bool healthy = false;
};

enum class SourceBarrierCode {
    Ok,
    Unsupported,
    Timeout,
    Closed,
    Dropped,
    Unhealthy,
    EpochChanged,
    Internal
};

struct SourceBarrierResult {
    SourceBarrierCode code = SourceBarrierCode::Unsupported;
    SourceBarrierSnapshot snapshot;
    std::string detail;
    explicit operator bool() const noexcept { return code == SourceBarrierCode::Ok; }
};

class ViewMutationSourceBarrier {
public:
    virtual ~ViewMutationSourceBarrier() = default;
    // 须在owner状态锁外且非回调线程调用；不得把空队列冒充完成屏障。
    virtual SourceBarrierResult fence(std::chrono::milliseconds timeout) = 0;
};

// 产品层具屏障发布器：追踪每个已观察修改的在途交付与投递失败/丢事件，不修改vfsbridge ABI3。
class BarrieredViewMutationSource final : public ViewMutationSource, public ViewMutationSourceBarrier {
public:
    BarrieredViewMutationSource();
    ~BarrieredViewMutationSource() override;
    BarrieredViewMutationSource(const BarrieredViewMutationSource &) = delete;
    BarrieredViewMutationSource &operator=(const BarrieredViewMutationSource &) = delete;

    std::unique_ptr<ViewMutationSubscription> subscribe(ViewMutationSink &sink) override;
    void publish(const ViewMutation &mutation);
    void report_dropped(uint64_t count = 1);
    void close();
    SourceBarrierResult fence(std::chrono::milliseconds timeout) override;
    SourceBarrierSnapshot snapshot() const;

private:
    struct State;
    std::shared_ptr<State> state_;
    friend class BarrieredSubscriptionImpl;
};

} // namespace gitfs
