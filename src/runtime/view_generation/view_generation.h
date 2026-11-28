/** FA10D readonly provider; it does not enable any Manager capability. */
#pragma once

#include "runtime/view_generation/snapshot_codec.h"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>

namespace fastfs::view_generation {

enum class Status : uint32_t {
    Ok = 0,
    Unsupported,
    AccessDenied,
    InvalidArgument,
    IoError,
    Corrupt,
};

using RandomBytes = std::function<bool(uint8_t *bytes, size_t size)>;

class ViewGenerationProvider final : public ViewChangeSink {
public:
    class Lease {
    public:
        Lease() = default;
        ~Lease();
        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;
        Lease(Lease &&other) noexcept;
        Lease &operator=(Lease &&other) noexcept;

        bool valid() const;
        const SnapshotDescriptor &descriptor() const;
        bool open_verified(Artifact *artifact, std::string *error = nullptr) const;
        bool collectable() const;
        /// 返回释放后该旧 generation 是否已具备回收条件；不执行物理 GC。
        bool release();

    private:
        friend class ViewGenerationProvider;
        struct State;
        explicit Lease(std::shared_ptr<State> state);
        std::shared_ptr<State> state_;
    };

    ViewGenerationProvider(std::shared_ptr<VfsViewSource> source,
                           std::wstring store_root,
                           RandomBytes random_bytes = {});
    ~ViewGenerationProvider() override;

    ViewGenerationProvider(const ViewGenerationProvider &) = delete;
    ViewGenerationProvider &operator=(const ViewGenerationProvider &) = delete;

    Status build(std::string *error = nullptr);
    Status pin_current(Lease *lease, std::string *error = nullptr);
    Status open_verified(const fastfs_view_id &view_id,
                         const fastfs_generation_id &generation_id,
                         Artifact *artifact, std::string *error = nullptr) const;
    void invalidate(const ViewChange &change) override;
    void source_unavailable() override;
    void source_watch_failed();

    fastfs_view_id view_id() const;
    uint64_t invalidation_epoch() const { return epoch_.load(); }

private:
    bool initialize(std::string *error);
    bool make_id(fastfs_runtime_id *id, std::string *error) const;
    void retire_current_locked();

    std::shared_ptr<VfsViewSource> source_;
    std::wstring store_root_;
    RandomBytes random_bytes_;
    std::unique_ptr<ViewChangeSubscription> subscription_;
    // build 允许耗时 source callback，但同一 provider 的两个 build 不得交错发布。
    std::mutex build_mutex_;
    mutable std::mutex mutex_;
    std::atomic<uint64_t> epoch_{0};
    bool initialized_ = false;
    bool watch_failed_ = false;
    fastfs_view_id view_id_{};
    std::shared_ptr<Lease::State> current_;
};

} // namespace fastfs::view_generation
