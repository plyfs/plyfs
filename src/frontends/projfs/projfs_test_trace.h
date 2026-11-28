// SL-4.7测试私有协议；不属于vfsbridge ABI，产品构建不定义FASTFS_PROJFS_TEST_TRACE。
#pragma once
#include <windows.h>
#include <cstdint>

struct ProjfsTestTraceRecord {
    uint64_t sequence, call_id, qpc;
    uint32_t type, phase, notification;
    int32_t is_directory, hresult;
    const wchar_t *path, *destination;
};
using ProjfsTestTraceEmit = void (*)(const ProjfsTestTraceRecord *, void *);
using ProjfsTestTraceDrain = uint32_t (*)(ProjfsTestTraceEmit, void *, uint64_t *);

#ifdef FASTFS_PROJFS_TEST_TRACE
#include <atomic>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::projfs::test_trace {
struct Stored {
    ProjfsTestTraceRecord record{};
    std::wstring path, destination;
};
inline std::mutex mutex;
inline std::vector<Stored> pending;
inline uint64_t sequence = 0;
inline std::atomic<uint64_t> calls{0}, dropped{0};

// 唯一短锁只保护队列，不跨生产逻辑、ProjFS API或宿主emit。
inline void append(uint64_t id, uint32_t type, uint32_t phase, uint32_t notification,
                   int32_t is_directory, HRESULT hr, PCWSTR path, PCWSTR destination) noexcept {
    try {
        LARGE_INTEGER tick{};
        QueryPerformanceCounter(&tick);
        Stored value{{0, id, static_cast<uint64_t>(tick.QuadPart), type, phase,
                      notification, is_directory, static_cast<int32_t>(hr), nullptr, nullptr},
                     path ? path : L"", destination ? destination : L""};
        std::lock_guard<std::mutex> lock(mutex);
        if (pending.size() >= 4096) { ++dropped; return; }
        value.record.sequence = ++sequence;
        pending.push_back(std::move(value));
    } catch (...) { ++dropped; } // 诊断失败只令证据不完整，不改变callback结果。
}

class Call final {
public:
    Call(uint32_t type, uint32_t notification, int32_t is_directory,
         PCWSTR path, PCWSTR destination = nullptr) noexcept
        : id_(++calls), type_(type), notification_(notification), is_directory_(is_directory),
          path_(path), destination_(destination) {
        event(1, S_OK);
    }
    void write_begin(bool directory) noexcept { is_directory_ = directory ? 1 : 0; event(3, S_OK); }
    void write_end(HRESULT hr) noexcept { event(4, hr); }
    HRESULT finish(HRESULT hr) noexcept { event(2, hr); return hr; }
private:
    void event(uint32_t phase, HRESULT hr) noexcept {
        append(id_, type_, phase, notification_, is_directory_, hr, path_, destination_);
    }
    uint64_t id_;
    uint32_t type_, notification_;
    int32_t is_directory_;
    PCWSTR path_, destination_; // 仅本次callback栈内借用，队列总是复制值。
};

inline uint32_t drain(ProjfsTestTraceEmit emit, void *context, uint64_t *loss) {
    std::vector<Stored> batch;
    {
        std::lock_guard<std::mutex> lock(mutex);
        batch.swap(pending);
    }
    for (auto &value : batch) {
        value.record.path = value.path.c_str();
        value.record.destination = value.destination.c_str();
        emit(&value.record, context);
    }
    if (loss) *loss = dropped.load();
    return static_cast<uint32_t>(batch.size());
}
} // namespace fastfs::projfs::test_trace
#endif
