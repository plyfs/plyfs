/**
 * FA10 SHARE-46：Service epoch 内有界异步 MOUNT operation ledger。
 * 仅验证内存状态机与 queue 丢弃回执，不启动 Service/Worker 或修改 SCM。
 */

#include "runtime/service/service_mount_operation_ledger.h"
#include "runtime/service/service_worker_launch_queue.h"

#include <atomic>
#include <cstdio>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)

class ScopedEvent final {
public:
    ScopedEvent() : handle_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ScopedEvent()
    {
        if (handle_ != nullptr) CloseHandle(handle_);
    }
    ScopedEvent(const ScopedEvent &) = delete;
    ScopedEvent &operator=(const ScopedEvent &) = delete;
    HANDLE get() const noexcept { return handle_; }
    bool valid() const noexcept { return handle_ != nullptr; }

private:
    HANDLE handle_ = nullptr;
};

bool signaled(HANDLE event, DWORD timeout_ms = 5000)
{
    return event != nullptr &&
           WaitForSingleObject(event, timeout_ms) == WAIT_OBJECT_0;
}

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (std::size_t index = 0; index != sizeof(out->bytes); ++index)
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

fastfs_request_key make_key(uint8_t seed)
{
    fastfs_request_key key{};
    key.struct_size = static_cast<uint32_t>(sizeof(key));
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, seed);
    make_id(&key.request_id, static_cast<uint8_t>(seed + 67));
    return key;
}

std::array<uint8_t, 32> make_digest(uint8_t seed)
{
    std::array<uint8_t, 32> digest{};
    for (std::size_t index = 0; index != digest.size(); ++index)
        digest[index] = static_cast<uint8_t>(seed + index + 1);
    return digest;
}

bool same_snapshot_identity(
    const fastfs::service::ServiceMountOperationSnapshot &left,
    const fastfs::service::ServiceMountOperationSnapshot &right)
{
    return left.service_epoch == right.service_epoch &&
           fastfs_request_key_equal(&left.request_key, &right.request_key) &&
           left.intent_digest == right.intent_digest;
}

} // namespace

int main()
{
    using fastfs::service::ServiceMountOperationAcceptResult;
    using fastfs::service::ServiceMountOperationLedger;
    using fastfs::service::ServiceMountOperationLookupResult;
    using fastfs::service::ServiceMountOperationState;
    using fastfs::service::ServiceWorkerLaunchQueue;

    ServiceMountOperationLedger ledger(9001);
    const fastfs_request_key key = make_key(1);
    const auto digest = make_digest(5);
    fastfs::service::ServiceMountOperationSnapshot snapshot;

    CHECK("初始 operation 被保留为 Accepted",
          ledger.reserve(9001, key, digest, &snapshot) ==
                  ServiceMountOperationAcceptResult::Created &&
              snapshot.state == ServiceMountOperationState::Accepted &&
              snapshot.service_epoch == 9001 &&
              snapshot.result == FASTFS_STATUS_BUSY);
    const auto original = snapshot;
    CHECK("同 key 同摘要重放原 operation，不创建第二项",
          ledger.reserve(9001, key, digest, &snapshot) ==
                  ServiceMountOperationAcceptResult::Replay &&
              same_snapshot_identity(original, snapshot) &&
              ledger.record_count() == 1);
    auto different_digest = digest;
    different_digest[0] ^= 0x80;
    CHECK("同 key 不同摘要冲突且不覆盖原项",
          ledger.reserve(9001, key, different_digest, &snapshot) ==
                  ServiceMountOperationAcceptResult::Conflict &&
              ledger.query(9001, key, &snapshot) ==
                  ServiceMountOperationLookupResult::Found &&
              snapshot.intent_digest == digest);
    CHECK("错误 epoch 的 reserve 明确返回 StaleEpoch",
          ledger.reserve(9002, key, digest, &snapshot) ==
              ServiceMountOperationAcceptResult::StaleEpoch);
    CHECK("错误 epoch 查询不是 NotFound",
          ledger.query(9002, key, &snapshot) ==
              ServiceMountOperationLookupResult::StaleEpoch);
    CHECK("无效 request key 与全零摘要都被拒绝",
          ledger.reserve(9001, fastfs_request_key{}, digest, &snapshot) ==
                  ServiceMountOperationAcceptResult::Invalid &&
              ledger.reserve(9001, make_key(2),
                             std::array<uint8_t, 32>{}, &snapshot) ==
                  ServiceMountOperationAcceptResult::Invalid);

    CHECK("Accepted 可单向进入 Starting",
          ledger.mark_starting(9001, key) &&
              !ledger.mark_starting(9001, key) &&
              ledger.query(9001, key, &snapshot) ==
                  ServiceMountOperationLookupResult::Found &&
              snapshot.state == ServiceMountOperationState::Starting);
    CHECK("Starting 不能被 pending-discard 回执取消",
          !ledger.cancel_accepted(9001, key));
    CHECK("成功状态或取消状态不能伪装成 Failed",
          !ledger.mark_failed(9001, key, FASTFS_STATUS_OK) &&
              !ledger.mark_failed(9001, key, FASTFS_STATUS_CANCELLED));
    CHECK("非成功错误可终结 Starting，终态不可覆盖",
          ledger.mark_failed(9001, key, FASTFS_STATUS_IO) &&
              !ledger.mark_failed(9001, key, FASTFS_STATUS_INTERNAL) &&
              ledger.query(9001, key, &snapshot) ==
                  ServiceMountOperationLookupResult::Found &&
              snapshot.state == ServiceMountOperationState::Failed &&
              snapshot.result == FASTFS_STATUS_IO);

    const fastfs_request_key cancelled_key = make_key(3);
    CHECK("仍处于 Accepted 的 pending operation 可取消一次",
          ledger.reserve(9001, cancelled_key, make_digest(11), &snapshot) ==
                  ServiceMountOperationAcceptResult::Created &&
              ledger.cancel_accepted(9001, cancelled_key) &&
              !ledger.cancel_accepted(9001, cancelled_key) &&
              !ledger.mark_starting(9001, cancelled_key) &&
              ledger.query(9001, cancelled_key, &snapshot) ==
                  ServiceMountOperationLookupResult::Found &&
              snapshot.state == ServiceMountOperationState::Cancelled &&
              snapshot.result == FASTFS_STATUS_CANCELLED);
    CHECK("终态重复请求仍重放原取消结果",
          ledger.reserve(9001, cancelled_key, make_digest(11), &snapshot) ==
                  ServiceMountOperationAcceptResult::Replay &&
              snapshot.state == ServiceMountOperationState::Cancelled);

    const fastfs_request_key retry_key = make_key(4);
    CHECK("确定 queue submit 失败后可撤销未公开的 reservation",
          ledger.reserve(9001, retry_key, make_digest(17), &snapshot) ==
                  ServiceMountOperationAcceptResult::Created &&
              ledger.abandon_unqueued(9001, retry_key) &&
              ledger.query(9001, retry_key, &snapshot) ==
                  ServiceMountOperationLookupResult::NotFound &&
              ledger.reserve(9001, retry_key, make_digest(17), &snapshot) ==
                  ServiceMountOperationAcceptResult::Created);
    CHECK("Starting operation 不允许走未入队回滚",
          ledger.mark_starting(9001, retry_key) &&
              !ledger.abandon_unqueued(9001, retry_key));

    ServiceMountOperationLedger capacity_ledger(9003);
    bool first_pending_batch_accepted = true;
    for (std::size_t index = 0; index !=
         ServiceMountOperationLedger::kMaximumPending; ++index) {
        const auto pending_key = make_key(static_cast<uint8_t>(index + 1));
        fastfs::service::ServiceMountOperationSnapshot pending_snapshot;
        const bool accepted = capacity_ledger.reserve(
            9003, pending_key, make_digest(static_cast<uint8_t>(index + 30)),
            &pending_snapshot) == ServiceMountOperationAcceptResult::Created;
        first_pending_batch_accepted = first_pending_batch_accepted && accepted;
    }
    fastfs::service::ServiceMountOperationSnapshot capacity_snapshot;
    CHECK("接受 65 个 pending 后达到硬上限，下一项 BUSY",
          first_pending_batch_accepted &&
              capacity_ledger.pending_count() ==
                  ServiceMountOperationLedger::kMaximumPending &&
              capacity_ledger.reserve(9003, make_key(170), make_digest(90),
                                      &capacity_snapshot) ==
                  ServiceMountOperationAcceptResult::Busy);
    bool cancelled_pending_batch = true;
    for (std::size_t index = 0; index !=
         ServiceMountOperationLedger::kMaximumPending; ++index) {
        cancelled_pending_batch = cancelled_pending_batch &&
            capacity_ledger.cancel_accepted(
                9003, make_key(static_cast<uint8_t>(index + 1)));
    }
    bool filled_terminal_records = true;
    for (std::size_t index = ServiceMountOperationLedger::kMaximumPending;
         index != ServiceMountOperationLedger::kMaximumRecordsPerEpoch;
         ++index) {
        const auto terminal_key = make_key(static_cast<uint8_t>(index + 1));
        filled_terminal_records = filled_terminal_records &&
            capacity_ledger.reserve(
                9003, terminal_key,
                make_digest(static_cast<uint8_t>(index + 30)),
                &capacity_snapshot) == ServiceMountOperationAcceptResult::Created &&
            capacity_ledger.cancel_accepted(9003, terminal_key);
    }
    CHECK("终态仍保留到 epoch 结束，不 LRU 淘汰或复用 key",
          cancelled_pending_batch && filled_terminal_records &&
              capacity_ledger.record_count() ==
                  ServiceMountOperationLedger::kMaximumRecordsPerEpoch &&
              capacity_ledger.pending_count() == 0 &&
              capacity_ledger.reserve(9003, make_key(200), make_digest(210),
                                      &capacity_snapshot) ==
                  ServiceMountOperationAcceptResult::Busy);

    ServiceMountOperationLedger submit_failure_ledger(9004);
    const fastfs_request_key not_queued_key = make_key(5);
    CHECK("queue 未启动导致的 submit 失败可清除临时预留",
          submit_failure_ledger.reserve(
              9004, not_queued_key, make_digest(23), &snapshot) ==
                  ServiceMountOperationAcceptResult::Created &&
              ServiceWorkerLaunchQueue{}.submit([](HANDLE) {}) ==
                  FASTFS_STATUS_BUSY &&
              submit_failure_ledger.abandon_unqueued(9004, not_queued_key) &&
              submit_failure_ledger.record_count() == 0);

    ServiceMountOperationLedger queue_ledger(9005);
    ServiceWorkerLaunchQueue queue;
    ScopedEvent blocker_started;
    ScopedEvent blocker_finished;
    CHECK("queue ledger 集成所需同步事件已创建",
          blocker_started.valid() && blocker_finished.valid());
    CHECK("隔离 queue 可启动", queue.start());
    CHECK("运行中的前置任务占住 queue worker",
          queue.submit([&](HANDLE stop_event) {
              SetEvent(blocker_started.get());
              WaitForSingleObject(stop_event, 10000);
              SetEvent(blocker_finished.get());
          }) == FASTFS_STATUS_OK && signaled(blocker_started.get()));
    const fastfs_request_key queued_key = make_key(6);
    CHECK("待处理 operation 先被保留",
          queue_ledger.reserve(9005, queued_key, make_digest(31), &snapshot) ==
              ServiceMountOperationAcceptResult::Created);
    std::atomic<unsigned int> queued_runs{0};
    std::atomic<unsigned int> discard_receipts{0};
    std::atomic<bool> discard_callback_reentered_queue{false};
    CHECK("queued operation 與 stop-discard callback 成功提交",
          queue.submit([&](HANDLE) {
              queue_ledger.mark_starting(9005, queued_key);
              queued_runs.fetch_add(1);
          }, [&] {
              discard_receipts.fetch_add(1);
              discard_callback_reentered_queue.store(
                  queue_ledger.cancel_accepted(9005, queued_key) &&
                  queue.pending_count() == 0);
          }) == FASTFS_STATUS_OK && queue.pending_count() == 1);
    queue.stop();
    CHECK("stop 丢弃未启动 operation 并返回锁外 Cancelled 状态",
          signaled(blocker_finished.get()) && queued_runs.load() == 0 &&
              discard_receipts.load() == 1 &&
              discard_callback_reentered_queue.load() &&
              queue_ledger.query(9005, queued_key, &snapshot) ==
                  ServiceMountOperationLookupResult::Found &&
              snapshot.state == ServiceMountOperationState::Cancelled &&
              snapshot.result == FASTFS_STATUS_CANCELLED);
    queue.stop();
    CHECK("重复 stop 不重复触发 operation 取消回执",
          discard_receipts.load() == 1);

    ServiceMountOperationLedger invalid_epoch_ledger(0);
    CHECK("零 Service epoch 的账本保持不可用",
          invalid_epoch_ledger.reserve(0, key, digest, &snapshot) ==
                  ServiceMountOperationAcceptResult::Invalid &&
              invalid_epoch_ledger.query(0, key, &snapshot) ==
                  ServiceMountOperationLookupResult::Invalid &&
              !invalid_epoch_ledger.mark_starting(0, key));

    std::printf("==== Service Mount Operation Ledger: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
