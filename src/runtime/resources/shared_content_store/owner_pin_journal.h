/** SHARE-17：单 view 的持久 owner 意图/证明/释放记录；暂不接生产 Worker。 */
#pragma once

#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <memory>
#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::shared_content_store {

struct MachineStoreRoot;

/** Service 在首次 pin 时从 OS 捕获并持久绑定的 Worker 身份。
 * 这里不引用 Service 层类型，避免 Store 的持久格式依赖 named-pipe 实现。 */
struct OwnerPinPeerIdentity {
    std::vector<uint8_t> user_sid;
    std::vector<uint8_t> logon_sid;
    int32_t logon_session_high = 0;
    uint32_t logon_session_low = 0;
    uint32_t session_id = 0;
    uint32_t integrity_rid = 0;
    uint32_t process_id = 0;
    uint64_t process_creation_time = 0;
    std::wstring image_path;

    bool empty() const noexcept;
    bool valid() const noexcept;
    bool matches(const OwnerPinPeerIdentity &other) const noexcept;
};

struct OwnerPinIntent {
    fastfs_runtime_id client_id{};
    fastfs_runtime_id view_id{};
    fastfs_runtime_id pin_request_id{};
    fastfs_runtime_id unpin_request_id{};
    fastfs_runtime_id holder_id{};
    fastfs_runtime_id generation_id{};
    ObjectDescriptor descriptor;
    /* 仅由真实 Service Worker pin 路径写入；无身份的纯存储单元测试
     * 仍可使用日志，但永远不能通过 view-scoped 恢复授权。 */
    OwnerPinPeerIdentity worker_identity;

    bool valid() const;
};

enum class OwnerPinPhase {
    Missing,
    Intent,
    Proof,
    ReconcilePending,
    Released,
    Uncertain
};

struct OwnerPinRecord {
    OwnerPinPhase phase = OwnerPinPhase::Missing;
    OwnerPinIntent intent;
    PinLease proof;
};

/** Store ledger 已 Released，但 journal 仍为 Proof 时可见的崩溃窗口；
 * 这只是只读证据状态，不表示 journal 已修复或 Worker/registration 已收口。 */
enum class OwnerPinReleaseProofState {
    Unproven,
    StoreReleasedJournalPending,
    Released,
};

/**
 * 原有路径构造仅供隔离测试：journal_dir 必须由可信 owner 先创建并限制 DACL；
 * 机器域入口应传入已通过 open_machine_store_root 验证且仍持有句柄的根。
 * 已知 view_id 精确定位单文件，不扫描目录、不推断不存在的 proof，也不删除文件。
 * 文件破损/部分写入只能得到 Uncertain，不得直接 GC 或以新 ID 代替。
 * 机器域受信入口锚定已验证根，但 Worker 自动恢复尚未实施，生产接线继续关闭。
 */
class OwnerPinJournal final {
public:
    OwnerPinJournal(std::wstring journal_dir, fastfs_runtime_id view_id);
    /** 机器域受信入口：保持已验证的 root/parent/ancestor 句柄直至日志销毁。
     * 调用方必须先通过 open_machine_store_root 验证受保护 ACL 与根身份。 */
    OwnerPinJournal(std::shared_ptr<const MachineStoreRoot> trusted_root,
                    fastfs_runtime_id view_id);

    bool load(OwnerPinRecord *record, std::string *error = nullptr) const;
    bool persist_intent(const OwnerPinIntent &intent, std::string *error = nullptr) const;
    bool persist_proof(const OwnerPinIntent &intent, const PinLease &proof,
                       std::string *error = nullptr) const;
    /** Service 换 epoch 后追加新 proof；旧 proof 必须与日志最新版本一致。
     * 失败时保留旧凭据和远端 pin，不以旧 revision 误报可释放。 */
    bool persist_reconciled_proof(const OwnerPinIntent &intent,
                                  const PinLease &old_proof,
                                  const PinLease &new_proof,
                                  std::string *error = nullptr) const;
    /** 在改写 Store pin lease 前先落 durable intent；常规活挂载恢复仍要求原
     * Worker identity。终态 REMOVE 只有在 Service 已证明原 Worker HANDLE 退出、
     * registration 已清且持有精确 Removing operation 时，才可用下方窄 release
     * helper 继续 reconcile 并 UNPIN；Pending 期间不接受通用 UNPIN。 */
    bool persist_reconcile_pending(const OwnerPinIntent &intent,
                                   const PinLease &old_proof,
                                   std::string *error = nullptr) const;
    bool persist_released(const OwnerPinIntent &intent, const PinLease &released,
                          std::string *error = nullptr) const;

private:
    std::wstring path() const;
    bool root_ready() const;
    bool append(uint32_t phase, const OwnerPinIntent &intent,
                const PinLease *lease, bool create, std::string *error) const;
    std::wstring root_;
    fastfs_runtime_id view_id_{};
    std::shared_ptr<const MachineStoreRoot> trusted_root_;
};

/** 在 Service 当前已加载的权威 ledger 与受保护 owner journal 中交叉验证
 * 一个 Released view。拒绝缺失/损坏/身份不匹配或两份 durable state 不一致；
 * 本函数只读，不修复 journal、不操作 Worker，也不授予 REMOVE 能力。 */
bool query_owner_pin_release_proof(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    const ReservationIndexAdapter &store_authority,
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const OwnerPinPeerIdentity &expected_worker_identity,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record = nullptr,
    std::string *error = nullptr);

/** 仅当精确 Store ledger 已持久 Released、而 owner journal 仍为 Proof 时，
 * 追加 journal-only Released 记录并重新读取交叉验证。不会执行 UNPIN，亦不证明
 * Worker 已退出、registration 已清除或任何 OS section/handle 已关闭。 */
bool complete_owner_pin_release_journal_from_store_proof(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    const ReservationIndexAdapter &store_authority,
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const OwnerPinPeerIdentity &expected_worker_identity,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record = nullptr,
    std::string *error = nullptr);

/*
 * Service-only REMOVE cleanup. The caller must pass the original process HANDLE
 * retained by ServiceOwnedWorker; this function itself requires that HANDLE to
 * be signaled and verifies its PID/creation-time against the durable Worker
 * identity before any reconcile/UNPIN mutation. The caller must additionally
 * have fenced the registration/participant and cross-bound the expected intent
 * to the durable Removing operation. If the Store pin belongs to an older
 * Service epoch, this records ReconcilePending, reconciles the exact immutable
 * pin into the current epoch, then uses the intent's original UNPIN request key.
 * This is not a generic takeover/recovery API and rejects live, unknown, wrong,
 * or merely untracked process handles.
 */
bool release_owner_pin_after_verified_worker_exit(
    std::shared_ptr<const MachineStoreRoot> trusted_root,
    ReservationIndexAdapter &store_authority,
    HANDLE original_worker_process,
    const OwnerPinIntent &expected_intent,
    OwnerPinReleaseProofState *proof_state,
    OwnerPinRecord *record = nullptr,
    std::string *error = nullptr);

} // namespace fastfs::shared_content_store
