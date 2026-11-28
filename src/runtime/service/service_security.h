/**
 * @file service_security.h
 *
 * FA03B Windows 身份捕获、匹配和 Service 重认证 challenge。
 *
 * 这里是 Windows Service 内部 C++ 层，不是 portable C ABI。所有身份必须从 OS token、
 * named pipe client 和进程句柄重新捕获；调用方提交的 SID/PID/路径只能作为待验证数据，
 * 不能直接作为授权事实。
 */

#ifndef FASTFS_SERVICE_SECURITY_H
#define FASTFS_SERVICE_SECURITY_H

#include <windows.h>

#include "../../contracts/fastfs_runtime_contract.h"

#include <array>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fastfs::service {

using SecurityId = std::array<uint8_t, 16>;

bool security_id_is_zero(const SecurityId &value) noexcept;
bool security_id_equal(const SecurityId &left,
                       const SecurityId &right) noexcept;

/* 跨 wire 边界只复制 opaque 16-byte 内容，并重新验证 runtime ID 头。 */
bool security_id_from_runtime_id(const fastfs_runtime_id &value,
                                 SecurityId *out) noexcept;
bool runtime_id_from_security_id(const SecurityId &value,
                                 fastfs_runtime_id *out) noexcept;

enum class RegistrationRole : uint32_t {
    Manager = 1,
    Worker = 2
};

struct PeerIdentity final {
    std::vector<uint8_t> user_sid;
    /* TokenGroups 中由 SE_GROUP_LOGON_ID 标记的真实 Logon SID；不能由客户端自报。 */
    std::vector<uint8_t> logon_sid;
    LUID logon_session{};
    DWORD session_id = 0;
    DWORD integrity_rid = 0;
    DWORD process_id = 0;
    uint64_t process_creation_time = 0;
    std::wstring image_path;

    bool is_valid() const noexcept;
};

/* 验证来自 OS token 的 S-1-5-5-X-Y Logon SID 结构。 */
bool is_valid_logon_sid(const std::vector<uint8_t> &sid) noexcept;

/* 仅从已经由 OS 捕获的身份字段比较，不接受客户端自报字段。 */
bool identity_same_security_domain(const PeerIdentity &left,
                                   const PeerIdentity &right) noexcept;
bool identity_matches_exact_peer(const PeerIdentity &expected,
                                 const PeerIdentity &actual) noexcept;

bool capture_current_process_identity(PeerIdentity *out);
/* 从 Service 持有的原始进程 HANDLE 捕获 Token、PID、创建时间和映像；
 * 用于把刚建立、尚未读取首字节的 private pipe peer 绑定到精确子进程。 */
bool capture_process_identity_from_handle(HANDLE process, PeerIdentity *out);
bool capture_named_pipe_client_identity(HANDLE pipe,
                                        PeerIdentity *out,
                                        DWORD *error = nullptr,
                                        const char **failure_stage = nullptr);
/* 同次 pipe impersonation 返回调用方进程的最小只读/等待 HANDLE；由调用方 CloseHandle。 */
bool capture_named_pipe_client_identity_and_process(
    HANDLE pipe, PeerIdentity *out, HANDLE *client_process,
    DWORD *error = nullptr, const char **failure_stage = nullptr);
/* 同一次 pipe impersonation 捕获身份和源访问 Token；成功的 Token 由调用方 CloseHandle。
 * 必须在服务器读取本次请求之后调用；Token 不可通过 wire 传给客户端。 */
bool capture_named_pipe_client_identity_and_token(
    HANDLE pipe, PeerIdentity *out, HANDLE *caller_token,
    DWORD *error = nullptr, const char **failure_stage = nullptr);

/*
 * Store domain ownership is deliberately weaker than registration exact-peer
 * ownership: multiple Worker processes from the same authenticated security
 * domain may use one per-user cache domain, but a different SID/logon/session
 * or integrity scope may not.  The binding is Service-owned and persisted;
 * cache_domain_id alone is never an authorization proof.
 */
struct StoreDomainBinding final {
    SecurityId cache_domain_id{};
    std::vector<uint8_t> user_sid;
    LUID logon_session{};
    DWORD session_id = 0;
    DWORD integrity_rid = 0;

    bool is_valid() const noexcept;
};

bool store_domain_binding_from_peer(const SecurityId &cache_domain_id,
                                    const PeerIdentity &peer,
                                    StoreDomainBinding *out) noexcept;
bool store_domain_binding_matches(const StoreDomainBinding &binding,
                                  const PeerIdentity &peer) noexcept;

class StoreDomainRegistry final {
public:
    StoreDomainRegistry() = default;

    StoreDomainRegistry(const StoreDomainRegistry &) = delete;
    StoreDomainRegistry &operator=(const StoreDomainRegistry &) = delete;

    /* 缺失文件表示空 registry；损坏/越界/重复 owner 整体拒绝加载。 */
    bool load_persistent_ledger(const std::wstring &path,
                                std::string *error = nullptr);
    bool flush_persistent_ledger(std::string *error = nullptr) const;
    bool persistent_ledger_present() const noexcept;

    /* allow_bind 仅用于完整成功的 STORE_RESERVE 或 caller-token STORE_IMPORT_RAW；
     * Worker pin/read/reconcile 等路径只能验证既有归属，不能首次绑定。 */
    bool bind_or_authorize(const SecurityId &cache_domain_id,
                           const PeerIdentity &peer,
                           bool allow_bind,
                           std::string *error = nullptr);
    bool is_bound(const SecurityId &cache_domain_id) const;
    size_t binding_count() const noexcept;

private:
    bool flush_locked(std::string *error) const;

    mutable std::mutex mutex_;
    std::map<SecurityId, StoreDomainBinding> bindings_;
    std::wstring ledger_path_;
    mutable bool ledger_present_ = false;
};

/* FA03B 首版的固定策略声明；实际 SCM/ACL 发布仍需安装包专项验证。 */
struct ServiceSecurityPolicy final {
    static constexpr bool service_sid_required = true;
    static constexpr bool network_access_allowed = false;
    static constexpr bool arbitrary_launcher_allowed = false;
    static constexpr bool pipe_impersonation_required = true;
    static constexpr wchar_t service_account_name[] = L"NT AUTHORITY\\LocalService";
};

struct RegistrationChallenge final {
    SecurityId stable_id{};
    SecurityId challenge{};
    RegistrationRole role = RegistrationRole::Manager;
    uint64_t service_epoch = 0;
    PeerIdentity peer;
    /* 非零时表示这是同 epoch reconnect；仅供 Coordinator 替换旧 participant。 */
    SecurityId previous_registration_token{};

    bool is_valid() const noexcept;
};

struct RegistrationLease final {
    SecurityId stable_id{};
    SecurityId registration_token{};
    RegistrationRole role = RegistrationRole::Manager;
    uint64_t service_epoch = 0;
    PeerIdentity peer;
    SecurityId previous_registration_token{};

    bool is_valid() const noexcept;
};

/*
 * 只读暴露 Service-owned Worker 的进程内注册状态，供恢复协调器与其它
 * Service 内部组件组合证据。此快照不证明 Windows 上不存在未注册进程，
 * 也不替代 Supervisor 持有的原始 Process HANDLE、WorkerControl READY、
 * 持久 catalog revision 或 owner fence。注册 token/challenge 有意不导出。
 */
struct ServiceOwnedWorkerRegistrationSnapshot final {
    uint64_t service_epoch = 0;
    bool service_owned_mode = false;
    bool admission_present = false;
    PeerIdentity admitted_peer;
    bool registration_record_present = false;
    bool registration_pending = false;
    bool registration_active = false;
    bool registration_current_epoch = false;
    bool registration_matches_admission = false;
    uint64_t registration_epoch = 0;
    PeerIdentity registered_peer;
};

class ServiceSecurityRegistry final {
public:
    ServiceSecurityRegistry();

    ServiceSecurityRegistry(const ServiceSecurityRegistry &) = delete;
    ServiceSecurityRegistry &operator=(const ServiceSecurityRegistry &) = delete;

    bool ready() const noexcept { return ready_; }
    uint64_t service_epoch() const noexcept;

    /* 为已验证的持久声明预占 Service-owned 模式；可报告本次是否新插入。 */
    bool reserve_service_owned_worker_mode(const SecurityId &stable_id,
                                           bool *inserted);
    /* 仅补偿确定未发布 catalog 记录的失败 PUT；有 record/admission 时拒绝释放。 */
    bool rollback_service_owned_worker_mode(const SecurityId &stable_id);
    /* 仅在从已验证的持久挂载 catalog 恢复时调用。 */
    bool restore_service_owned_worker_mode(const SecurityId &stable_id);

    /* 仅由 Supervisor 在验证原始进程 HANDLE、Token 与 Worker bundle 后，
     * 且 ResumeThread 前绑定 stable ID 和精确身份；调用方须保留该进程 HANDLE。 */
    bool admit_service_owned_worker(const SecurityId &stable_id,
                                    const PeerIdentity &identity);
    /* 仅在确认 child 退出且没有 active registration 时回滚 admission。 */
    bool rollback_service_owned_worker_admission(
        const SecurityId &stable_id,
        const PeerIdentity &identity);
    bool is_service_owned_worker_admitted(
        const SecurityId &stable_id,
        const PeerIdentity &identity) const;
    /*
     * 只为当前 epoch 已恢复/预占的 Service-owned stable ID 返回快照。
     * false 表示 registry 不 ready、ID 未知或快照复制失败；成功快照只是
     * registration/admission 观察值，不能单独据此宣称 Worker 活着或不存在。
     */
    bool query_service_owned_worker_registration(
        const SecurityId &stable_id,
        ServiceOwnedWorkerRegistrationSnapshot *out) const;
    /* 精确核验当前 Service epoch 中 admission + active Worker registration；
     * 不导出 token，也不证明原始进程 HANDLE 或 WorkerControl READY。 */
    bool is_service_owned_worker_registered(
        const SecurityId &stable_id,
        const PeerIdentity &expected_peer,
        uint64_t expected_service_epoch) const;
    /* 在同一 registry 锁内核验 mode、admission、peer、epoch 与 token。 */
    bool is_service_owned_worker_registration_active(
        const RegistrationLease &registration) const;

    /* 首次注册或 Service 重启后的重注册；同一 epoch 的 active lease 不重复覆盖。
     * denial 非空时写入人类可读的拒绝原因，仅用于诊断，不参与放行判定。 */
    bool begin_registration(const SecurityId &stable_id,
                            RegistrationRole role,
                            const PeerIdentity &peer,
                            RegistrationChallenge *out,
                            std::string *denial = nullptr);
    /* 最近一次 begin_registration 被拒的可读原因；仅用于诊断。 */
    std::string last_registration_denial() const;

    bool begin_reconnect_registration(const SecurityId &stable_id,
                                      RegistrationRole role,
                                      const SecurityId &previous_token,
                                      uint64_t service_epoch,
                                      const PeerIdentity &peer,
                                      RegistrationChallenge *out);

    /* challenge 一次性完成，并再次比较当前 OS 捕获的 peer。 */
    bool complete_registration(const RegistrationChallenge &challenge,
                               const PeerIdentity &actual_peer,
                               RegistrationLease *out);

    /* Coordinator 绑定失败时回滚刚完成的 lease；不会伪造为 released。 */
    bool rollback_registration(const RegistrationLease &lease);

    /** Worker 精确退出后清除当前 Service-owned registration；不恢复重连前 token。
     * 调用方必须先以原始 process HANDLE 证明 ExactDead；mode tombstone 保留。 */
    bool clear_service_owned_worker_registration_after_exit(
        const RegistrationLease &lease);

    /* 仅供 Host 已持原始 HANDLE 证明精确死亡后的清理使用；从 registry
     * 复制真实 active lease，不从 journal/READY 猜 token。无 active 记录返回 false/空 lease。 */
    bool copy_service_owned_worker_registration_for_exit(
        const SecurityId &stable_id, const PeerIdentity &exact_peer,
        uint64_t expected_epoch, RegistrationLease *out) const;

    bool is_active(const RegistrationLease &lease) const;

    /* FA07.28：同一锁内只读核验 ready/epoch/active Manager token/exact peer。
     * 返回当次 registry 观察，不证明 OS pin 存活，也不构成跨对象原子受理。 */
    bool is_manager_registration_current(const RegistrationLease &lease,
                                         const PeerIdentity &exact_peer,
                                         uint64_t expected_epoch) const;

    /* 模拟 Service 进程重启：旧 lease 进入待重登，不伪造为 released。 */
    bool restart();

private:
    struct RegistrationKey final {
        SecurityId stable_id{};
        RegistrationRole role = RegistrationRole::Manager;

        bool operator<(const RegistrationKey &other) const noexcept
        {
            if (stable_id != other.stable_id) return stable_id < other.stable_id;
            return static_cast<uint32_t>(role) <
                   static_cast<uint32_t>(other.role);
        }
    };

    struct Record final {
        PeerIdentity peer;
        SecurityId challenge{};
        SecurityId registration_token{};
        uint64_t service_epoch = 0;
        bool pending = false;
        bool active = false;
        SecurityId previous_registration_token{};
    };

    bool random_id(SecurityId *out) const noexcept;
    bool random_epoch(uint64_t *out) const noexcept;

    mutable std::mutex mutex_;
    bool ready_ = false;
    uint64_t service_epoch_ = 0;
    std::map<RegistrationKey, Record> records_;
    /* 只保留 Worker 的 Service-owned 模式，不构成进程授权；跨 epoch 继续防止降级。 */
    std::set<SecurityId> service_owned_worker_ids_;
    std::map<SecurityId, PeerIdentity> service_owned_workers_;
    std::string last_registration_denial_;
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_SECURITY_H */
