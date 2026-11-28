#pragma once

#include "manager_mount_point_lease.h"

namespace fastfs::manager {

// FA07.13：只读解析 journal 的预期用户 runtime，不依赖 carrier resolver。
// 显式隔离根按原精确路径门禁；否则使用当前用户 Known Folder + FastFS/runtime。
// 不使用 LOCALAPPDATA 文本、不打开/创建目录；不代表实际 owner/ACL/pin 验证。
fastfs_status_t resolve_manager_journal_runtime_root(std::wstring *out, std::string *error);

// FA06.04/06：readonly/non-shared MOUNT 或独立 OPEN 原始请求与 Reserved identity。
// 不代表 Service 受理/Worker 存活，不存 READY、PID、Token、HANDLE 或释放证明。
// MOUNT 保留 v1 字节；OPEN 单独使用 envelope v2/kind=17，不伪造空 mount-point MOUNT。
// FA06.10：MOUNT 入账 capability 子集同时接受 0（Service-owned readonly 的可 dispatch
// 形状，也是产品实际发送的形状）与历史 PROCESS_PLAN 形状；v1 字节格式与既有记录不变。
struct ManagerMountRequestRecord final {
    MountPointLeaseSnapshot lease;
    std::vector<uint8_t> original_payload;
    uint32_t request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
};
constexpr size_t kManagerMountRequestRecordMaxBytes = 128 * 1024;

// FA07.14：三类 encode/decode/load 可表达 v2 诊断事实，不证明 bootstrap/provider 准入。
// publish、lease restore、recover_all 在可信 bootstrap 接线前拒绝任何 present binding（含 Released）。
fastfs_status_t encode_manager_mount_request_record(const UserSessionIdentity &identity,
    const ManagerMountRequestRecord &record, std::vector<uint8_t> *out, std::string *error);
fastfs_status_t decode_manager_mount_request_record(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    ManagerMountRequestRecord *out, std::string *error);

// 路径固定从已验证 runtime root 派生；文件名同时使用 client/request ID。
// load 不创建、不修复、不删除；publish 只创建私有子目录和无覆盖的 immutable 文件。
std::wstring manager_mount_request_record_path(const ManagerRuntimePaths &paths,
                                              const fastfs_request_key &key);
fastfs_status_t publish_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const ManagerMountRequestRecord &record,
    ManagerMountRequestRecord *out, bool *replayed, std::string *error);
fastfs_status_t load_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    ManagerMountRequestRecord *out, std::string *error);

// 只恢复占用为 Reserved；Host 仍须向 Service/真实 HANDLE 重新取生命周期事实。
// 同一 Host 必须让显式/自动入口共用 registry；本模块不提供机器级授权。
fastfs_status_t recover_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    MountPointLeaseRegistry &registry, ManagerMountRequestRecord *out,
    bool *replayed, std::string *error);

/*
 * FA06.12：终态处置（retirement）事实。
 *
 * 它是"某个 request key 的占用已经到达终态并按完整释放证明释放"的不可变记录，与入账
 * 记录同目录、不同文件类型（`.fmret`），每 key 最多一条。它不是 READY 证明、不是 Worker
 * 存活证明，也不允许据它迁移、接管或复活 Worker。
 *
 * 语义边界：
 * - 终态只能是 Released：没有"失败但仍占位"的退役事实，失败且未释放的占用继续保留；
 * - 释放证明必须完整（frontend stopped / worker exited / owner joined / claim released /
 *   directory retained），缺一不可；
 * - 退役记录必须与它对应的入账记录在 key、mount id、目录路径与目录 identity 上一致，
 *   否则整表 fail closed；
 * - 已退役的入账记录**不再恢复为占用**，但原始请求事实仍然保留（用于重放/冲突判定）。
 */
enum class MountRequestTerminalDisposition : uint32_t {
    Released = 1
};
struct MountRequestRetirement final {
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    std::wstring path;
    MountDirectoryIdentity directory{};
    MountRequestTerminalDisposition disposition = MountRequestTerminalDisposition::Released;
    MountPointReleaseProof proof{};
    std::optional<CarrierBinding> carrier_binding;
};
constexpr size_t kManagerMountRetirementMaxBytes = 16 * 1024;

/*
 * FA06.17：受理事实（acceptance）。
 *
 * 它记录"Service 对这次请求给了什么答复"：受理（含 Service 分配的 revision 与当时的
 * epoch），或明确拒绝（Service 侧确认从未创建 operation）。
 *
 * 与入账记录、终态处置同目录、不同文件类型（`.fmac`），每 key 最多一条，不可变。
 * 用途：让终态决策腿在 Manager 重启后仍能拿到**准入期 revision 基线**（内存态丢失后
 * revision 不可比对 → 按合同保留占用），并识别"从未受理"的占用。
 *
 * 语义边界：
 * - 它不是受理成功证明、不是 Worker 存活证明，也不表示挂载 READY；
 * - `Rejected` 只表示"Service 侧确认查无此 operation"，不表示"Service 曾经拒绝"；
 * - 它必须与对应的入账记录在 key、mount id、目录路径与目录 identity 上一致，
 *   否则整表 fail closed。
 */
enum class MountRequestAcceptanceDisposition : uint32_t {
    Accepted = 1, // Service 已受理；accepted_revision 有效
    Rejected = 2, // Service 侧确认从未创建 operation；accepted_revision 为 0
};
struct MountRequestAcceptance final {
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    std::wstring path;
    MountDirectoryIdentity directory{};
    MountRequestAcceptanceDisposition disposition = MountRequestAcceptanceDisposition::Accepted;
    uint64_t accepted_revision = 0;
    uint64_t service_epoch = 0;
    std::optional<CarrierBinding> carrier_binding;
};
constexpr size_t kManagerMountAcceptanceMaxBytes = 16 * 1024;

struct ManagerMountRequestRecoveryLimits final {
    size_t max_records = FASTFS_MANAGER_MAX_MOUNTS;
    size_t max_entries = 2048; // 包含保留的 canonical partial，避免无界遍历。
    size_t max_bytes = 8 * 1024 * 1024; // final 记录总字节，不是单文件限额。
};
struct ManagerMountRequestRecovery final {
    std::vector<ManagerMountRequestRecord> records;
    // FA06.12：终态处置事实；对应 key 的入账记录不再恢复为占用，但原始请求事实保留。
    std::vector<MountRequestRetirement> retirements;
    // FA06.17：受理事实；为终态决策腿提供准入期 revision 基线。
    std::vector<MountRequestAcceptance> acceptances;
    std::unique_ptr<MountPointLeaseRegistry> leases;
};
// 启动前的整表 Reserved 恢复：先完整读/校验，私有 registry 重开后一起交付；失败输出为空。
// 调用方仍须持有单 Manager instance 锁、暂停 admission/写者；不是并发文件系统事务或 Service 接管。
// 仅用于初次启动；out 不得持有仍在承载实际 Worker 的 live registry。
// 无 journal 返回成功空表，不创建/修复/删除文件；未知项、损坏、冲突与超限均 fail closed。
fastfs_status_t recover_all_manager_mount_request_records(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, ManagerMountRequestRecovery *out, std::string *error,
    const ManagerMountRequestRecoveryLimits &limits = {});

/*
 * FA06.12：终态处置（retirement）事实的读写接口。与入账记录同目录、同 ACL/链路规则；
 * 文件名同时使用 client/request ID。load 只读；publish 只创建无覆盖的 immutable 文件，
 * 同一 key 的不同事实返回 ALREADY_EXISTS。
 */
std::wstring manager_mount_retirement_path(const ManagerRuntimePaths &paths,
                                            const fastfs_request_key &key);
fastfs_status_t encode_manager_mount_retirement(const UserSessionIdentity &identity,
    const MountRequestRetirement &retirement, std::vector<uint8_t> *out, std::string *error);
fastfs_status_t decode_manager_mount_retirement(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    MountRequestRetirement *out, std::string *error);
fastfs_status_t publish_manager_mount_retirement(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const MountRequestRetirement &retirement,
    MountRequestRetirement *out, bool *replayed, std::string *error);
fastfs_status_t load_manager_mount_retirement(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    MountRequestRetirement *out, std::string *error);

/*
 * FA06.17：受理事实的读写接口。与入账记录、终态处置同目录、同 ACL/链路规则，
 * 不同 magic 与文件后缀（`.fmac`）。load 只读；publish 只创建无覆盖的 immutable 文件，
 * 同一 key 的不同事实返回 ALREADY_EXISTS。
 */
std::wstring manager_mount_acceptance_path(const ManagerRuntimePaths &paths,
                                            const fastfs_request_key &key);
fastfs_status_t encode_manager_mount_acceptance(const UserSessionIdentity &identity,
    const MountRequestAcceptance &acceptance, std::vector<uint8_t> *out, std::string *error);
fastfs_status_t decode_manager_mount_acceptance(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    MountRequestAcceptance *out, std::string *error);
fastfs_status_t publish_manager_mount_acceptance(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const MountRequestAcceptance &acceptance,
    MountRequestAcceptance *out, bool *replayed, std::string *error);
fastfs_status_t load_manager_mount_acceptance(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    MountRequestAcceptance *out, std::string *error);
}
