/**
 * @file machine_shared_grant.h
 *
 * FA10：Service-owned、版本化的精确视图共享 grant。
 *
 * Grant 只把一个只读 Base descriptor 绑定到一个 mount/view/generation 与
 * 已核验的 mount-root 文件身份；不保存 source path、用户 SID、ACL 或凭据。
 * 它是 Service 内部的持久授权输入，不单独替代调用者 Token 的 OS ACL 检查，
 * 也不直接让任意 Worker 获得 pin/section。
 */
#ifndef FASTFS_MACHINE_SHARED_GRANT_H
#define FASTFS_MACHINE_SHARED_GRANT_H

#include "persistent_mount_catalog.h"

namespace fastfs::service {

enum class MachineSharedGrantState : uint32_t {
    Prepared = 1, /* 调用方完成 source/view ACL 检查；启动/claim 尚未 READY */
    Active = 2,   /* Worker READY 且对应 view 已提交 */
    Revoking = 3, /* 阻止新 claim；等待 STOP、section close 与精确 unpin */
};

struct MachineSharedGrantV1 final {
    fastfs_runtime_id grant_id{}; /* Service 随机生成，不作为访问凭据 */
    uint64_t revision = 0;
    MachineSharedGrantState state = MachineSharedGrantState::Prepared;
    fastfs_mount_id mount_id{};
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    fastfs_runtime_id cache_domain_id{};
    uint32_t view_root_volume_serial = 0;
    uint64_t view_root_file_id = 0;
    std::vector<uint8_t> canonical_object_descriptor;

    MachineSharedGrantV1() noexcept
    {
        fastfs_runtime_id_init(&grant_id);
        fastfs_runtime_id_init(&mount_id);
        fastfs_runtime_id_init(&view_id);
        fastfs_runtime_id_init(&generation_id);
        fastfs_runtime_id_init(&cache_domain_id);
    }
};

/* v1 仅接受与 cache domain 一致的 canonical RawFile descriptor。 */
bool validate_machine_shared_grant_v1(
    const MachineSharedGrantV1 &grant,
    std::string *error = nullptr);
bool encode_machine_shared_grant_v1(
    const MachineSharedGrantV1 &grant,
    std::vector<uint8_t> *out,
    std::string *error = nullptr);
bool decode_machine_shared_grant_v1(
    const std::vector<uint8_t> &bytes,
    MachineSharedGrantV1 *out,
    std::string *error = nullptr);
bool create_machine_shared_grant_id(fastfs_runtime_id *out) noexcept;

/*
 * Registry 与已初始化的 PersistentMountCatalog 共用同一个受保护 Service 根和
 * 已固定父链；记录使用独立 .fmg 文件名、FFMSGR01/schema 1 与逐记录 CAS。
 * Registry 必须短于其 catalog 存活。没有 digest 查询/list wire；该接口只供
 * Service 内部与隔离测试使用。
 */
class MachineSharedGrantRegistry final {
public:
    explicit MachineSharedGrantRegistry(PersistentMountCatalog &catalog) noexcept;

    MachineSharedGrantRegistry(const MachineSharedGrantRegistry &) = delete;
    MachineSharedGrantRegistry &operator=(
        const MachineSharedGrantRegistry &) = delete;

    /* startup 验证全部 .fmg；坏记录不返回部分集合。 */
    bool load_all(std::vector<MachineSharedGrantV1> *out,
                  std::string *error = nullptr) const;
    /* expected=0 只创建 Prepared；后续只允许 Prepared→Active→Revoking。 */
    fastfs_status_t save_next_revision(
        const MachineSharedGrantV1 &grant,
        uint64_t expected_revision,
        uint64_t *published_revision,
        std::string *error = nullptr);
    /* 仅允许 Revoking 状态在精确 expected revision 下移除；调用方负责证明引用已收口。 */
    fastfs_status_t remove(const fastfs_runtime_id &grant_id,
                           uint64_t expected_revision,
                           std::string *error = nullptr);
    /* Service 内部按 opaque ID 读取；调用者仍须另核 peer 与实时 view ACL。 */
    bool find_by_id(const fastfs_runtime_id &grant_id,
                    MachineSharedGrantV1 *out,
                    std::string *error = nullptr) const;

private:
    bool load_all_locked(std::vector<MachineSharedGrantV1> *out,
                         std::string *error) const;
    bool load_one_locked(const std::wstring &path,
                         MachineSharedGrantV1 *out,
                         std::string *error) const;
    bool save_one_locked(const MachineSharedGrantV1 &grant,
                         const std::vector<uint8_t> &encoded,
                         std::string *error) const;

    PersistentMountCatalog &catalog_;
};

} // namespace fastfs::service

#endif /* FASTFS_MACHINE_SHARED_GRANT_H */
