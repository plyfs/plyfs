/**
 * @file service_generation_authority.h
 *
 * FA05-I02B-6E-P0.7：Service-backed generation authority 的 bounded 契约。
 *
 * 本文件只定义 Service-core 内部的 authority manifest、运行时 lease 和
 * fencing/rebind 状态模型，不接入 public wire，也不执行 orphan GC 或物理删除。
 */

#ifndef FASTFS_SERVICE_GENERATION_AUTHORITY_H
#define FASTFS_SERVICE_GENERATION_AUTHORITY_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <array>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace fastfs::service {

constexpr uint32_t kGenerationAuthorityManifestMagic = UINT32_C(0x31474146);
constexpr uint32_t kGenerationAuthorityManifestSchema = UINT32_C(1);
constexpr size_t kGenerationAuthorityManifestEncodedSize = 192;
constexpr size_t kGenerationAuthorityManifestMaxBytes =
    kGenerationAuthorityManifestEncodedSize;

enum class GenerationAuthorityState : uint32_t {
    Published = 1,
    Active = 2,
    Superseded = 3,
    Retiring = 4,
    Reclaimable = 5
};

bool generation_authority_state_is_valid(
    GenerationAuthorityState state) noexcept;

/**
 * 持久化的 current-generation authority manifest。
 *
 * service_epoch 是最近一次 authority 提交所使用的 Service epoch；Service
 * 重启后必须用新的 epoch 显式 rebind，不能把旧 epoch 当成仍然有效的 lease。
 * parent_generation_id 只表达血缘，不负责选择 current。
 */
struct GenerationAuthorityManifest final {
    uint32_t schema_version = kGenerationAuthorityManifestSchema;
    fastfs_mount_id mount_id{};
    fastfs_view_id view_id{};
    fastfs_generation_id current_generation_id{};
    fastfs_generation_id parent_generation_id{};
    uint64_t revision = 0;
    uint64_t service_epoch = 0;
    fastfs_runtime_id owner_lease_id{};
    GenerationAuthorityState state = GenerationAuthorityState::Published;
    std::array<uint8_t, 32> artifact_digest{};
    /* 由 codec 根据前述字段计算；调用方不应自行伪造。 */
    std::array<uint8_t, 32> manifest_digest{};

    bool is_valid(std::string *error = nullptr) const noexcept;
};

bool generation_authority_manifest_equal(
    const GenerationAuthorityManifest &left,
    const GenerationAuthorityManifest &right) noexcept;

bool encode_generation_authority_manifest(
    const GenerationAuthorityManifest &manifest,
    std::vector<uint8_t> *output,
    std::string *error = nullptr);

bool decode_generation_authority_manifest(
    const void *data,
    size_t size,
    GenerationAuthorityManifest *output,
    std::string *error = nullptr);

/** 只读加载严格固定大小、不可 reparse 的 manifest。 */
bool read_generation_authority_manifest(
    const std::wstring &path,
    GenerationAuthorityManifest *output,
    std::string *error = nullptr);

/**
 * 仅由磁盘 codec 验证成功后产生的恢复凭证。普通内存 manifest 没有该凭证，
 * 不能直接进入 persisted recovery。
 */
class VerifiedGenerationAuthorityRecord final {
public:
    VerifiedGenerationAuthorityRecord() noexcept = default;

    const GenerationAuthorityManifest &manifest() const noexcept
    {
        return manifest_;
    }
    bool is_verified() const noexcept { return verified_; }

private:
    friend bool read_verified_generation_authority_manifest(
        const std::wstring &path,
        VerifiedGenerationAuthorityRecord *output,
        std::string *error);

    GenerationAuthorityManifest manifest_{};
    bool verified_ = false;
};

struct GenerationAuthorityKey;

bool read_verified_generation_authority_manifest(
    const std::wstring &path,
    VerifiedGenerationAuthorityRecord *output,
    std::string *error = nullptr);

/** 为 logical mount/view 生成固定的、非递归 recovery record 路径。 */
bool generation_authority_record_path(
    const std::wstring &directory,
    const GenerationAuthorityKey &key,
    std::wstring *output,
    std::string *error = nullptr);

/** 从系统 CSPRNG 生成新的 authority owner lease ID。 */
bool make_generation_authority_owner_lease_id(
    fastfs_runtime_id *output) noexcept;

/**
 * 使用 expected_revision 做有界 optimistic fencing，并以临时文件 + FlushFileBuffers
 * + MOVEFILE_WRITE_THROUGH 原子发布。调用方负责提前创建普通父目录。
 */
bool publish_generation_authority_manifest(
    const std::wstring &path,
    const GenerationAuthorityManifest &manifest,
    uint64_t expected_revision,
    uint64_t expected_service_epoch,
    std::string *error = nullptr);

struct GenerationAuthorityKey final {
    fastfs_mount_id mount_id{};
    fastfs_view_id view_id{};

    bool is_valid() const noexcept;
};

bool generation_authority_key_equal(
    const GenerationAuthorityKey &left,
    const GenerationAuthorityKey &right) noexcept;

struct GenerationAuthorityLease final {
    fastfs_mount_id mount_id{};
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    fastfs_runtime_id lease_id{};
    uint64_t service_epoch = 0;
    uint64_t fencing_revision = 0;

    bool is_valid() const noexcept;
};

/**
 * 在一个 Service 进程内串行裁决 current generation 和 lease。
 *
 * 该类不把本地 lease 数量提升为全局 GC 证明；locally_reclaimable() 只表示
 * 当前 registry 已知的 lease 均已释放，绝不执行物理删除。
 */
class ServiceGenerationAuthorityRegistry final {
public:
    explicit ServiceGenerationAuthorityRegistry(uint64_t service_epoch);

    ServiceGenerationAuthorityRegistry(
        const ServiceGenerationAuthorityRegistry &) = delete;
    ServiceGenerationAuthorityRegistry &operator=(
        const ServiceGenerationAuthorityRegistry &) = delete;

    uint64_t service_epoch() const noexcept;
    bool ready() const noexcept;

    /**
     * 兼容性 fail-closed guard：普通内存 manifest 不能伪装成持久 record。
     * 请使用 read_verified_generation_authority_manifest + verified overload。
     */
    bool restore_persisted(const GenerationAuthorityManifest &manifest,
                           std::string *error = nullptr);

    /** 只有 codec 验证出的 persisted record 才能作为恢复候选。 */
    bool restore_verified_persisted(
        const VerifiedGenerationAuthorityRecord &record,
        std::string *error = nullptr);

    /** 首次发布一个 current generation，并绑定 manifest 中的 owner lease。 */
    bool publish_initial(const GenerationAuthorityManifest &manifest,
                         uint64_t expected_revision,
                         std::string *error = nullptr);

    /**
     * 将持久 current record 与 registry 初次绑定/rebind 作为一个受控提交；
     * 磁盘发布失败时回滚本次内存预更新，已绑定 current 不允许绕过 owner fencing。
     */
    bool commit_persisted_current(
        const std::wstring &path,
        const GenerationAuthorityManifest &manifest,
        uint64_t expected_revision,
        uint64_t expected_service_epoch,
        std::string *error = nullptr);

    /** 当前 owner 在同一 Service epoch 下发布 successor generation。 */
    bool supersede(const GenerationAuthorityLease &current_owner,
                   const GenerationAuthorityManifest &successor,
                   GenerationAuthorityLease *successor_owner,
                   std::string *error = nullptr);

    /**
     * Service 重启 fencing：清除所有内存 lease，但保留 current 候选；旧 epoch
     * 和旧 lease 均失效，必须随后显式 rebind_current()。
     */
    bool restart(uint64_t next_service_epoch);

    /**
     * 停止/失败时的幂等 fencing：清除内存 lease、解除 current binding，
     * 但保留 current 候选供后续显式恢复流程观察；不更新 epoch、不做删除。
     */
    bool fence() noexcept;

    /** 使用新 epoch、新 owner lease 和递增 revision 重新绑定重启后的 current。 */
    bool rebind_current(const GenerationAuthorityManifest &manifest,
                        uint64_t expected_revision,
                        std::string *error = nullptr);

    /** 只允许获取当前且已绑定 authority 的 generation lease。 */
    bool acquire_current_lease(const GenerationAuthorityKey &key,
                               GenerationAuthorityLease *lease,
                               std::string *error = nullptr);

    bool release_lease(const GenerationAuthorityLease &lease,
                       std::string *error = nullptr);
    bool is_lease_active(const GenerationAuthorityLease &lease) const;

    bool current_manifest(const GenerationAuthorityKey &key,
                          GenerationAuthorityManifest *manifest) const;

    /** 仅检查当前 registry 已知 lease，不做删除或 GC。 */
    bool locally_reclaimable(const GenerationAuthorityKey &key,
                             const fastfs_generation_id &generation_id) const;

private:
    using IdBytes = std::array<uint8_t, 16>;

    struct Key final {
        IdBytes mount_id{};
        IdBytes view_id{};

        bool operator<(const Key &other) const noexcept
        {
            if (mount_id != other.mount_id) return mount_id < other.mount_id;
            return view_id < other.view_id;
        }
    };

    struct LeaseRecord final {
        GenerationAuthorityLease lease{};
        bool owner = false;
    };

    struct ResourceRecord final {
        GenerationAuthorityManifest current{};
        bool authority_bound = false;
    };

    static Key make_key(const GenerationAuthorityKey &key) noexcept;
    static Key make_key(const GenerationAuthorityManifest &manifest) noexcept;
    static IdBytes make_id_bytes(const fastfs_runtime_id &id) noexcept;
    static bool make_random_id(fastfs_runtime_id *id) noexcept;
    static bool lease_matches(const GenerationAuthorityLease &left,
                              const GenerationAuthorityLease &right) noexcept;

    bool owner_lease_matches_locked(const Key &key,
                                    const GenerationAuthorityLease &lease,
                                    ResourceRecord **resource,
                                    std::string *error) const;

    mutable std::mutex mutex_;
    uint64_t service_epoch_ = 0;
    bool ready_ = false;
    std::map<Key, ResourceRecord> resources_;
    std::map<IdBytes, LeaseRecord> leases_;
};

/**
 * 对同一 logical mount/view 的候选只做唯一性判断；出现不同合法候选时不排序、不选择，
 * 返回 false 并将 ambiguous 置为 true。
 */
bool choose_unique_generation_authority_candidate(
    const std::vector<GenerationAuthorityManifest> &candidates,
    GenerationAuthorityManifest *output,
    bool *ambiguous,
    std::string *error = nullptr);

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_GENERATION_AUTHORITY_H */
