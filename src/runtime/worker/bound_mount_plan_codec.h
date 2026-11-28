/**
 * @file bound_mount_plan_codec.h
 *
 * FA07.37：独立默认关闭的 Worker 受绑 plan（schema v11/v12）编解码与摘要边界。
 * 遵循 FA07.21 冻结布局（32B FPLN 头 + 88B 固定头 + canonical v9/v10 inner plan +
 * canonical CarrierBinding，外层 payload 总长 <= 64 KiB），绝不剥离外层降为 legacy。
 * 不反向链接 Service 或 Manager runtime，也不修改既有 mount_plan_codec。
 */

#ifndef FASTFS_BOUND_MOUNT_PLAN_CODEC_H
#define FASTFS_BOUND_MOUNT_PLAN_CODEC_H

#include "mount_plan_codec.h"
#include "../manager/manager_carrier_binding.h"

#include <array>
#include <cstdint>
#include <vector>

namespace fastfs::worker {

inline constexpr uint32_t kBoundMountPlanSchemaPersistent = 11;
inline constexpr uint32_t kBoundMountPlanSchemaTemporary = 12;
inline constexpr uint32_t kBoundMountPlanHeaderBytes = 88;
inline constexpr size_t kBoundMountPlanMaxPayloadBytes = FASTFS_MOUNT_PLAN_MAX_BYTES;

struct BoundMountPlanCodecOptions final {
    bool enabled = false;
};

/* 强类型整体绑定视图；不可隐式转换为 MountWorkerPlan，防误投 legacy 入口。 */
struct BoundMountWorkerPlan final {
    uint32_t schema_version = 0;
    MountWorkerPlan inner_plan;
    manager::CarrierBinding binding;
    uint64_t accepted_record_revision = 0;
    std::array<uint8_t, 32> intent_digest{};
    std::array<uint8_t, 32> target_definition_digest{};
};

bool validate_bound_mount_worker_plan(
    const BoundMountWorkerPlan &plan,
    fastfs_status_t *status = nullptr,
    std::string *error = nullptr);

/* plan_digest = SHA-256(完整 32B header + payload)，绝不内嵌进被哈希字节自身。 */
bool compute_bound_mount_worker_plan_digest(
    const std::vector<uint8_t> &canonical_plan_bytes,
    std::array<uint8_t, 32> *out,
    const BoundMountPlanCodecOptions &options = {});

bool encode_bound_mount_worker_plan(
    const BoundMountWorkerPlan &plan,
    std::vector<uint8_t> *out,
    std::array<uint8_t, 32> *plan_digest_out = nullptr,
    const BoundMountPlanCodecOptions &options = {});

bool decode_bound_mount_worker_plan(
    const std::vector<uint8_t> &bytes,
    BoundMountWorkerPlan *out,
    std::array<uint8_t, 32> *plan_digest_out = nullptr,
    const BoundMountPlanCodecOptions &options = {});

} // namespace fastfs::worker

#endif /* FASTFS_BOUND_MOUNT_PLAN_CODEC_H */
