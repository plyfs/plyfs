#ifndef FASTFS_BOUND_MOUNT_WORKER_PLAN_BUILDER_H
#define FASTFS_BOUND_MOUNT_WORKER_PLAN_BUILDER_H

#include "bound_mount_operation_codec.h"
#include "../worker/bound_mount_plan_codec.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::service {

struct BoundMountWorkerPlanBuilderOptions final {
    bool enabled = false;
};

struct BoundMountWorkerPlanBuildResult final {
    worker::BoundMountWorkerPlan plan;
    std::vector<uint8_t> canonical_plan_bytes;
    std::array<uint8_t, 32> target_definition_digest{};
    std::array<uint8_t, 32> plan_digest{};
};

/* FA07.39：默认关闭、纯只读受绑 Worker plan（v11 Persistent / v12 Temporary）推导。
 * 从 BoundMountOperation v10 重算 target_definition_digest、推导 inner plan 与
 * outer plan_digest；失败时始终清空 out。未修改既有 persistent_mount_worker_plan。 */
bool build_bound_mount_worker_plan(
    const BoundMountOperation &operation,
    BoundMountWorkerPlanBuildResult *out,
    fastfs_status_t *status = nullptr,
    std::string *error = nullptr,
    const BoundMountWorkerPlanBuilderOptions &options = {});

} // namespace fastfs::service

#endif /* FASTFS_BOUND_MOUNT_WORKER_PLAN_BUILDER_H */
