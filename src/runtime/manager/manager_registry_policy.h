/**
 * @file manager_registry_policy.h
 *
 * FA05-I02B-6C Manager registry 终态容量淘汰策略。
 *
 * 该文件只表达纯数据判定：不持有 MountRuntime、不关闭句柄、不删除 session，
 * 由 Manager 在 mount registry 锁内把运行时事实投影为候选项后调用。
 */

#ifndef FASTFS_MANAGER_REGISTRY_POLICY_H
#define FASTFS_MANAGER_REGISTRY_POLICY_H

#include "manager_protocol.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace fastfs::manager {

struct ManagerRegistryEvictionCandidate final {
    bool reclaimed = false;
    bool stop_complete = false;
    uint32_t mount_state = FASTFS_MOUNT_STATE_FAILED;
    uint64_t terminal_sequence = 0;
};

inline bool manager_registry_candidate_is_evictable(
    const ManagerRegistryEvictionCandidate &candidate) noexcept
{
    return candidate.reclaimed && candidate.stop_complete &&
           candidate.terminal_sequence != 0 &&
           (candidate.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
            candidate.mount_state == FASTFS_MOUNT_STATE_FAILED);
}

inline size_t select_oldest_manager_registry_candidate(
    const std::vector<ManagerRegistryEvictionCandidate> &candidates) noexcept
{
    size_t selected = std::numeric_limits<size_t>::max();
    uint64_t oldest_sequence = std::numeric_limits<uint64_t>::max();
    for (size_t index = 0; index != candidates.size(); ++index) {
        const auto &candidate = candidates[index];
        if (!manager_registry_candidate_is_evictable(candidate) ||
            candidate.terminal_sequence >= oldest_sequence) {
            continue;
        }
        selected = index;
        oldest_sequence = candidate.terminal_sequence;
    }
    return selected;
}

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_REGISTRY_POLICY_H */
