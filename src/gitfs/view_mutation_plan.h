// SL-4.9：给定内存快照上的完成路径规划，不获取快照或执行index更新。
#pragma once

#include "vfsbridge/view_mutation.h"
#include <string_view>

namespace gitfs {

enum class MutationPlanError {
    None, MalformedSnapshot, InvalidBinding, InvalidMutation,
    UnplannableSnapshot, UnplannableMutation, PathAlias, ControlBoundary
};

struct StageEntry {
    std::string mode;
    std::string object_id;
    unsigned stage = 0;
    std::string path; // Git原始字节，不反引用、不规范化。
};

struct StageSnapshotResult {
    MutationPlanError error = MutationPlanError::None;
    std::string detail;
    std::vector<StageEntry> entries; // 失败必为空；空index是成功。
    explicit operator bool() const { return error == MutationPlanError::None; }
};

struct MutationPlanBinding {
    // owner明确拥有的view相对控制路径；可含目录后代，不隐含meta/cow/base。
    // .git组件始终排除；Z指针须由owner显式提供L".fastgit"。
    std::vector<std::wstring> control_paths;
};

struct MutationPlanResult {
    MutationPlanError error = MutationPlanError::None;
    std::string detail;
    std::vector<std::string> paths; // 成功时按原字节排序去重；任何失败必为空。
    explicit operator bool() const { return error == MutationPlanError::None; }
};

// 严格解析mode SP OID SP stage TAB path NUL；不判Windows可表示性。
StageSnapshotResult parse_stage_z(std::string_view bytes);

// 只计算清skip候选；不证明快照同代、Git已应用、事件已消费或PL-5健康。
// 首期无法规划的Windows路径、冲突stage/gitlink/sparse-directory整批失败。
MutationPlanResult plan_view_mutations(const MutationPlanBinding &binding,
                                      std::string_view stage_z,
                                      const std::vector<ViewMutation> &events);

} // namespace gitfs
