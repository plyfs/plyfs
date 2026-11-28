#pragma once

#include "bound_mount_operation_codec.h"
#include <variant>

namespace fastfs::service {

// 保留旧 envelope 的版本与完整旧对象；v1..v3 的重编码规范化仍由旧 codec 决定。
struct LegacyMountOperation final {
    uint32_t schema_version = 0;
    PersistentMountOperationRecord operation;
};

// bound 分支携带完整 binding/facts，不能隐式投影后交给旧 journal。
using CompatibleMountOperation = std::variant<LegacyMountOperation, BoundMountOperation>;
using CompatibleMountOperationTable = std::vector<CompatibleMountOperation>;

struct CompatibleMountOperationTableOptions final {
    bool enabled = false;
};

inline constexpr size_t kCompatibleMountOperationTableMaxRecords =
    PersistentMountOperationJournal::kMaximumRecords;

// 输入是 caller 已持有的完整字节记录，不枚举/读取文件，不提供认证或恢复授权。
// 显式按版本分派；最多 128 条，按完整 client/request ID 排序，重复 key 整表拒绝。
// 任一失败（含默认关闭/null/预算）保留原 out，成功一次 swap；输入始终不变。
bool read_compatible_mount_operation_table(
    const std::vector<std::vector<uint8_t>> &records,
    CompatibleMountOperationTable *out,
    CompatibleMountOperationTableOptions options = {});

} // namespace fastfs::service
