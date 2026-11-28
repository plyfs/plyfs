// SL-4.17：恢复文件应用与后段收尾门槛。仅产品内部C++接口，不含挂载 / Git调用。
#pragma once
#include <cstdint>
#include <functional>
#include <string>

namespace gitfs {
enum class RestoreApplySection { Validate, Cow, DeletedRecords };
enum class RestoreApplyOperation {
    None, Inspect, EnumerateBegin, EnumerateNext, MakeDirectory,
    TransferFile, DeleteTarget, ConsumeWhiteout, EraseDirectory
};
struct RestoreApplyResult {
    RestoreApplySection section = RestoreApplySection::Validate;
    RestoreApplyOperation operation = RestoreApplyOperation::None;
    uint32_t error = 0; // 失败API原始Win32错误；清句柄 / 格式化前保存。
    std::wstring source, target, failure_path; // failure_path保留组件检查实际失败的位置。
    uint64_t files_moved = 0, targets_deleted = 0, whiteouts_consumed = 0;
    uint64_t deletion_records_applied = 0, directories_created = 0, directories_removed = 0;
    bool complete() const { return error == 0; } // 只表示文件应用，不表示finalizer成功。
};

// data_root须为既有普通目录；cow与meta/deleted允许缺席。worktree为既有普通目录。
// COW → 删除记录全部成功后才调用一次finalizer；否则返回-1，保留未完成材料。
// 支持W布局(data_root在worktree内)，逐项保护data_root及项目.git控制子树。
// 不跟随reparse，不接受同实体文件 / 根或目标位于data_root内；不承诺对抗并发路径替换。
// 已成功移动的文件不回滚；out记录首错与部分成果。删除登记文件保留到后段回收。
int materialize_restore_files(const std::wstring &data_root, const std::wstring &worktree,
    const std::function<int()> &finalizer, RestoreApplyResult *out, std::string *err);

#ifdef FASTGIT_COW_APPLY_TESTING
// 只编入命名专项；生产目标不定义此宏。单线程测试的一次故障，在首错后不重试。
void cow_apply_test_fault(RestoreApplySection section, RestoreApplyOperation operation,
    const std::wstring &path, uint32_t error, uint64_t after_moved_files = 0);
void cow_apply_test_clear_fault();
#endif
} // namespace gitfs
