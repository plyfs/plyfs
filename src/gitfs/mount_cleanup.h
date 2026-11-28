// SL-4.20：卸载后的成果收集；产品私有接口，不含Git、前端或宿主等待协议。
#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace gitfs {
enum class CleanupStage { Validate, Prepare, Upper, GitChannel, Entities, RootTag, Pointer, Count };
enum class CleanupState { NotAttempted, Succeeded, Failed };
enum class CleanupOperation {
    None, Inspect, EnumerateBegin, EnumerateNext, MakeDirectory, Transfer,
    OpenInput, OpenTemporary, ReadData, WriteData, FlushData, CloseData,
    Publish, PreserveTarget, RestoreTarget, RegisterDeletion, ConsumeSource,
    EraseDirectory, QueryTag, DeleteTag, QuerySource, External
};
enum class CleanupErrorDomain { None, Win32, Source, Diagnostic };
enum class CleanupSourcePresence { Provided, Absent, Unknown };
struct CleanupSourceResult { CleanupSourcePresence presence = CleanupSourcePresence::Unknown; int error = 0; };
struct CleanupHookResult { bool success = true; std::string detail; };
struct MountCleanupResult {
    std::array<CleanupState, static_cast<size_t>(CleanupStage::Count)> stages{};
    CleanupStage stage = CleanupStage::Validate;
    CleanupOperation operation = CleanupOperation::None;
    CleanupErrorDomain error_domain = CleanupErrorDomain::None;
    uint32_t error = 0, recovery_error = 0, tag_delete_error = 0;
    std::wstring source, target, failure_path;
    std::vector<std::wstring> retained_paths, preserved_targets;
    uint64_t files_moved = 0, files_materialized = 0, deletion_records = 0, sources_consumed = 0;
    uint64_t directories_created = 0, directories_removed = 0, bytes_read = 0, bytes_written = 0;
    bool complete() const { return stages.back() == CleanupState::Succeeded && error_domain == CleanupErrorDomain::None; }
};
struct MountCleanupRequest {
    std::wstring repo, data_root;
    bool in_place = false, centralized = false;
    std::function<CleanupSourceResult(const std::wstring &)> source;
    std::function<CleanupHookResult()> prepare, restore_pointer;
};
// 首错即停止依赖阶段；已完成移动不回滚。覆盖旧目标先保留在meta/cleanup-preserved，
// 物化失败保留meta/cleanup-pending中的新材料；不跟随用户reparse目标。
// 本函数要求调用者已完成宿主退出/生命周期排他核验；自身不证明该准入。
int collect_mount_residue(const MountCleanupRequest &request, MountCleanupResult *out, std::string *err);
#ifdef FASTGIT_MOUNT_CLEANUP_TESTING
void mount_cleanup_test_fault(CleanupStage stage, CleanupOperation operation, const std::wstring &path,
    uint32_t error, uint64_t after_moved = 0, uint64_t after_read = 0);
void mount_cleanup_test_tag(const std::wstring &path, uint32_t tag);
void mount_cleanup_test_clear();
#endif
} // namespace gitfs
