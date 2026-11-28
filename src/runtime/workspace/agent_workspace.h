#pragma once

/**
 * @file agent_workspace.h
 * @brief FA15.09 FastFS + FastGit 统一 AI Agent / 开发者即时隔离工作区编排层（纯 MIT）。
 *
 * 严格遵循 FA15.14「一核两域」隔离边界：
 *   - 只读访问宿主 Git 仓库（经 GitBackend 只读展开 HEAD 树）与 FastFS 基线镜像；
 *   - 所有 Agent/开发者试错修改仅写入隔离会话沙箱（code/upper 与 mounts/<name>/upper）；
 *   - 拒绝侵入 C:\ProgramData\FastGit / FastFS 受控运行根目录及含 .fastgit 监督目录。
 */

#include "../../unionfs/overlayfs.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace fastfs::workspace {

struct WorkspaceMountSpec {
    std::string name;
    std::wstring source_path;
    std::string backend_override;
    bool readonly = false;
};

struct WorkspaceSpec {
    std::wstring workspace_root;
    std::string session_id;
    std::string label;
    std::wstring git_repo_path;
    std::vector<WorkspaceMountSpec> mounts;
};

struct WorkspaceSnapshotRecord {
    std::string name;
    uint64_t created_epoch_ms = 0;
    uint64_t code_files = 0;
    uint64_t mount_files = 0;
};

struct WorkspaceSessionInfo {
    uint32_t schema_version = 1;
    std::string session_id;
    std::string label;
    std::string state; // "CREATED" | "RESTORED"
    std::wstring session_dir;
    std::wstring git_repo_path;
    std::wstring code_upper_dir;
    std::vector<WorkspaceMountSpec> mounts;
    std::vector<WorkspaceSnapshotRecord> snapshots;
    uint64_t created_epoch_ms = 0;
};

class WorkspaceSessionHandle {
public:
    WorkspaceSessionHandle(
        WorkspaceSessionInfo info,
        std::unique_ptr<OverlayFs> code_ovl,
        std::map<std::string, std::unique_ptr<OverlayFs>> cow_mounts,
        std::map<std::string, std::unique_ptr<Backend>> ro_mounts);

    const WorkspaceSessionInfo &info() const noexcept { return info_; }
    OverlayFs *code_overlay() const noexcept { return code_overlay_.get(); }
    OverlayFs *mount_overlay(const std::string &name) const noexcept;
    Backend *readonly_mount(const std::string &name) const noexcept;

private:
    WorkspaceSessionInfo info_;
    std::unique_ptr<OverlayFs> code_overlay_;
    std::map<std::string, std::unique_ptr<OverlayFs>> cow_mounts_;
    std::map<std::string, std::unique_ptr<Backend>> ro_mounts_;
};

bool parse_workspace_spec_file(const std::wstring &spec_json_path,
                               WorkspaceSpec *out_spec,
                               std::string *error_out);

bool create_workspace(const WorkspaceSpec &spec,
                      WorkspaceSessionInfo *out_info,
                      std::string *error_out);

bool inspect_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       WorkspaceSessionInfo *out_info,
                       std::string *error_out);

bool list_workspaces(const std::wstring &workspace_root,
                     std::vector<WorkspaceSessionInfo> *out_list,
                     std::string *error_out);

bool open_workspace(const std::wstring &workspace_root,
                    const std::string &session_id,
                    std::unique_ptr<WorkspaceSessionHandle> *out_handle,
                    std::string *error_out);

bool restore_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       WorkspaceSessionInfo *out_info,
                       std::string *error_out);

bool snapshot_workspace(const std::wstring &workspace_root,
                        const std::string &session_id,
                        const std::string &snapshot_name,
                        WorkspaceSnapshotRecord *out_rec,
                        std::string *error_out);

bool rollback_workspace(const std::wstring &workspace_root,
                        const std::string &session_id,
                        const std::string &snapshot_name,
                        std::string *error_out);

bool export_workspace_diff(const std::wstring &workspace_root,
                           const std::string &session_id,
                           const std::wstring &output_dir,
                           bool zip_format,
                           std::string *error_out);

bool destroy_workspace(const std::wstring &workspace_root,
                       const std::string &session_id,
                       std::string *error_out);

std::string format_workspace_info_json(const WorkspaceSessionInfo &info);
std::string format_workspace_list_json(const std::vector<WorkspaceSessionInfo> &list);

} // namespace fastfs::workspace
