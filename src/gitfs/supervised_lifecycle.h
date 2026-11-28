// SL-4.35：产品受控 CLI 与门控受保护生命周期入口（无无门控 fallback）。
#pragma once
#include "cmd_parse.h"
#include "lifecycle.h"
#include "lifecycle_gate.h"
#include "mount.h"
#include <cstdint>
#include <string>
#include <type_traits>

namespace gitfs {

// 供 G 进程向挂起/受控 `dwarfs-union gitfs host-run` 传递跨进程复制后的 Custody 句柄与控制管道。
struct ControlledHostCustodySpec {
    uint32_t version = 1;
    uint64_t g_proc = 0;
    uint64_t g_thread = 0;
    wchar_t custody_ctrl_pipe[256]{};
};
static_assert(std::is_trivially_copyable_v<ControlledHostCustodySpec>);

struct SupervisedGateContext {
    LifecycleGate *gate = nullptr;
    PhasePermit permit;
    HandoffAction expected_action = HandoffAction::FinishLocal;

    // 在首个磁盘/进程副作用前核验单槽门控句柄、代际、请求 ID、阶段及许可类型。
    bool validate(std::string *err) const;
};

int fastgit_convert_gated(SupervisedGateContext &ctx, const std::wstring &repo,
                          EnableResult *out, std::string *err,
                          const std::wstring &cli_data_dir = L"");

int fastgit_unmount_gated(SupervisedGateContext &ctx, const std::wstring &repo,
                          const HostExitRequirements &requirements,
                          uint32_t timeout_ms, jobs::CustodyReceiver *receiver,
                          HostExitObservation *obs_out, std::string *err,
                          const std::wstring &cli_data_dir = L"");

int fastgit_restore_gated(SupervisedGateContext &ctx, const std::wstring &target,
                          std::string *err,
                          const std::wstring &cli_data_dir = L"");

int fastgit_relocate_gated(SupervisedGateContext &ctx, const std::wstring &project,
                           const std::wstring &new_root, std::string *err);

int fastgit_clone_gated(SupervisedGateContext &ctx, const std::wstring &url,
                        const std::wstring &dir, bool full, std::string *err,
                        const std::wstring &data_dir = L"");

// `--supervised` 产品 CLI 入口：经固定本机管道 `kSupervisorProductionPipe` 向独立监督者 G 发起请求；
// 未部署或监督者不可达时（Unavailable）一律在首副作用前 fail-closed，绝不回退旧实现。
int run_supervised_cli_command(const GitfsCommandPlan &plan, std::string *err);

// `supervisor-run` 独立监督者进程 G 入口：首先以 `SupervisorServer::open_production()` 核验单槽与
// 固定生产账本，未就绪（Unavailable）立即 fail-closed 退出；部署后长期运行服务 `--supervised` 请求。
int run_supervisor_cli(const GitfsCommandPlan &plan, std::string *err);

// `supervisor-init` 一次性生产部署初始化入口：必须显式传 `--confirm-production-init`；
// 固定作用于 ProgramData\FastGit，创建受保护 DACL（仅 SYSTEM/Administrators 可写）与创世账本，绝不覆盖已有账本。
int run_supervisor_init_cli(const GitfsCommandPlan &plan, std::string *err);

// `supervisor-verify` 只读生产部署与受限 ACL/SHA-256 账本核验入口（绝不创建或修改目录）。
int run_supervisor_verify_cli(const GitfsCommandPlan &plan, std::string *err);

// `supervisor-reset` 管理员受控归档复位入口：必须同时显式传入 `--archive-blocked` 与
// `--confirm-production-reset`，在无存活监督者持锁且当前账本处于 Blocked/Corrupt 时归档旧账本并重建创世账本。
int run_supervisor_reset_cli(const GitfsCommandPlan &plan, std::string *err);

// `supervisor-slots` 只读枚举当前监督者 G 注册表内的所有工作区槽位状态（FG-N5.1）。
int run_supervisor_slots_cli(const GitfsCommandPlan &plan, std::string *err);

// `host-run` 受控宿主 CLI 入口：校验 `--gate-epoch`/`--request-id`，按需读取 Custody 管道与写就绪文件，
// 并转入 `fastgit_mount_controlled()`。
int run_controlled_host_cli(const GitfsCommandPlan &plan, std::string *err);

} // namespace gitfs
