/**
 * @file mount.h
 *
 * fastgit 挂载（M2）：虚拟视图组装（MIT）。
 *
 * 定案（M2-0 调研，2026-08-12）：**复用 ProjFS 前端，零 OverlayFs**——
 * ProjFS 虚拟化根天然是"实体 upper + 只读 lowers"模型：
 *
 *   挂载点 <repo>\  = 虚拟化根（实体 upper：用户写入/水合文件直接落这里，
 *                    内核原生 COW/tombstone，无需 cow 并回）
 *   lowers（从底到顶）=[ <数据根>\.git → GitBackend（HEAD 树，切分支即时切换）
 *                       <数据根>\cow  → NtfsBackend（enable 移入的脏文件，
 *                                      优先于 HEAD 版本）]
 *   .git 透传         = 挂载点建目录联接 repo\.git → <数据根>\.git
 *                      （NTFS reparse point，ProjFS 对已存在实体条目不回调、
 *                      直接透传 → 任何 git 工具（含 GUI）零分歧直达真实仓库）
 *
 * 挂载期间 git 使用面（M2-3b 实测结论，2026-08-12）：
 *   - 零拦截透传：status/diff/add/commit/log/submodule update（skip-worktree
 *     隐身 + junction 直达，含子模块指针经 junction 透明解析）
 *   - **必须 wrapper 拦截**：checkout/switch/reset --hard 等工作树重写命令。
 *     根因：git 的 verify_uptodate_1 对 skip-worktree 文件仍查工作树 stat
 *     （"CE_VALID and CE_SKIP_WORKTREE cheat, we better check again"），
 *     ProjFS 虚拟视图文件 stat 与 index 记录不符 → 原生透传必被拒
 *     （"Your local changes ... would be overwritten"）。
 *     拦截流程雏形（已实测可行）：clear skip → 删视图文件（tombstone）→
 *     真实 checkout → 重设 skip；边界：无变化文件不实体化（视图 lower 提供），
 *     已实体化文件 stat 与 index 一致可正常通过。
 */

#pragma once
#include "git_process.h"
#include "host_runtime.h"
#include "mount_cleanup.h"
#include <windows.h>   // DWORD（mounted_pid 返回类型）
#include <cstdint>
#include <functional>
#include <string>

namespace gitfs {

/// 挂载点路径是否为 ProjFS tombstone（用户在视图里删除虚拟文件 → 内核留下
/// 墓碑，reparse tag 0xA0000022）。用于判定"用户删除了该虚拟文件"，
/// 使破坏性操作（checkout/merge）能 fail-closed 而不是静默复活文件。
bool is_projfs_tombstone(const std::wstring &path);

/// fastgit 挂载：虚拟视图 = GitBackend(HEAD) + cow 合成 + .git 实体透传。
/// 前置条件：fastgit_repair == Enabled（enable 后的空挂载点，且未在挂载中）。
/// @param repo 挂载点（enable 后的空目录）
/// @return 0 挂载成功并运行至停止（unmount 后返回）；-1 失败（err 附原因）
int fastgit_mount(const std::wstring &repo, std::string *err,
                  const std::wstring &cli_data_dir = L"");

/// 受控挂载请求：要求先持有本代 gate_epoch + request_id 绑定；首副作用前校验，不回退旧入口。
struct ControlledMountRequest {
    std::wstring repo;
    std::wstring cli_data_dir;
    std::wstring git_exe;
    uint64_t gate_epoch = 0;
    std::string request_id;
    bool enable_consumer = true;
    bool use_source_barrier = true;
    bool require_source_barrier = true;
    uint32_t ready_timeout_ms = 20000;
    uint32_t poll_interval_ms = 25;
    uint32_t drain_timeout_ms = 10000;
    void *abort_event = nullptr;
    CoordinationCustodyOptions custody;
    std::function<void(const HostIdentity &, const CoordinationEndpoint &)> on_ready;
};

/// 经由 run_controlled_mount_host 执行受控宿主挂载、事件屏障、消费协调与 v2 退场报告。
int fastgit_mount_controlled(const ControlledMountRequest &request,
                             ControlledHostResult *out = nullptr,
                             std::string *err = nullptr);

/// 目录联接工具（NTFS reparse tag IO_REPARSE_TAG_MOUNT_POINT，无需管理员
/// 权限——区别于 symlink 的 SeCreateSymbolicLinkPrivilege）。
/// link 指向 target（target 必须已存在）。已存在同名目录时复用（幂等）。
bool create_junction(const std::wstring &link, const std::wstring &target);

/// 只读读取目录联接本体的 NT 目标，不跟随联接；非联接 / 读取失败返回 false。
bool read_mount_point_target(const std::wstring &path, std::wstring *target);

/// 删除目录联接本身（不触碰目标内容；非联接目录返回 false）。
bool remove_junction(const std::wstring &link);

/// 清理残留挂载点联接（overlay 前端进程被强杀/异常退出后的残留）：
/// Dokany 把目录挂载点做成 reparse point（IO_REPARSE_TAG_MOUNT_POINT），卷消失后
/// 目录"存在但不可访问"（GetFileAttributes 失败 / ERROR_NO_SUCH_DEVICE），
/// mount/restore/清理全部打不开。本函数把联接本体删掉并重建空目录。
///
/// 只动两类联接：目标是 Dokan 卷（overlay 前端的挂载点），或目标已不可达（悬空）。
/// 普通目录、ProjFS 占位符根、用户自己的活联接（symlink/junction 到可达位置）不动。
/// **调用方必须保证此刻未挂载**（mount 前 state=Enabled；stop 时挂载进程已退出），
/// 否则会删掉正在使用的活联接。
/// @return true = 可用（无需清理或已清理）；false = 需要清理但失败（err 附原因）
bool ensure_mount_point_dir(const std::wstring &repo, std::string *err);

/// 清理挂载残留 + 收集挂载点实体文件（M2-2；幂等，未挂载过则无操作）：
///   1. repo\.git 残留 junction（进程被杀/异常退出时挂载清理未执行）→ 删除
///   2. ProjFS placeholder（未水合的虚拟文件，卸载后残留磁盘）→ 删除
///   3. 挂载点实体文件（水合修改 + 新文件 = 用户成果）→ 移入数据根/cow，
///      stop 的 checkout --force 重建后由 apply_cow 拷回（不丢修改）
///   4. 挂载点根目录的 ProjFS reparse tag → 删除（残留时 git checkout
///      写文件报 EINVAL：虚拟化根虽已停止但目录仍带 placeholder 标记）
/// @return 0 成功；-1 失败（err 附原因）
int cleanup_mount_residue(const std::wstring &repo, const std::wstring &data_root,
                          std::string *err,
                          const std::vector<ProcessEnvironmentEdit> &environment = {},
                          MountCleanupResult *result = nullptr);

// ------------------------------------------------------------------
// 优雅退出信号文件（M2-3，数据根 meta/ 下）：
//   挂载进程写 mounted.json（pid + mount_point）；
//   `gitfs stop` / Ctrl+C 写 unmount.request → 挂载进程 500ms 轮询发现
//   → 退出顺序 unmount → cleanup → 删 mounted.json。stop 等到
//   mounted.json 消失 = 挂载进程完全退出（无竞态）。
// ------------------------------------------------------------------
const wchar_t kMountedFile[] = L"mounted.json";
const wchar_t kUnmountRequest[] = L"unmount.request";

/// 读 mounted.json 的 pid；文件不存在/格式错误返回 0（stop 存活校验用）。
DWORD mounted_pid(const std::wstring &mounted_path);

} // namespace gitfs
