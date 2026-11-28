/**
 * @file lifecycle.cpp
 *
 * fastgit 生命周期实现。安全原则（AGENTS.md 高危规则）：
 *   - 删除前验证可重建（resolve_path 命中 HEAD blob）
 *   - 删除/移动全部用显式拼接的绝对路径，无 shell 通配符
 *   - 数据根整体删除进回收站（SHFileOperationW FOF_ALLOWUNDO）
 */

#include "lifecycle.h"
#include "cow_apply.h"
#include "git_cli.h"
#include "host_exit.h"
#include "lfs.h"
#include "skip_worktree.h"
#include "view_mutation_git.h"
#include "mount.h"
#include "../backends/git_object_store.h"
#include <windows.h>
#include <winioctl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <cwctype>
#include <map>
#include <set>
#include <thread>
#include <vector>

namespace gitfs {

namespace {

const wchar_t kStateFile[] = L"meta\\state.json";

/// 读文本文件（定义在下方数据根解析区；此处声明供 state.json 解析使用）
std::wstring read_text_file(const std::wstring &path, bool *complete = nullptr);

/// 项目内 .git 路径（定义在下方布局判定区）
std::wstring project_git_dir(const std::wstring &repo);

/// 递归建目录（CreateDirectory 失败忽略已存在）
void ensure_dir(const std::wstring &dir) {
    // 逐级建（处理中间缺失）
    std::wstring cur;
    for (wchar_t c : dir) {
        cur.push_back(c);
        if (c == L'\\' || c == L'/')
            CreateDirectoryW(cur.c_str(), nullptr);
    }
    CreateDirectoryW(dir.c_str(), nullptr);
}

/// 挂载进程是否**仍在运行**（mounted.json 里的 pid）。
///
/// 🔴 关键坑（FG-W4 D5，2026-10-19 实测）：进程被 kill 后，它的**进程对象
/// 可能仍未释放**（父进程还没 wait/reap，或仍有句柄）——此时 OpenProcess
/// 依然成功，但进程早已退出。只用 OpenProcess 判"活着"会：
///   1) unmount 走进"写 unmount.request 等进程退出"分支 → 白等 30s 后
///      报"挂载进程未在 30s 内退出"（崩溃残留无法自动清理）；
///   2) status 误报 Mounted（其实没有挂载进程）。
/// 必须再看 GetExitCodeProcess 是否 STILL_ACTIVE（已终止的进程/僵尸
/// 都会返回非 STILL_ACTIVE 的退出码）。
bool mount_process_alive(DWORD pid) {
    if (pid == 0) return false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return false;
    DWORD code = 0;
    bool alive = GetExitCodeProcess(proc, &code) && code == STILL_ACTIVE;
    CloseHandle(proc);
    return alive;
}

bool host_identity_alive(const HostIdentity &hid) {
    if (hid.pid == 0 || hid.creation_time == 0) return false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, hid.pid);
    if (!proc) return false;
    DWORD code = 0;
    FILETIME fc{}, fx{}, fk{}, fu{};
    const bool ok = GetExitCodeProcess(proc, &code) && code == STILL_ACTIVE &&
                    GetProcessTimes(proc, &fc, &fx, &fk, &fu);
    CloseHandle(proc);
    if (!ok) return false;
    const uint64_t cre = (static_cast<uint64_t>(fc.dwHighDateTime) << 32) | fc.dwLowDateTime;
    return cre == hid.creation_time;
}

bool check_controlled_host_marker(const std::wstring &data_root, bool *alive_out, std::string *detail) {
    if (alive_out) *alive_out = false;
    HostIdentity loc;
    loc.data_root.path = data_root;
    const std::wstring active_marker = host_marker_path(loc);
    if (GetFileAttributesW(active_marker.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
    HostIdentity hid;
    if (read_host_identity(active_marker, &hid).success && host_identity_alive(hid)) {
        if (alive_out) *alive_out = true;
        if (detail) {
            *detail = "受控宿主挂载中（pid " + std::to_string(hid.pid) +
                      "，gate_epoch=" + std::to_string(hid.gate_epoch) + "），先经受控退场";
        }
        return true;
    }
    if (detail) {
        *detail = "受控宿主已退出或标记无效（残留 active.json），请经受控退场或恢复核验";
    }
    return true;
}

/// JSON 字符串转义（Windows 路径含反斜杠；不转义会写出非法 JSON）
std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:   out += c; break;
        }
    }
    return out;
}

/// 路径写进 JSON 用：正斜杠（Windows API/git 都接受；避免转义，也便于
/// repair.sh 用 sh 解析）+ JSON 转义兜底
std::string json_path(const std::wstring &p) {
    std::string s = wide_to_utf8(p);
    for (char &c : s)
        if (c == '\\')
            c = '/';
    return json_escape(s);
}

/// 写 meta/state.json（简单 JSON，字段见头文件）
bool write_state(const std::wstring &data_root, const std::wstring &mount_point,
                 LayoutPolicy policy) {
    std::string json =
        "{\n"
        "  \"version\": 1,\n"
        "  \"layout\": \"" + std::string(policy == LayoutPolicy::WinGit ? "w" :
                                         policy == LayoutPolicy::Centralized ? "z" : "x") + "\",\n"
        "  \"mount_point\": \"" + json_path(mount_point) + "\",\n"
        "  \"data_root\": \"" + json_path(data_root) + "\",\n"
        "  \"status\": \"enabled\"\n"
        "}\n";
    ensure_dir(data_root + L"\\meta");
    HANDLE h = CreateFileW((data_root + L"\\" + kStateFile).c_str(), GENERIC_WRITE,
                           0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, json.data(), (DWORD)json.size(), &w, nullptr);
    CloseHandle(h);
    return ok && w == json.size();
}

/// 数据根判定：W/X 通吃——meta 目录 + (state.json 或 .git)
bool is_data_root(const std::wstring &dir) {
    if (GetFileAttributesW((dir + L"\\meta").c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    if (GetFileAttributesW((dir + L"\\meta\\state.json").c_str()) !=
        INVALID_FILE_ATTRIBUTES)
        return true;
    // 老仓库（state.json 缺失但布局尚可）：仍要求 .git 在数据根内
    return GetFileAttributesW((dir + L"\\.git").c_str()) != INVALID_FILE_ATTRIBUTES;
}

// ------------------------------------------------------------------
// hook 四步守卫（§8.3 定案）：数据根下任何 git 操作全挡。
// 用 pre-command hook（git 2.24+）：每次 git 命令执行前调用，cwd = 仓库根。
// 判定用相对 meta/state.json（不嵌入路径，避免转义；cwd 即数据根）。
// 四步：BYPASS 逃生门 → 非数据根（虚拟视图/普通仓库）静默 → 数据根全挡，
// console 提示默认 / FASTGIT_HOOK_POPUP=1 弹窗（60s 限频，时间戳在 .git 内）。
// ------------------------------------------------------------------
/// 守卫 hook 文本（§8.3 守卫 + 2026-10-20 扩展"已挂起"拦截）。
///
/// 规则：
///   ① 数据根内跑 git → 拦（会破坏 meta/cow 布局）
///   ② 仓库已被 fastgit 接管但**当前未挂载** → 拦：此时工作树是虚拟的，
///      git 会把全部文件看成"已删除"→ 误提交风险（数据根在 .git 内的布局
///      才会遇到；数据根是兄弟目录时项目里没有 .git，git 直接报"不是仓库"）
///   ③ 挂载标记还在但**挂载进程已死**（崩溃残留）→ 拦（问 fastgit 判存活）
///
/// 参数：
///   data_root_rel —— 数据根相对**仓库根**（hook 的 cwd）的路径：
///                     "." = 数据根就是仓库根（当前布局）；
///                     ".git/fastgit" = 元数据在 .git 内的布局
///   cli_path      —— fastgit 可执行文件绝对路径（判挂载进程存活）
///   repo_path     —— 仓库绝对路径（供 CLI 查状态）
///
/// 兼容性：当前布局下规则①先命中（cwd 即数据根）→ 规则②③永不执行 → 行为不变 ✓。
static std::string build_guard_hook(const std::wstring &data_root_rel,
                                    const std::wstring &cli_path,
                                    const std::wstring &repo_path) {
    std::string rel = wide_to_utf8(data_root_rel.empty() ? L"." : data_root_rel);
    std::string cli = wide_to_utf8(cli_path);
    std::string repo = wide_to_utf8(repo_path);
    for (std::string *s : {&rel, &cli, &repo}) {
        for (char &c : *s) {
            if (c == '\\') c = '/';
        }
    }
    std::string hook =
    "#!/bin/sh\n"
    "# fastgit 数据根守卫（enable 生成，stop 移除）。cwd=仓库根，$1=命令名\n"
    "# ① 数据根内 git → 拦；② 已接管但未挂载 → 拦；③ 挂载进程已死 → 拦\n"
    "[ -n \"$FASTGIT_HOOK_BYPASS\" ] && exit 0\n"
    "if [ ! -f \"meta/state.json\" ]; then\n"
    "  if [ -f \"@REL@/meta/state.json\" ]; then\n"
    "    if [ ! -f \"@REL@/meta/mounted.json\" ] && [ ! -f \"@REL@/meta/host-exit/active.json\" ]; then\n"
    "      echo \"fastgit: 拒绝 — 仓库已由 fastgit 接管但当前未挂载\" >&2\n"
    "      echo \"fastgit: 此时工作树是虚拟视图，git 会把全部文件看成已删除（误提交风险）\" >&2\n"
    "      echo \"fastgit: 恢复视图请运行：fastgit mount @REPO@\" >&2\n"
    "      echo \"fastgit: 恢复传统仓库请运行：fastgit restore @REPO@\" >&2\n"
    "      echo \"fastgit: 逃生门：FASTGIT_HOOK_BYPASS=1 $1\" >&2\n"
    "      exit 1\n"
    "    fi\n"
    "    if ! \"@CLI@\" gitfs status \"@REPO@\" 2>/dev/null | grep -q \"Mounted\"; then\n"
    "      echo \"fastgit: 拒绝 — 挂载进程已退出（崩溃残留），工作树状态不可信\" >&2\n"
    "      echo \"fastgit: 请运行：fastgit unmount @REPO@ 清理残留后重新 mount\" >&2\n"
    "      echo \"fastgit: 逃生门：FASTGIT_HOOK_BYPASS=1 $1\" >&2\n"
    "      exit 1\n"
    "    fi\n"
    "  fi\n"
    "  exit 0\n"
    "fi\n"
    "if [ -n \"$FASTGIT_HOOK_POPUP\" ]; then\n"
    "  stamp=\".git/hooks/.fastgit-popup.ts\"\n"
    "  now=$(date +%s 2>/dev/null)\n"
    "  last=$(cat \"$stamp\" 2>/dev/null)\n"
    "  if [ -z \"$now\" ] || [ -z \"$last\" ] || "
    "[ \"$now\" -gt $((last + 60)) ] 2>/dev/null; then\n"
    "    echo \"$now\" > \"$stamp\"\n"
    "    powershell -NoProfile -Command \"Add-Type -AssemblyName "
    "System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show("
    "'fastgit 数据目录守卫：此处是数据根，git 操作会破坏虚拟视图。"
    "请到挂载点操作；恢复请运行 fastgit stop。','fastgit')\" >/dev/null 2>&1\n"
    "  fi\n"
    "else\n"
    "  echo \"fastgit: 拒绝 — 数据目录（数据根），git 会破坏 meta/cow 布局\" >&2\n"
    "  echo \"fastgit: 请到虚拟挂载点下操作；恢复传统仓库请运行 fastgit stop\" >&2\n"
    "  echo \"fastgit: 逃生门：FASTGIT_HOOK_BYPASS=1 $1\" >&2\n";
    hook += "fi\nexit 1\n";
    // 占位符替换（路径可能含空格/引号 → 用双引号包裹已在上文 ✓）
    const std::string markers[] = {"@REL@", "@CLI@", "@REPO@"};
    const std::string values[] = {rel, cli, repo};
    for (size_t i = 0; i < 3; i++) {
        size_t pos = 0;
        while ((pos = hook.find(markers[i], pos)) != std::string::npos) {
            hook.replace(pos, markers[i].size(), values[i]);
            pos += values[i].size();
        }
    }
    return hook;
}

/// 当前 fastgit 可执行文件路径（写进守卫 hook，用于判挂载进程是否存活）
static std::wstring current_exe_path() {
    wchar_t env_cli[MAX_PATH]{};
    const DWORD nenv = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR_CLI", env_cli, MAX_PATH);
    if (nenv > 0 && nenv < MAX_PATH) {
        return std::wstring(env_cli, nenv);
    }
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"";
    return std::wstring(buf, n);
}

bool install_precommand_hook(const std::wstring &git_dir,
                              const std::wstring &data_root_rel,
                              const std::wstring &repo_path) {
    std::wstring hook = git_dir + L"\\hooks\\pre-command";
    std::string text = build_guard_hook(data_root_rel, current_exe_path(), repo_path);
    // hooks 目录可能不存在（全新仓库？git 会建；兜底创建）
    ensure_dir(git_dir + L"\\hooks");
    HANDLE h = CreateFileW(hook.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, text.data(), (DWORD)text.size(), &w, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

// ------------------------------------------------------------------
// 数据根 repair.sh（M4-0）：两级恢复脚本
//   - fastgit 可用 → 调对应 fastgit 子命令（status/convert/mount/unmount/
//     restore/repair）
//   - fastgit 不可用 → 静态恢复：读 meta/state.json → 删挂载残留 → 物化
//     cow → checkout 重建 → .git 移回 → 数据根进回收站（命令集 =
//     `fastgit restore` 的纯 sh 等价实现；缺 git 时降级 cp/mv）。
// 头部自带 FASTGIT_HOOK_BYPASS 逃生门（数据根内 git 操作放行），与 §8.3
// 一致。
// ------------------------------------------------------------------

// 安装到数据根 <repo>.fastgit/repair.sh（POSIX sh；Cygwin/MSYS/Git Bash 可执行）
static const char kRepairScript[] =
    "#!/bin/sh\n"
    "# fastgit 数据根恢复脚本（M4-0 自动生成）。\n"
    "# 用途：fastgit 二进制不可用时，从数据根静态恢复为传统 git 仓库。\n"
    "#\n"
    "# 用法:\n"
    "#   sh repair.sh                # 打印状态（同 fastgit status）\n"
    "#   sh repair.sh status         # 打印状态\n"
    "#   sh repair.sh convert        # 等价 fastgit convert\n"
    "#   sh repair.sh mount          # 等价 fastgit mount（阻塞直到 Ctrl+C）\n"
    "#   sh repair.sh unmount        # 等价 fastgit unmount（停止挂载保留数据根）\n"
    "#   sh repair.sh restore        # 等价 fastgit restore（恢复传统 git 仓库）\n"
    "#\n"
    "# 静态恢复（fastgit 不可用时）：sh repair.sh restore 走尾部 static_restore\n"
    "# 实现（与 fastgit_restore 行为对齐：物化 cow + checkout 重建 + .git 移回）。\n"
    "\n"
    "export FASTGIT_HOOK_BYPASS=1\n"
    "\n"
    "cd \"$(dirname \"$0\")\" 2>/dev/null\n"
    "\n"
    "FASTGIT=\"\"\n"
    "if command -v dwarfs-union >/dev/null 2>&1; then\n"
    "  FASTGIT=\"dwarfs-union\"\n"
    "elif command -v fastgit >/dev/null 2>&1; then\n"
    "  FASTGIT=\"fastgit\"\n"
    "fi\n"
    "\n"
    "action=\"${1:-status}\"\n"
    "repo=\"${FASTGIT_REPO:-..}\"\n"
    "\n"
    "if [ -n \"$FASTGIT\" ]; then\n"
    "  case \"$action\" in\n"
    "    status|convert|mount|unmount|restore|repair)\n"
    "      exec \"$FASTGIT\" gitfs \"$action\" \"$repo\"\n"
    "      ;;\n"
    "  esac\n"
    "fi\n"
    "\n"
    "# 静态 fallback：仅支持 status 与 restore（其余需 fastgit）\n"
    "case \"$action\" in\n"
    "  status|repair)\n"
    "    if [ ! -f meta/state.json ]; then\n"
    "      echo \"status: NormalRepo（无数据根）\"\n"
    "      exit 0\n"
    "    fi\n"
    "    if [ -f meta/mounted.json ]; then\n"
    "      echo \"status: Mounted（挂载中）\"\n"
    "    else\n"
    "      echo \"status: Enabled\"\n"
    "    fi\n"
    "    exit 0\n"
    "    ;;\n"
    "  restore)\n"
    "    if [ ! -f meta/state.json ]; then\n"
    "      echo \"restore: 无数据根，无需恢复\"\n"
    "      exit 0\n"
    "    fi\n"
    "    # 静态恢复（fastgit 不可用时）：读 state.json 得挂载点路径 →\n"
    "    # 删挂载残留 → 物化 cow → checkout 重建 → .git 移回 → 数据根进回收站\n"
    "    layout=\"@LAYOUT@\"\n"
    "    mount_point=\"\"\n"
    "    case \"$PWD\" in\n"
    "      */.git/fastgit) mount_point=\"${PWD%/.git/fastgit}\" ;;\n"
    "      *.fastgit)      mount_point=\"${PWD%.fastgit}\" ;;\n"
    "    esac\n"
    "    if [ -z \"$mount_point\" ]; then\n"
    "    mount_point=$(grep -o '\"mount_point\"[[:space:]]*:[[:space:]]*\"[^\"]*' "
    "meta/state.json | sed 's/.*\"\\(.*\\)\"\\?/\\1/')\n"
    "    fi\n"
    "    if [ -z \"$mount_point\" ]; then\n"
    "      echo \"restore: state.json 缺 mount_point，无法静态恢复\"\n"
    "      exit 1\n"
    "    fi\n"
    "    if [ ! -d \"$mount_point\" ]; then\n"
    "      echo \"restore: 挂载点不存在 $mount_point，请先重建空目录\"\n"
    "      mkdir -p \"$mount_point\"\n"
    "    fi\n"
    "    if [ \"$layout\" != \"w\" ] && [ -d \"$mount_point/.git\" ]; then\n"
    "      echo \"restore: 挂载点已含 .git（残留？），请手动处理后重试\"\n"
    "      exit 1\n"
    "    fi\n"
    "    # 清 skip → checkout 重建（工作树 = mount_point，仓库 = 数据根）\n"
    "    if [ \"$layout\" = \"w\" ]; then gitdir=\"$mount_point/.git\"; "
    "    else gitdir=\"$PWD/.git\"; fi\n"
    "    git --git-dir=\"$gitdir\" update-index --skip-worktree-remove-all "
    "2>/dev/null\n"
    "    git --git-dir=\"$gitdir\" --work-tree=\"$mount_point\" checkout --force "
    "HEAD\n"
    "    # cow 应用：普通覆盖 / .wh 删（手写 sh 简化版）\n"
    "    if [ -d cow ]; then\n"
    "      find cow -type f ! -name '*.wh' -print0 2>/dev/null | \\\n"
    "        while IFS= read -r -d '' f; do\n"
    "          rel=\"${f#cow/}\"\n"
    "          dst=\"$mount_point/$rel\"\n"
    "          mkdir -p \"$(dirname \"$dst\")\" && cp -f \"$f\" \"$dst\"\n"
    "        done\n"
    "      find cow -type f -name '*.wh' -print0 2>/dev/null | \\\n"
    "        while IFS= read -r -d '' f; do\n"
    "          rel=\"${f#cow/}\"\n"
    "          rel=\"${rel%.wh}\"\n"
    "          rm -f \"$mount_point/$rel\"\n"
    "        done\n"
    "    fi\n"
    "    # .git 移回\n"
    "    if [ \"$layout\" != \"w\" ]; then mv \"$PWD/.git\" \"$mount_point/.git\"; fi\n"
    "    # 数据根进回收站（PowerShell::ShellExecute -FilePath explorer ... shell:\"\")\n"
    "    powershell -NoProfile -Command \"\\$shell = New-Object -ComObject "
    "Shell.Application; \\$folder = \\$shell.NameSpace((Resolve-Path .).Path); "
    "\\$folder.ParseName('..').InvokeVerb('delete')\" 2>/dev/null\n"
    "    cd ..\n"
    "    rm -rf \"$(basename \"$PWD\").fastgit\" 2>/dev/null\n"
    "    echo \"restore: 已恢复为传统 git 仓库（mount_point=$mount_point）\"\n"
    "    exit 0\n"
    "    ;;\n"
    "  *)\n"
    "    echo \"repair.sh: 未知 action '$action'（无 fastgit 时仅支持 "
    "status/repair/restore）\"\n"
    "    exit 2\n"
    "    ;;\n"
    "esac\n";

/// shell 单引号参数；路径中的引号不作为命令执行。
std::string shell_path(const std::wstring &path) {
    std::string quoted = "'";
    for (char c : wide_to_utf8(path)) {
        if (c == '\\') c = '/';
        if (c == '\'') quoted += "'\\''";
        else quoted += c;
    }
    return quoted + "'";
}

// 保留旧 hook 的行为，路径先作为 shell 字面值赋给变量；变量内容不会再次作为 shell 语法解析。
std::string build_relocation_hook(const std::wstring &rel, const std::wstring &cli, const std::wstring &repo) {
    const std::string body = build_guard_hook(L"${fastgit_root}", L"${fastgit_cli}", L"${fastgit_repo}");
    return "#!/bin/sh\n# fastgit guard v2\nfastgit_root=" + shell_path(rel) +
           "\nfastgit_cli=" + shell_path(cli) + "\nfastgit_repo=" + shell_path(repo) + "\n" + body.substr(10);
}

bool relocation_hook_cli(const std::string &hook, const std::wstring &rel,
                         const std::wstring &repo, std::wstring *cli) {
    const std::string prefix = "    if ! \"", suffix = "\" gitfs status \"";
    size_t begin = hook.find(prefix);
    size_t end = begin == std::string::npos ? begin : hook.find(suffix, begin + prefix.size());
    if (end != std::string::npos) {
        *cli = utf8_to_wide(hook.substr(begin + prefix.size(), end - begin - prefix.size()));
        if (hook == build_guard_hook(rel, *cli, repo)) return true;
    }
    // v2 的单引号字面值（只接受生成器唯一的转义形式），随后核对完整文件。
    const std::string marker = "\nfastgit_cli='";
    begin = hook.find(marker);
    if (begin == std::string::npos) return false;
    std::string value;
    size_t pos = begin + marker.size();
    while (pos < hook.size()) {
        if (hook.compare(pos, 4, "'\\''") == 0) { value += '\''; pos += 4; }
        else if (hook[pos] == '\'') {
            *cli = utf8_to_wide(value);
            return hook == build_relocation_hook(rel, *cli, repo);
        } else value += hook[pos++];
    }
    return false;
}

std::string build_repair_script(const std::wstring &data_root, const std::wstring &repo,
                                LayoutPolicy policy) {
    // @LAYOUT@ → w/x（静态恢复按布局走不同分支：W 不动 .git）
    std::string text = kRepairScript;
    const std::string marker = "@LAYOUT@";
    size_t pos = text.find(marker);
    if (pos != std::string::npos)
        text.replace(pos, marker.size(), policy == LayoutPolicy::WinGit ? "w" : "x");
    if (policy == LayoutPolicy::Centralized) {
        // Z 首版只委派给二进制校验映射；离线 restore 不执行旧的兄弟目录清理。
        text = "#!/bin/sh\n# FastGit Z：二进制缺失时只报告，不静态恢复。\n"
               "repo=" + shell_path(repo) + "\nroot=" + shell_path(data_root) + "\n"
               "action=\"${1:-status}\"\n"
               "case \"$action\" in status|repair|restore) ;; *) exit 2 ;; esac\n"
               "if command -v dwarfs-union >/dev/null 2>&1; then\n"
               "  exec dwarfs-union gitfs \"$action\" \"$repo\" --data-dir \"$root\"\n"
               "elif command -v fastgit >/dev/null 2>&1; then\n"
               "  exec fastgit \"$action\" \"$repo\" --data-dir \"$root\"\nfi\n"
               "if [ \"$action\" = restore ]; then\n"
               "  printf '%s\\n' 'Z 静态 restore 尚未支持；请使用二进制和 --data-dir，数据已保留。' >&2\n"
               "  exit 2\nfi\n"
               "printf '%s\\n' 'Z 布局记录（未校验状态）：' \"project=$repo\" \"data_root=$root\"\n";
    }
    return text;
}

bool install_repair_script(const std::wstring &data_root, const std::wstring &repo,
                            LayoutPolicy policy) {
    const std::wstring script = data_root + L"\\repair.sh";
    const std::string text = build_repair_script(data_root, repo, policy);
    HANDLE h = CreateFileW(script.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, text.data(), (DWORD)text.size(), &w, nullptr);
    CloseHandle(h);
    return ok && w == text.size();
}

void remove_repair_script(const std::wstring &data_root) {
    std::wstring script = data_root + L"\\repair.sh";
    SetFileAttributesW(script.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(script.c_str());
}

void remove_precommand_hook(const std::wstring &git_dir) {
    // 防只读残留（git 可能改属性）；限频时间戳一并清
    std::wstring hook = git_dir + L"\\hooks\\pre-command";
    SetFileAttributesW(hook.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(hook.c_str());
    DeleteFileW((git_dir + L"\\hooks\\.fastgit-popup.ts").c_str());
}

/// 移动文件（跨目录同盘原子；目标存在则覆盖）
bool move_file_overwrite(const std::wstring &src, const std::wstring &dst) {
    if (!MoveFileExW(src.c_str(), dst.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED))
        return false;
    return true;
}

/// 工作区文件内容是否与 blob 逐字节一致（受管判定核心：
/// resolve_path 只验证"路径在 HEAD 中"，修改过的文件必须进 cow 而非删除）
bool file_content_equal(const std::wstring &path, const std::vector<uint8_t> &blob) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart != (LONGLONG)blob.size()) {
        CloseHandle(h);
        return false;
    }
    constexpr DWORD kChunk = 1 << 16;   // 64KB 分块比较，不整读大文件
    std::vector<uint8_t> buf(kChunk);
    size_t off = 0;
    bool eq = true;
    while (off < blob.size()) {
        DWORD want = (DWORD)std::min<size_t>(kChunk, blob.size() - off);
        DWORD rd = 0;
        if (!ReadFile(h, buf.data(), want, &rd, nullptr) || rd != want) {
            eq = false;
            break;
        }
        if (memcmp(buf.data(), blob.data() + off, want) != 0) {
            eq = false;
            break;
        }
        off += want;
    }
    CloseHandle(h);
    return eq;
}

/// 递归删除目录（含只读文件；仅用于"可重建内容"的受管删除——
/// §8.7 干净子模块工作树删除：modules/<name> 对象库完整可重建）
void delete_dir_recursive(const std::wstring &dir) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            delete_dir_recursive(full);
            RemoveDirectoryW(full.c_str());
        } else {
            // git loose object / 只读文件：先清属性再删
            SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(full.c_str());
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/// 解析 `git ls-tree -r HEAD` 输出 → gitlink（子模块）路径 → commit SHA。
/// 格式 "<mode> <type> <sha>\t<path>"：gitlink 的 type = commit（长度
/// 不定），且 sha 后**直接是 tab**（ls-tree 格式，无尾空格）——sha 取
/// sp2 后到 tab 为止，path 在 tab 后。
void parse_ls_tree_gitlinks(const std::string &out,
                            std::map<std::wstring, std::string> *links) {
    size_t pos = 0;
    while (pos < out.size()) {
        size_t eol = out.find('\n', pos);
        if (eol == std::string::npos) eol = out.size();
        std::string line = out.substr(pos, eol - pos);
        pos = eol + 1;
        size_t sp1 = line.find(' ');
        size_t sp2 = sp1 == std::string::npos ? std::string::npos
                                              : line.find(' ', sp1 + 1);
        size_t tab = line.find('\t');
        if (sp2 != std::string::npos && tab != std::string::npos &&
            line.compare(0, sp1, "160000") == 0) {
            std::string sha = line.substr(sp2 + 1, tab - sp2 - 1);
            std::string path = line.substr(tab + 1);
            (*links)[utf8_to_wide(path)] = sha;
        }
    }
}

/// 收集 HEAD 中全部 gitlink（子模块）：`git ls-tree -r HEAD` 一次列出
/// 所有条目（gitlink 非树不递归），解析 mode 160000 → <rel, commit SHA>。
/// 必须在 rename 前调用——此时子模块 .git 指针仍有效，可判脏。
void collect_gitlinks(const GitCli &cli, const std::wstring &repo,
                      std::map<std::wstring, std::string> *out,
                      std::set<std::wstring> *dirty_subs) {
    auto r = cli.run({L"ls-tree", L"-r", L"HEAD"});
    if (r.exit_code != 0) return;   // 无 gitlink 时不阻塞（空集 = 无子模块）
    std::map<std::wstring, std::string> links;
    parse_ls_tree_gitlinks(r.out, &links);
    if (links.empty()) return;
    // 脏判定（rename 前，指针有效）：工作树有未提交修改（status 非空）
    // 或 HEAD 领先父仓库记录的 gitlink SHA（新提交）→ 用户成果需保护
    for (const auto &[rel, sha] : links) {
        bool dirty = false;
        auto st = cli.run({L"-C", repo + L"\\" + rel, L"status", L"--porcelain"});
        if (st.exit_code != 0 || !st.out.empty()) {
            dirty = true;
        } else {
            auto h = cli.run({L"-C", repo + L"\\" + rel, L"rev-parse", L"HEAD"});
            std::string head = h.out;
            while (!head.empty() && (head.back() == '\r' || head.back() == '\n' ||
                                     head.back() == ' '))
                head.pop_back();
            if (h.exit_code != 0 || head != sha)
                dirty = true;
        }
        if (dirty) dirty_subs->insert(rel);
    }
    *out = std::move(links);
}

// ------------------------------------------------------------------
// D4（2026-10-19 FG-W3）：受管文件判定要用 git 自己的比较链
// ------------------------------------------------------------------
/// 受管/用户文件分流前的"脏路径"快照。
struct DirtyScan {
    bool ok = false;                    // status 是否成功（失败则不放宽判定）
    std::set<std::string> dirty;        // git 判定改动过/未跟踪的路径（UTF-8，正斜杠）
    std::set<std::string> ignored;      // .gitignore 忽略文件/目录（UTF-8，正斜杠）
    std::set<std::string> skip_paths;   // 带 skip-worktree 位的路径（git 短路，状态不可信）
};

/// 采集脏路径——**必须在 rename 之前**调用（此时仓库还完整，status 可用）。
/// 为什么不能只靠逐字节比较判"受管"：git 的比较链含 clean filter 与 eol
/// 归一（`git lfs clean`、core.autocrlf）。LFS 文件的工作区内容是真内容、
/// index blob 是 pointer → 逐字节永远不相等 → 干净的 LFS 文件被误判成
/// "用户文件"移进 cow（虚拟化失效 + 挂载后首看即真内容，FG-W3 D4）。
/// 这里问一次 git status：它说"没改"即工作区内容与 index 等价；index 与
/// HEAD 一致时内容可从 HEAD 重建 → 仍属受管文件。
DirtyScan scan_dirty_paths(const std::wstring &repo) {
    DirtyScan scan;
    GitCli cli(repo);
    // skip-worktree 条目：git 对它们短路（不 stat 不比内容）→ 状态不可信
    auto r_skip = cli.run({L"ls-files", L"-v", L"-z"});
    if (r_skip.exit_code == 0) {
        size_t pos = 0;
        while (pos < r_skip.out.size()) {
            size_t end = r_skip.out.find('\0', pos);
            if (end == std::string::npos) end = r_skip.out.size();
            std::string entry = r_skip.out.substr(pos, end - pos);
            pos = end + 1;
            if (entry.size() > 2 && entry[0] == 'S' && entry[1] == ' ') {
                std::string p = entry.substr(2);
                while (!p.empty() && p.back() == '/') p.pop_back();
                if (!p.empty()) scan.skip_paths.insert(std::move(p));
            }
        }
    }
    // status --porcelain -z --ignored=matching：路径不经引号转义，NUL 分隔；
    // 必须带 --ignored=matching，否则 .gitignore 忽略的构建产物/本地密钥会被
    // 漏报，进而在子树快速删除中被误判为干净子树。
    auto r = cli.run({L"status", L"--porcelain", L"-z", L"--untracked-files=all",
                      L"--no-renames", L"--ignored=matching"});
    if (r.exit_code != 0) return scan;   // ok=false → 保持原判定（保守）
    scan.ok = true;
    size_t pos = 0;
    while (pos < r.out.size()) {
        size_t end = r.out.find('\0', pos);
        if (end == std::string::npos) end = r.out.size();
        std::string entry = r.out.substr(pos, end - pos);
        pos = end + 1;
        if (entry.size() < 4) continue;   // 格式 "XY <path>"
        const bool is_ignored = (entry[0] == '!' && entry[1] == '!');
        std::string p = entry.substr(3);
        while (!p.empty() && p.back() == '/') p.pop_back();
        if (p.empty()) continue;
        if (is_ignored)
            scan.ignored.insert(std::move(p));
        else
            scan.dirty.insert(std::move(p));
    }
    return scan;
}

/// 相对路径 → git 路径形式（正斜杠 + UTF-8）
std::string to_git_path(const std::wstring &rel) {
    std::string s = wide_to_utf8(rel);
    for (char &c : s)
        if (c == '\\') c = '/';
    return s;
}

std::wstring trim_trailing_slashes(std::wstring p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/'))
        p.pop_back();
    return p;
}

bool is_safe_abs_drive_path(const std::wstring &raw) {
    std::wstring p = trim_trailing_slashes(raw);
    if (p.size() < 3) return false;
    const wchar_t drv = p[0];
    if (!((drv >= L'A' && drv <= L'Z') || (drv >= L'a' && drv <= L'z')))
        return false;
    if (p[1] != L':' || (p[2] != L'\\' && p[2] != L'/'))
        return false;
    if (p.size() == 3) return false;   // 绝不允许盘符根目录
    if (p.find(L"..") != std::wstring::npos) {
        size_t pos = 0;
        while ((pos = p.find(L"..", pos)) != std::wstring::npos) {
            bool left_sep = (pos == 0 || p[pos - 1] == L'\\' || p[pos - 1] == L'/');
            bool right_sep = (pos + 2 == p.size() || p[pos + 2] == L'\\' || p[pos + 2] == L'/');
            if (left_sep && right_sep) return false;
            pos += 2;
        }
    }
    return true;
}

bool is_safe_child_under_root(const std::wstring &guard_root, const std::wstring &target) {
    if (!is_safe_abs_drive_path(guard_root) || !is_safe_abs_drive_path(target))
        return false;
    std::wstring root = trim_trailing_slashes(guard_root);
    std::wstring child = trim_trailing_slashes(target);
    if (child.size() <= root.size() + 1) return false;
    if (_wcsnicmp(child.c_str(), root.c_str(), root.size()) != 0) return false;
    return child[root.size()] == L'\\' || child[root.size()] == L'/';
}

bool safe_delete_file(const std::wstring &path, DWORD attr) {
    if (DeleteFileW(path.c_str())) return true;
    if (GetLastError() == ERROR_ACCESS_DENIED && (attr & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
        return DeleteFileW(path.c_str()) != FALSE;
    }
    return false;
}

bool safe_remove_dir(const std::wstring &path) {
    if (RemoveDirectoryW(path.c_str())) return true;
    if (GetLastError() == ERROR_ACCESS_DENIED) {
        DWORD attr = GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
            return RemoveDirectoryW(path.c_str()) != FALSE;
        }
    }
    return false;
}

void delete_subtree_safe(const std::wstring &dir, int *removed_files) {
    DWORD root_attr = GetFileAttributesW(dir.c_str());
    if (root_attr == INVALID_FILE_ATTRIBUTES) return;
    if (root_attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        // 绝不穿越 symlink / junction，只解绑重解析点自身
        safe_remove_dir(dir);
        return;
    }
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            std::wstring full = dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    safe_remove_dir(full);
                else
                    delete_subtree_safe(full, removed_files);
            } else {
                if (safe_delete_file(full, fd.dwFileAttributes) && removed_files)
                    (*removed_files)++;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    safe_remove_dir(dir);
}

bool delete_clean_subtrees_parallel(const std::wstring &guard_root,
                                    const std::vector<std::wstring> &clean_dirs,
                                    int *removed_out) {
    if (clean_dirs.empty()) {
        if (removed_out) *removed_out = 0;
        return true;
    }
    if (!is_safe_abs_drive_path(guard_root)) return false;
    for (const auto &d : clean_dirs) {
        if (!is_safe_child_under_root(guard_root, d)) return false;
    }

    // 即使全部文件集中于单一顶层目录（如 src/），也先按 BFS 展开到 >= 32 个
    // 互不重叠的子目录，确保 8 线程并行不退化为单线程且父子目录无竞争。
    std::vector<std::wstring> work_items;
    std::vector<std::wstring> deferred_parents;
    std::vector<std::wstring> queue = clean_dirs;
    size_t q_head = 0;
    int inline_removed = 0;

    while (q_head < queue.size() && (queue.size() - q_head) < 32 &&
           deferred_parents.size() < 64) {
        std::wstring cur = queue[q_head++];
        DWORD cur_attr = GetFileAttributesW(cur.c_str());
        if (cur_attr == INVALID_FILE_ATTRIBUTES) continue;
        if (cur_attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            safe_remove_dir(cur);
            continue;
        }
        std::vector<std::wstring> subdirs;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileExW((cur + L"\\*").c_str(), FindExInfoBasic, &fd,
                                    FindExSearchNameMatch, nullptr,
                                    FIND_FIRST_EX_LARGE_FETCH);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                    continue;
                std::wstring full = cur + L"\\" + fd.cFileName;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                        safe_remove_dir(full);
                    else
                        subdirs.push_back(std::move(full));
                } else {
                    if (safe_delete_file(full, fd.dwFileAttributes))
                        inline_removed++;
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (subdirs.empty()) {
            safe_remove_dir(cur);
        } else {
            deferred_parents.push_back(std::move(cur));
            for (auto &sd : subdirs) queue.push_back(std::move(sd));
        }
    }
    while (q_head < queue.size())
        work_items.push_back(std::move(queue[q_head++]));

    std::atomic<int> worker_removed{0};
    if (!work_items.empty()) {
        const size_t nthreads = std::min<size_t>(8, work_items.size());
        if (nthreads <= 1) {
            int r = 0;
            for (const auto &item : work_items) delete_subtree_safe(item, &r);
            worker_removed.store(r, std::memory_order_relaxed);
        } else {
            std::atomic<size_t> next_idx{0};
            std::vector<std::thread> workers;
            workers.reserve(nthreads);
            for (size_t t = 0; t < nthreads; t++) {
                workers.emplace_back([&]() {
                    int local_cnt = 0;
                    for (;;) {
                        size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                        if (idx >= work_items.size()) break;
                        delete_subtree_safe(work_items[idx], &local_cnt);
                    }
                    worker_removed.fetch_add(local_cnt, std::memory_order_relaxed);
                });
            }
            for (auto &th : workers) th.join();
        }
    }

    for (auto it = deferred_parents.rbegin(); it != deferred_parents.rend(); ++it)
        safe_remove_dir(*it);

    if (removed_out)
        *removed_out = inline_removed + worker_removed.load(std::memory_order_relaxed);
    return true;
}

void add_path_ancestors(std::set<std::string> *tainted, const std::string &git_path) {
    tainted->insert("");
    std::string p = git_path;
    while (!p.empty() && p.back() == '/') p.pop_back();
    while (!p.empty()) {
        tainted->insert(p);
        size_t slash = p.rfind('/');
        if (slash == std::string::npos) break;
        p.resize(slash);
    }
}

std::set<std::string> build_tainted_dirs(const DirtyScan &dirty,
                                         const std::map<std::wstring, std::string> &gitlinks) {
    std::set<std::string> tainted;
    for (const auto &p : dirty.dirty) add_path_ancestors(&tainted, p);
    for (const auto &p : dirty.ignored) add_path_ancestors(&tainted, p);
    for (const auto &p : dirty.skip_paths) add_path_ancestors(&tainted, p);
    for (const auto &[rel, _] : gitlinks) add_path_ancestors(&tainted, to_git_path(rel));
    return tainted;
}

bool wait_unmount_exit(const std::wstring &mounted_path, DWORD pid, DWORD timeout_ms) {
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    HANDLE proc = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
    HANDLE chg = INVALID_HANDLE_VALUE;
    const size_t slash = mounted_path.rfind(L'\\');
    if (slash != std::wstring::npos) {
        chg = FindFirstChangeNotificationW(mounted_path.substr(0, slash).c_str(),
                                           FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    }
    bool exited = false;
    for (;;) {
        if (GetFileAttributesW(mounted_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            exited = true;
            break;
        }
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) break;
        const DWORD slice = static_cast<DWORD>(std::min<ULONGLONG>(50, deadline - now));
        HANDLE wait_hs[2];
        DWORD n = 0;
        int chg_idx = -1;
        int proc_idx = -1;
        if (proc) {
            proc_idx = static_cast<int>(n);
            wait_hs[n++] = proc;
        }
        if (chg != INVALID_HANDLE_VALUE) {
            chg_idx = static_cast<int>(n);
            wait_hs[n++] = chg;
        }
        if (n == 0) {
            Sleep(slice);
            continue;
        }
        DWORD wr = WaitForMultipleObjects(n, wait_hs, FALSE, slice);
        if (chg_idx >= 0 && wr == WAIT_OBJECT_0 + static_cast<DWORD>(chg_idx)) {
            FindNextChangeNotification(chg);
            continue;
        }
        if (proc_idx >= 0 && wr == WAIT_OBJECT_0 + static_cast<DWORD>(proc_idx)) {
            if (GetFileAttributesW(mounted_path.c_str()) == INVALID_FILE_ATTRIBUTES)
                exited = true;
            break;
        }
    }
    if (chg != INVALID_HANDLE_VALUE) FindCloseChangeNotification(chg);
    if (proc) CloseHandle(proc);
    return exited;
}

// ------------------------------------------------------------------
// enable：遍历 .old 逐文件分流（受管删 / 用户文件移 cow / gitlink 分流）
// ------------------------------------------------------------------
void process_old_dir(GitObjectStore *store, const std::wstring &old_dir,
                     const std::wstring &rel_prefix, const std::wstring &cow_dir,
                     const std::map<std::wstring, std::string> &gitlinks,
                     const std::set<std::wstring> &dirty_subs,
                     const DirtyScan &dirty,
                     EnableResult *out,
                     const std::set<std::string> *tainted_dirs = nullptr,
                     std::vector<std::wstring> *clean_dirs = nullptr,
                     std::vector<std::wstring> *deferred_empty_dirs = nullptr) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW((old_dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = old_dir + L"\\" + fd.cFileName;
        std::wstring rel = rel_prefix.empty() ? fd.cFileName
                                              : rel_prefix + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                safe_remove_dir(full);
                continue;
            }
            // 子模块（gitlink，§8.7）：干净删（modules/ 可重建）/ 脏移 cow
            // （指针原样不动——cow 内被 hook 隔离，stop 拷回后天然归位）
            auto it = gitlinks.find(rel);
            if (it != gitlinks.end()) {
                if (dirty_subs.count(rel)) {
                    std::wstring dst = cow_dir + L"\\" + rel;
                    ensure_dir(dst.substr(0, dst.rfind(L'\\')));
                    if (move_file_overwrite(full, dst))
                        out->cow_files++;
                    else
                        fprintf(stderr, "[fastgit] 子模块移 cow 失败: %ls\n",
                                full.c_str());
                } else {
                    delete_dir_recursive(full);
                    out->removed_files++;
                }
                RemoveDirectoryW(full.c_str());
                continue;
            }
            // FG-N4.2b 干净子树整枝快速路径：目录不在 dirty/ignored/skip/gitlink 祖先集，
            // 整棵子树跳过逐目录枚举与 resolve_path，交由 8 线程并行删或异步 reaper。
            if (dirty.ok && tainted_dirs && clean_dirs &&
                !tainted_dirs->count(to_git_path(rel))) {
                clean_dirs->push_back(std::move(full));
                continue;
            }
            process_old_dir(store, full, rel, cow_dir, gitlinks, dirty_subs,
                            dirty, out, tainted_dirs, clean_dirs,
                            deferred_empty_dirs);
            if (!safe_remove_dir(full) && deferred_empty_dirs)
                deferred_empty_dirs->push_back(full);   // clean_dirs 清理后再后序补删
            continue;
        }
        // 文件：HEAD 可重建**且内容一致**（受管）→ 删；否则用户文件 → 移 cow。
        // 全仓零脏/忽略/skip/gitlink 时（tainted_dirs->empty()），同层非脏文件免去 resolve_path。
        std::string git_rel = to_git_path(rel);
        bool managed = false;
        if (dirty.ok && !dirty.skip_paths.count(git_rel) &&
            !dirty.dirty.count(git_rel) && !dirty.ignored.count(git_rel)) {
            if (tainted_dirs && tainted_dirs->empty()) {
                managed = true;
            } else {
                GitPathResult pr;
                if (store->resolve_path(rel, &pr) == 0 && !pr.is_dir)
                    managed = true;
            }
        } else {
            GitPathResult pr;
            if (store->resolve_path(rel, &pr) == 0 && !pr.is_dir) {
                GitObjectType type;
                std::vector<uint8_t> blob;
                if (store->read_object(pr.sha_hex, &type, &blob) == 0 &&
                    file_content_equal(full, blob)) {
                    managed = true;
                }
            }
        }
        if (managed) {
            if (safe_delete_file(full, fd.dwFileAttributes))
                out->removed_files++;
            continue;
        }
        // 用户文件（内容不一致 / 未跟踪 / .gitignore）：移动进 cow，保留成果
        {
            std::wstring dst = cow_dir + L"\\" + rel;
            ensure_dir(dst.substr(0, dst.rfind(L'\\')));
            if (move_file_overwrite(full, dst))
                out->cow_files++;
            else
                fprintf(stderr, "[fastgit] 移动进 cow 失败: %ls\n", full.c_str());
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/// W-in-.git 专用：把仓库顶层条目（**除 .git**）移进暂存目录。
/// 只用同卷 rename（不复制），失败即中止并报错——此步之前没有任何破坏性
/// 操作，用户仓库保持完整。
bool move_worktree_entries(const std::wstring &repo, const std::wstring &stage,
                           std::string *err) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((repo + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = "枚举工作树失败: " + wide_to_utf8(repo);
        return false;
    }
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        // .git 是仓库本体（W 布局原地保留）；暂存目录自身跳过（幂等重跑）
        if (_wcsicmp(fd.cFileName, L".git") == 0)
            continue;
        if (_wcsicmp(fd.cFileName, L".fastgit-stage") == 0)
            continue;
        std::wstring src = repo + L"\\" + fd.cFileName;
        std::wstring dst = stage + L"\\" + fd.cFileName;
        if (!MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            FindClose(h);
            if (err) *err = "移动工作树条目到暂存区失败: " +
                            wide_to_utf8(src) + " (err=" +
                            std::to_string(GetLastError()) + ")";
            return false;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return true;
}

} // namespace

std::wstring data_root_for(const std::wstring &repo) {
    std::wstring r = repo;
    while (!r.empty() && (r.back() == L'\\' || r.back() == L'/'))
        r.pop_back();
    return r + L".fastgit";
}

// ------------------------------------------------------------------
// 数据根位置解析（§8.4；2026-10-22 落地）
// ------------------------------------------------------------------
namespace {

/// 绝对化 + 去尾分隔符
std::wstring normalize_dir_path(const std::wstring &path) {
    std::wstring p = path;
    while (p.size() > 1 && (p.back() == L'\\' || p.back() == L'/'))
        p.pop_back();
    return p;
}

/// 读取文本文件（指针文件）；失败返回空串
std::wstring read_text_file(const std::wstring &path, bool *complete) {
    if (complete) *complete = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return L"";
    char buf[4096] = {};
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    if (complete && ok) {
        char extra;
        DWORD tail = 0;
        *complete = ReadFile(h, &extra, 1, &tail, nullptr) && tail == 0;
    }
    CloseHandle(h);
    // 字节 → 宽字符（指针文件内容是 UTF-8 路径）
    std::wstring text;
    if (rd > 0) {
        DWORD flags = complete ? MB_ERR_INVALID_CHARS : 0;
        int need = MultiByteToWideChar(CP_UTF8, flags, buf, (int)rd, nullptr, 0);
        if (need > 0) {
            std::wstring wide((size_t)need, L'\0');
            MultiByteToWideChar(CP_UTF8, flags, buf, (int)rd, &wide[0], need);
            text = wide;
        } else if (complete) {
            *complete = false;
        }
    }
    // 去空白（指针文件可能带换行）
    size_t begin = text.find_first_not_of(L" \t\r\n");
    if (begin == std::wstring::npos)
        return L"";
    size_t end = text.find_last_not_of(L" \t\r\n");
    return text.substr(begin, end - begin + 1);
}

/// 仓库路径 → 稳定短 id（env 模式下的子目录名；FNV-1a 64 位）
std::wstring repo_id_of(const std::wstring &repo) {
    std::wstring norm = normalize_dir_path(repo);
    for (wchar_t &c : norm)
        if (c == L'\\' || c == L'/')
            c = L'/';
    uint64_t hash = 1469598103934665603ULL;
    for (wchar_t c : norm) {
        hash ^= (uint64_t)(unsigned char)(c & 0xFF);
        hash *= 1099511628211ULL;
    }
    wchar_t buf[32];
    swprintf(buf, 32, L"%016llx", (unsigned long long)hash);
    return std::wstring(buf);
}

/// state v1 的字符串值；按 JSON 规则解码引号、反斜杠及 Unicode 转义。
bool read_state_string(const std::wstring &text, size_t *pos, std::wstring *value) {
    if (*pos >= text.size() || text[(*pos)++] != L'"') return false;
    value->clear();
    while (*pos < text.size()) {
        wchar_t c = text[(*pos)++];
        if (c == L'"') return true;
        if (c < 0x20) return false;
        if (c != L'\\') {
            value->push_back(c);
            continue;
        }
        if (*pos == text.size()) return false;
        c = text[(*pos)++];
        switch (c) {
        case L'"': case L'\\': case L'/': value->push_back(c); break;
        case L'b': value->push_back(L'\b'); break;
        case L'f': value->push_back(L'\f'); break;
        case L'n': value->push_back(L'\n'); break;
        case L'r': value->push_back(L'\r'); break;
        case L't': value->push_back(L'\t'); break;
        case L'u': {
            if (text.size() - *pos < 4) return false;
            unsigned code = 0;
            for (int i = 0; i < 4; ++i) {
                wchar_t digit = text[(*pos)++];
                unsigned n;
                if (digit >= L'0' && digit <= L'9') n = digit - L'0';
                else if (digit >= L'a' && digit <= L'f') n = digit - L'a' + 10;
                else if (digit >= L'A' && digit <= L'F') n = digit - L'A' + 10;
                else return false;
                code = (code << 4) | n;
            }
            value->push_back(static_cast<wchar_t>(code));
            break;
        }
        default: return false;
        }
    }
    return false;
}

/// 显式根校验使用完整的 v1 扁平对象，不从损坏 JSON 中截取路径片段。
bool read_state_fields(const std::wstring &data_root,
                       std::map<std::wstring, std::wstring> *fields) {
    bool complete = false;
    const std::wstring text = read_text_file(data_root + L"\\" + kStateFile, &complete);
    if (!complete) return false;
    size_t pos = 0;
    auto skip_space = [&]() {
        while (pos < text.size() &&
               (text[pos] == L' ' || text[pos] == L'\t' ||
                text[pos] == L'\r' || text[pos] == L'\n')) ++pos;
    };
    auto take = [&](wchar_t c) {
        skip_space();
        if (pos == text.size() || text[pos] != c) return false;
        ++pos;
        return true;
    };
    if (!take(L'{')) return false;
    fields->clear();
    do {
        skip_space();
        std::wstring key, value;
        if (!read_state_string(text, &pos, &key) || !take(L':')) return false;
        skip_space();
        if (key == L"version") {
            if (!take(L'1')) return false;
            value = L"1";
        } else if (!read_state_string(text, &pos, &value)) {
            return false;
        }
        if (!fields->emplace(key, value).second) return false;
        skip_space();
        if (take(L'}')) {
            skip_space();
            return pos == text.size() && fields->count(L"version") &&
                   fields->count(L"mount_point") && fields->count(L"data_root");
        }
    } while (take(L','));
    return false;
}

bool absolute_state_path(const std::wstring &path) {
    return (path.size() >= 3 && path[1] == L':' &&
            (path[2] == L'\\' || path[2] == L'/')) ||
           (path.size() > 2 &&
            ((path[0] == L'\\' && path[1] == L'\\') ||
             (path[0] == L'/' && path[1] == L'/')));
}

/// 控制路径绝对化；不改旧 W/X 的 ID 或位置推导。
bool control_absolute_path(const std::wstring &path, std::wstring *out) {
    if (path.empty() || path.find(L'\0') != std::wstring::npos) return false;
    const std::wstring input = path; // 允许调用方把同一变量作为输入 / 输出。
    DWORD need = GetFullPathNameW(input.c_str(), 0, nullptr, nullptr);
    if (!need) return false;
    out->assign(need, L'\0');
    DWORD size = GetFullPathNameW(input.c_str(), need, &(*out)[0], nullptr);
    if (!size || size >= need) return false;
    out->resize(size);
    for (wchar_t &c : *out) if (c == L'/') c = L'\\';
    while (out->size() > 3 && out->back() == L'\\') out->pop_back();
    return true;
}

bool equal_control_path(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool contains_control_path(const std::wstring &parent, const std::wstring &child) {
    return equal_control_path(parent, child) ||
        (child.size() > parent.size() && child[parent.size()] == L'\\' &&
         CompareStringOrdinal(parent.c_str(), (int)parent.size(),
                              child.c_str(), (int)parent.size(), TRUE) == CSTR_EQUAL);
}

/// Z 使用完整 UTF-16 路径身份；旧 W/X 的低字节 ID 保持原样。
std::wstring z_repo_id(const std::wstring &repo) {
    std::wstring path;
    if (!control_absolute_path(repo, &path)) return L"";
    int size = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE,
                            path.data(), (int)path.size(), nullptr, 0, nullptr, nullptr, 0);
    if (!size) return L"";
    std::wstring folded(size, L'\0');
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, path.data(), (int)path.size(),
                       &folded[0], size, nullptr, nullptr, 0)) return L"";
    uint64_t hash = 14695981039346656037ULL;
    for (wchar_t c : folded) {
        for (unsigned shift : {0u, 8u}) {
            hash ^= (c >> shift) & 0xff;
            hash *= 1099511628211ULL;
        }
    }
    wchar_t id[32];
    swprintf(id, 32, L"z-%016llx", (unsigned long long)hash);
    return id;
}

std::wstring z_default_root(const std::wstring &repo) {
    PWSTR local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY,
                                    nullptr, &local))) return L"";
    std::wstring parent(local);
    CoTaskMemFree(local);
    const std::wstring id = z_repo_id(repo);
    return id.empty() ? L"" : parent + L"\\unionfs-win\\data\\" + id;
}

bool read_pointer_target(const std::wstring &pointer, std::wstring *target) {
    const DWORD attr = GetFileAttributesW(pointer.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES ||
        (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    bool complete = false;
    const std::wstring text = read_text_file(pointer, &complete);
    return complete && absolute_state_path(text) && control_absolute_path(text, target);
}

/// 只核对已有记录，不补写；显式根可恢复缺失的指针，但不能越过冲突记录。
bool check_z_locations(const std::wstring &project, const std::wstring &root,
                        bool explicit_root, std::string *err) {
    if (contains_control_path(project, root) || contains_control_path(root, project)) {
        if (err) *err = "Z 数据根与项目路径不能互相包含";
        return false;
    }
    const std::wstring pointer = project + L"\\.fastgit";
    if (GetFileAttributesW(pointer.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (!explicit_root) {
            if (err) *err = "Z 项目内 .fastgit 指针缺失；请用 --data-dir 指定既有数据根";
            return false;
        }
    } else if (!(explicit_root && is_projfs_tombstone(pointer))) {
        std::wstring target;
        if (!read_pointer_target(pointer, &target) || !equal_control_path(target, root)) {
            if (err) *err = "Z 项目内 .fastgit 指针冲突；请核对指针与 --data-dir，未执行写入";
            return false;
        }
    }
    const std::wstring w_root = project_git_dir(project) + L"\\fastgit";
    if (GetFileAttributesW((w_root + L"\\meta\\state.json").c_str()) != INVALID_FILE_ATTRIBUTES &&
        !equal_control_path(w_root, root)) {
        if (err) *err = "Z 与项目内 W 位置记录冲突";
        return false;
    }
    const std::wstring sibling = data_root_for(project);
    const DWORD attr = GetFileAttributesW(sibling.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) {
        std::wstring target;
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            if (GetFileAttributesW((sibling + L"\\meta\\state.json").c_str()) == INVALID_FILE_ATTRIBUTES)
                return true; // 普通兄弟目录不作为位置记录。
            target = sibling;
        } else if (!read_pointer_target(sibling, &target)) {
            if (err) *err = "Z 与兄弟位置记录冲突（无法读取有效指针）";
            return false;
        }
        if (!equal_control_path(target, root)) {
            if (err) *err = "Z 与兄弟位置记录冲突（数据根不同）";
            return false;
        }
    }
    return true;
}

const char kZExclude[] = "\n# fastgit: begin Z pointer\n/.fastgit\n# fastgit: end Z pointer\n";

bool read_control_bytes(const std::wstring &path, std::string *bytes) {
    bytes->clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
    char buf[4096];
    DWORD size;
    bool ok = true;
    while (true) {
        if (!ReadFile(h, buf, sizeof(buf), &size, nullptr)) { ok = false; break; }
        if (!size) break;
        bytes->append(buf, size);
    }
    CloseHandle(h);
    return ok;
}

bool write_control_bytes(const std::wstring &path, const std::string &bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &written, nullptr);
    CloseHandle(h);
    return ok && written == bytes.size();
}

/// 只增删完整的专用块，原有 exclude 字节不变（包括末尾无换行的规则）。
bool update_z_exclude(const std::wstring &git_dir, bool install) {
    const std::wstring path = git_dir + L"\\info\\exclude";
    std::string bytes;
    if (!read_control_bytes(path, &bytes)) return false;
    if (install) {
        if (bytes.find("# fastgit: begin Z pointer") != std::string::npos) return false;
        ensure_dir(git_dir + L"\\info");
        bytes += kZExclude;
    } else {
        const size_t pos = bytes.find(kZExclude);
        if (pos == std::string::npos) return true; // 用户修改了块时保留原文。
        bytes.erase(pos, sizeof(kZExclude) - 1);
    }
    return write_control_bytes(path, bytes);
}

bool fsmonitor_enabled_env() {
    wchar_t buf[16]{};
    const DWORD n = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR", buf, 16);
    return !(n > 0 && wcscmp(buf, L"0") == 0);
}

bool update_fsmonitor_config(const std::wstring &git_dir, bool install, bool *installed_out = nullptr) {
    if (installed_out) *installed_out = false;
    static const char kBegin[] = "# fastgit: begin fsmonitor\n";
    static const char kEnd[] = "# fastgit: end fsmonitor\n";
    const std::wstring cfg_path = git_dir + L"\\config";
    std::string bytes;
    if (!read_control_bytes(cfg_path, &bytes)) return false;

    auto strip_block = [](std::string &s) {
        size_t b = s.find(kBegin);
        if (b == std::string::npos) return;
        size_t e = s.find(kEnd, b);
        if (e == std::string::npos) return;
        size_t erase_end = e + sizeof(kEnd) - 1;
        if (b > 0 && s[b - 1] == '\n') --b;
        s.erase(b, erase_end - b);
    };

    if (!install) {
        if (bytes.find(kBegin) == std::string::npos) return true;
        strip_block(bytes);
        return write_control_bytes(cfg_path, bytes);
    }

    std::wstring cli;
    wchar_t env_cli[MAX_PATH]{};
    const DWORD nenv = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR_CLI", env_cli, MAX_PATH);
    if (nenv > 0 && nenv < MAX_PATH) {
        cli.assign(env_cli, nenv);
    } else {
        wchar_t exe_buf[MAX_PATH]{};
        const DWORD exe_len = GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
        if (exe_len > 0 && exe_len < MAX_PATH) {
            std::wstring exe(exe_buf, exe_len);
            const size_t sl = exe.find_last_of(L"\\/");
            const wchar_t *base = (sl == std::wstring::npos) ? exe.c_str() : (exe.c_str() + sl + 1);
            if (_wcsicmp(base, L"dwarfs-union.exe") == 0 || _wcsicmp(base, L"fastgit.exe") == 0)
                cli = std::move(exe);
        }
    }
    if (cli.empty()) return true;

    std::string cli_u8 = wide_to_utf8(cli);
    for (char &c : cli_u8) if (c == '\\') c = '/';
    const bool need_quotes = cli_u8.find_first_of(" \t") != std::string::npos;

    strip_block(bytes);
    if (!bytes.empty() && bytes.back() != '\n') bytes.push_back('\n');
    bytes.append(kBegin);
    bytes.append("[core]\n\tfsmonitor = ");
    if (need_quotes) bytes.push_back('"');
    bytes.append(cli_u8);
    if (need_quotes) bytes.push_back('"');
    bytes.append("\n\tfsmonitorHookVersion = 2\n\tuntrackedCache = true\n");
    bytes.append(kEnd);
    const bool ok = write_control_bytes(cfg_path, bytes);
    if (ok && installed_out) *installed_out = true;
    return ok;
}

/// 缺失目标按最近既存父目录解析卷与联接，再追加缺失尾部；不创建路径。
bool physical_control_path(const std::wstring &path, std::wstring *physical) {
    std::wstring existing, tail;
    if (!control_absolute_path(path, &existing)) return false;
    while (GetFileAttributesW(existing.c_str()) == INVALID_FILE_ATTRIBUTES) {
        const size_t pos = existing.rfind(L'\\');
        if (pos == std::wstring::npos || pos < 2) return false;
        tail = existing.substr(pos) + tail;
        existing.resize(pos == 2 ? 3 : pos);
    }
    HANDLE h = CreateFileW(existing.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD size = GetFinalPathNameByHandleW(h, nullptr, 0, VOLUME_NAME_GUID);
    std::wstring resolved(size, L'\0');
    DWORD written = size ? GetFinalPathNameByHandleW(h, &resolved[0], size, VOLUME_NAME_GUID) : 0;
    CloseHandle(h);
    if (!written || written >= size) return false;
    resolved.resize(written);
    while (resolved.size() > 1 && resolved.back() == L'\\') resolved.pop_back();
    *physical = resolved + tail;
    return true;
}

} // namespace

std::wstring data_root_pointer_path(const std::wstring &repo, const std::wstring &data_root) {
    return layout_is_z(data_root) ? normalize_dir_path(repo) + L"\\.fastgit" : data_root_for(repo);
}

std::wstring resolve_data_root(const std::wstring &repo,
                               const std::wstring &cli_data_dir) {
    // 1) CLI 显式指定（既有布局的生命周期命令还需校验 state 映射）
    if (!cli_data_dir.empty())
        return normalize_dir_path(cli_data_dir);
    // 2) Z 项目内指针。普通 W/X 用户文件不会仅因名称相同被当作 Z 指针。
    std::wstring internal;
    if (read_pointer_target(normalize_dir_path(repo) + L"\\.fastgit", &internal) &&
        layout_is_z(internal)) return internal;
    // 3) 历史 W/X 项目级兄弟指针。
    std::wstring pointer = data_root_for(repo);
    DWORD attr = GetFileAttributesW(pointer.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        std::wstring target = read_text_file(pointer);
        if (!target.empty())
            return normalize_dir_path(target);
    }
    // 3) 已存在的兄弟数据根（X 档默认位置；目录 = 数据根本体——
    //    与指针文件同路径，靠"文件 vs 目录"区分。X 仓库在 W 默认档位下
    //    也必须能被后续命令找到）
    {
        std::wstring sibling = data_root_for(repo);
        DWORD sa = GetFileAttributesW(sibling.c_str());
        if (sa != INVALID_FILE_ATTRIBUTES && (sa & FILE_ATTRIBUTE_DIRECTORY) &&
            GetFileAttributesW((sibling + L"\\meta\\state.json").c_str()) !=
                INVALID_FILE_ATTRIBUTES)
            return sibling;
    }
    // 4) 已存在的 W-in-.git 数据根（<p>/.git/fastgit）——布局落盘后与
    //    档位环境变量无关，后续命令（mount/status/restore）必须能找到
    {
        std::wstring w_root = project_git_dir(repo) + L"\\fastgit";
        if (GetFileAttributesW((w_root + L"\\meta\\state.json").c_str()) !=
            INVALID_FILE_ATTRIBUTES)
            return w_root;
    }
    // 5) 全局默认：环境变量 FASTGIT_DATA_DIR + <repo-id> 子目录
    wchar_t env_buf[1024] = {};
    DWORD n = GetEnvironmentVariableW(L"FASTGIT_DATA_DIR", env_buf, 1024);
    if (n > 0 && n < 1024) {
        std::wstring root = normalize_dir_path(env_buf);
        if (layout_policy() == LayoutPolicy::Centralized) {
            std::wstring absolute;
            const std::wstring id = z_repo_id(repo);
            if (id.empty() || !control_absolute_path(root, &absolute)) return L"";
            return absolute + L"\\" + id;
        }
        return root + L"\\" + repo_id_of(repo);
    }
    // 6) 内置默认（按布局档位：W → <p>/.git/fastgit；X → <p>.fastgit）
    return default_data_root(repo);
}

bool resolve_existing_data_root(const std::wstring &repo,
                                const std::wstring &cli_data_dir,
                                std::wstring *data_root, std::string *err,
                                bool allow_missing_pointer) {
    std::wstring candidate = resolve_data_root(repo, cli_data_dir);
    bool internal_record = false;
    std::map<std::wstring, std::wstring> discovered;
    const bool legacy_root = read_state_fields(candidate, &discovered) &&
        (!discovered.count(L"layout") || discovered[L"layout"] == L"w" || discovered[L"layout"] == L"x");
    if (cli_data_dir.empty() &&
        !legacy_root &&
        GetFileAttributesW(project_git_dir(repo).c_str()) == INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW((normalize_dir_path(repo) + L"\\.fastgit").c_str()) != INVALID_FILE_ATTRIBUTES) {
        internal_record = true;
        if (!read_pointer_target(normalize_dir_path(repo) + L"\\.fastgit", &candidate)) {
            if (err) *err = "Z 项目内 .fastgit 指针无效；请核对指针并用 --data-dir 恢复";
            return false;
        }
    }
    if (cli_data_dir.empty() && !internal_record && !layout_is_z(candidate)) {
        *data_root = candidate; // W/X 保留历史行为。
        return true;
    }
    std::wstring project, root;
    if (!control_absolute_path(repo, &project) ||
        !control_absolute_path(candidate, &root)) {
        if (err) *err = "--data-dir 的项目或数据根路径无效";
        return false;
    }
    DWORD attr = GetFileAttributesW(root.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        if (err) *err = "--data-dir 指定的既有数据根不存在或不是目录: " + wide_to_utf8(root);
        return false;
    }
    std::map<std::wstring, std::wstring> fields;
    if (!read_state_fields(root, &fields)) {
        if (err) *err = "--data-dir 数据根的 meta/state.json 缺失、损坏、过长或不是 v1 映射";
        return false;
    }
    std::wstring recorded_project, recorded_root;
    if (!absolute_state_path(fields[L"mount_point"]) ||
        !absolute_state_path(fields[L"data_root"]) ||
        !control_absolute_path(fields[L"mount_point"], &recorded_project) ||
        !control_absolute_path(fields[L"data_root"], &recorded_root)) {
        if (err) *err = "--data-dir 的 state 映射必须包含有效的绝对项目 / 数据根路径";
        return false;
    }
    if (CompareStringOrdinal(project.c_str(), -1, recorded_project.c_str(), -1, TRUE) != CSTR_EQUAL ||
        CompareStringOrdinal(root.c_str(), -1, recorded_root.c_str(), -1, TRUE) != CSTR_EQUAL) {
        if (err) *err = "--data-dir 与 state 的项目 / 数据根映射不匹配";
        return false;
    }
    const auto layout = fields.find(L"layout");
    if (layout != fields.end() && layout->second != L"w" && layout->second != L"x" &&
        layout->second != L"z") {
        if (err) *err = "--data-dir 数据根的 layout 当前不受支持（仅 W/X/Z）";
        return false;
    }
    if (internal_record && (layout == fields.end() || layout->second != L"z")) {
        if (err) *err = "项目内 .fastgit 不是有效的 Z 布局记录";
        return false;
    }
    if (layout != fields.end() && layout->second == L"z" &&
        !check_z_locations(project, root, !cli_data_dir.empty() || allow_missing_pointer, err)) return false;
    *data_root = root;
    return true;
}

bool write_data_root_pointer(const std::wstring &repo, const std::wstring &data_root) {
    const bool centralized = layout_is_z(data_root);
    std::wstring pointer = data_root_pointer_path(repo, data_root);
    std::wstring target = normalize_dir_path(data_root);
    // 与"当前档位的默认位置"一致 → 位置可推导，不需要指针文件
    if (!centralized && _wcsicmp(target.c_str(), normalize_dir_path(default_data_root(repo)).c_str()) == 0)
        return true;
    DWORD attr = GetFileAttributesW(pointer.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
        return false;  // 兄弟位置已是目录（= 数据根本身）→ 不能覆盖成指针文件
    if (centralized && attr != INVALID_FILE_ATTRIBUTES) {
        std::wstring existing;
        return read_pointer_target(pointer, &existing) && equal_control_path(existing, target);
    }
    HANDLE h = CreateFileW(pointer.c_str(), GENERIC_WRITE, 0, nullptr,
                           centralized ? CREATE_NEW : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    std::string utf8 = wide_to_utf8(target);
    DWORD w = 0;
    BOOL ok = WriteFile(h, utf8.data(), (DWORD)utf8.size(), &w, nullptr);
    CloseHandle(h);
    return ok && w == utf8.size();
}

void remove_data_root_pointer(const std::wstring &repo) {
    std::wstring pointer = data_root_for(repo);
    DWORD attr = GetFileAttributesW(pointer.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY))
        DeleteFileW(pointer.c_str());
}

// ------------------------------------------------------------------
// 布局判定（W-in-.git / X 兄弟）
// ------------------------------------------------------------------

namespace {

std::wstring trim_trailing_sep(std::wstring p) {
    while (p.size() > 1 && (p.back() == L'\\' || p.back() == L'/'))
        p.pop_back();
    return p;
}

/// 统一分隔符为正斜杠（相对路径/hook 文本用）
std::wstring to_forward_slash(std::wstring p) {
    for (wchar_t &c : p)
        if (c == L'\\')
            c = L'/';
    return p;
}

/// 大小写不敏感的路径前缀判定（Windows 语义）
bool path_has_prefix(const std::wstring &path, const std::wstring &prefix) {
    if (path.size() <= prefix.size())
        return false;
    if (_wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0)
        return false;
    return path[prefix.size()] == L'\\' || path[prefix.size()] == L'/';
}

/// 项目内 .git 路径（<p>/.git）
std::wstring project_git_dir(const std::wstring &repo) {
    return trim_trailing_sep(repo) + L"\\.git";
}

} // namespace

LayoutPolicy layout_policy() {
    wchar_t buf[16] = {};
    DWORD n = GetEnvironmentVariableW(L"FASTGIT_LAYOUT", buf, 16);
    if (n > 0 && n < 16) {
        if (buf[0] == L'w' || buf[0] == L'W')
            return LayoutPolicy::WinGit;
        if (buf[0] == L'z' || buf[0] == L'Z')
            return LayoutPolicy::Centralized;
        return LayoutPolicy::Sibling;
    }
    // 定案 D-1：默认 W-in-.git（仓库原地不动，元数据在 <p>/.git/fastgit/）。
    // 旧 X 布局仍可由 FASTGIT_LAYOUT=x 或既存数据根（state.json layout=x）使用。
    return LayoutPolicy::WinGit;
}

std::wstring default_data_root(const std::wstring &repo) {
    if (layout_policy() == LayoutPolicy::Centralized)
        return z_default_root(repo);
    if (layout_policy() == LayoutPolicy::WinGit)
        return project_git_dir(repo) + L"\\fastgit";
    return data_root_for(repo);
}

bool layout_is_w(const std::wstring &repo, const std::wstring &data_root) {
    // 1) 以 enable 写入的 state.json 为准（布局的权威记录）
    // 显式根允许标准 JSON 空白 / 转义，布局读取也须使用解码后的字段。
    std::map<std::wstring, std::wstring> fields;
    if (read_state_fields(data_root, &fields)) {
        const auto layout = fields.find(L"layout");
        if (layout != fields.end()) {
            if (layout->second == L"w") return true;
            if (layout->second == L"x" || layout->second == L"z") return false;
        }
    }
    // 兼容旧 state 的有限字段和原有布局推导。
    std::wstring state = data_root + L"\\meta\\state.json";
    std::wstring text = read_text_file(state);
    if (!text.empty()) {
        std::string utf8 = wide_to_utf8(text);
        if (utf8.find("\"layout\": \"w\"") != std::string::npos)
            return true;
        if (utf8.find("\"layout\": \"x\"") != std::string::npos)
            return false;
    }
    // 2) 老仓库（无 layout 字段）→ 数据根位于 <p>/.git 之下即 W
    return path_has_prefix(normalize_dir_path(data_root),
                           normalize_dir_path(project_git_dir(repo)));
}

bool layout_is_z(const std::wstring &data_root) {
    std::map<std::wstring, std::wstring> fields;
    return read_state_fields(data_root, &fields) && fields[L"layout"] == L"z";
}

namespace {

bool check_z_pointer_at(const std::wstring &directory, const std::wstring &root,
                         std::string *err) {
    const std::wstring pointer = normalize_dir_path(directory) + L"\\.fastgit";
    const DWORD attr = GetFileAttributesW(pointer.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || is_projfs_tombstone(pointer)) return true;
    std::wstring existing;
    if (read_pointer_target(pointer, &existing) && equal_control_path(existing, root)) return true;
    if (err) *err = "Z .fastgit 指针冲突，保留现场: " + wide_to_utf8(pointer);
    return false;
}

bool delete_z_control_file(const std::wstring &path, std::string *err) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY) &&
        (!(attr & FILE_ATTRIBUTE_REPARSE_POINT) || is_projfs_tombstone(path)) && DeleteFileW(path.c_str()))
        return true;
    if (err) *err = "清理 Z 控制文件失败，保留数据根: " + wide_to_utf8(path);
    return false;
}

} // namespace

bool ensure_z_pointer_at(const std::wstring &directory, const std::wstring &data_root,
                          std::string *err) {
    std::wstring root;
    if (!layout_is_z(data_root) || !control_absolute_path(data_root, &root) ||
        !check_z_pointer_at(directory, root, err)) return false;
    const std::wstring pointer = normalize_dir_path(directory) + L"\\.fastgit";
    if (is_projfs_tombstone(pointer) && !delete_z_control_file(pointer, err)) return false;
    if (GetFileAttributesW(pointer.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    HANDLE h = CreateFileW(pointer.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = "补建 Z .fastgit 指针失败: " + wide_to_utf8(pointer);
        return false;
    }
    const std::string bytes = wide_to_utf8(root);
    DWORD written = 0;
    const BOOL ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &written, nullptr);
    CloseHandle(h);
    if (ok && written == bytes.size()) return true;
    if (err) *err = "写 Z .fastgit 指针失败: " + wide_to_utf8(pointer);
    return false;
}

bool remove_z_pointer_at(const std::wstring &directory, const std::wstring &data_root,
                          std::string *err) {
    std::wstring root;
    return layout_is_z(data_root) && control_absolute_path(data_root, &root) &&
        check_z_pointer_at(directory, root, err) &&
        delete_z_control_file(normalize_dir_path(directory) + L"\\.fastgit", err);
}

bool prepare_z_control_cleanup(const std::wstring &repo, const std::wstring &data_root,
                                std::string *err) {
    std::wstring root;
    if (!resolve_existing_data_root(repo, data_root, &root, err)) return false;
    if (!layout_is_z(root)) return true;
    const std::wstring upper = root + L"\\upper";
    if (!check_z_pointer_at(repo, root, err) || !check_z_pointer_at(upper, root, err)) return false;
    // 这些位置只对已校验 Z 根保留；用户删除控制指针不成为用户成果 / 虚拟删除。
    for (const auto &file : {upper + L"\\.fastgit.wh", root + L"\\cow\\.fastgit.wh",
                             root + L"\\meta\\deleted\\.fastgit"})
        if (!delete_z_control_file(file, err)) return false;
    return true;
}

std::wstring repo_git_dir(const std::wstring &repo, const std::wstring &data_root) {
    if (layout_is_w(repo, data_root))
        return project_git_dir(repo);
    return data_root + L"\\.git";
}

std::wstring git_op_dir(const std::wstring &repo, const std::wstring &data_root) {
    // W：仓库在项目内，git 命令要在 <p> 跑（能解析到 <p>/.git）
    // X：仓库在数据根，git 命令在 data_root 跑（同旧行为）
    if (layout_is_w(repo, data_root))
        return trim_trailing_sep(repo);
    return trim_trailing_sep(data_root);
}

std::wstring data_root_rel(const std::wstring &repo, const std::wstring &data_root) {
    std::wstring base = normalize_dir_path(repo);
    std::wstring target = normalize_dir_path(data_root);
    // 数据根在仓库内 → 直接取后缀（W 默认：.git/fastgit）
    if (path_has_prefix(target, base))
        return to_forward_slash(target.substr(base.size() + 1));

    auto split = [](const std::wstring &p) {
        std::vector<std::wstring> parts;
        std::wstring cur;
        for (wchar_t c : p) {
            if (c == L'\\' || c == L'/') {
                if (!cur.empty()) {
                    parts.push_back(cur);
                    cur.clear();
                }
            } else {
                cur.push_back(c);
            }
        }
        if (!cur.empty())
            parts.push_back(cur);
        return parts;
    };
    auto b = split(base);
    auto t = split(target);
    size_t common = 0;
    while (common < b.size() && common < t.size() &&
           _wcsicmp(b[common].c_str(), t[common].c_str()) == 0)
        ++common;
    if (common == 0)
        return L".";   // 不同卷（盘符不同）：hook 里无法表达 → 退回当前目录
    std::wstring rel;
    for (size_t k = common; k < b.size(); ++k)
        rel += L"../";
    for (size_t k = common; k < t.size(); ++k) {
        if (k > common)
            rel += L'/';
        rel += t[k];
    }
    return rel.empty() ? L"." : rel;
}

bool same_volume(const std::wstring &a, const std::wstring &b) {
    auto volume_of = [](const std::wstring &path) -> std::wstring {
        std::wstring physical;
        if (!physical_control_path(path, &physical)) return L"";
        const size_t end = physical.find(L'}');
        return end == std::wstring::npos ? L"" : physical.substr(0, end + 1);
    };
    const std::wstring va = volume_of(a), vb = volume_of(b);
    return !va.empty() && equal_control_path(va, vb);
}

namespace {

// 规划只使用读句柄；悬空联接也读取本体，不能误判为可用的新路径。
bool relocation_attributes(const std::wstring &path, DWORD *attrs, std::string *err) {
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        *attrs = INVALID_FILE_ATTRIBUTES;
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return true;
        if (err) *err = "迁移路径无法只读检查: " + wide_to_utf8(path) + " (" + std::to_string(code) + ")";
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileInformationByHandle(h, &info) != FALSE;
    CloseHandle(h);
    if (ok) *attrs = info.dwFileAttributes;
    else if (err) *err = "迁移路径属性读取失败: " + wide_to_utf8(path);
    return ok;
}

bool relocation_directory_chain(const std::wstring &path, bool missing_leaf, std::string *err) {
    if (path.size() < 3 || path[1] != L':' || path[2] != L'\\' ||
        path.find(L':', 2) != std::wstring::npos ||
        (GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED &&
         GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_REMOVABLE)) {
        if (err) *err = "迁移只支持本地卷路径: " + wide_to_utf8(path);
        return false;
    }
    size_t end = 2;
    do {
        end = path.find(L'\\', end + 1);
        const std::wstring part = end == std::wstring::npos ? path : path.substr(0, end);
        DWORD attrs;
        if (!relocation_attributes(part, &attrs, err)) return false;
        if (attrs == INVALID_FILE_ATTRIBUTES && missing_leaf && end == std::wstring::npos) return true;
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (err) *err = "迁移目录缺失、非目录或含 reparse: " + wide_to_utf8(part);
            return false;
        }
    } while (end != std::wstring::npos);
    return true;
}

bool relocation_entries(const std::wstring &dir, std::vector<std::wstring> *names, std::string *err) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;
        if (err) *err = "迁移目录无法枚举: " + wide_to_utf8(dir);
        return false;
    }
    do {
        if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) names->emplace_back(fd.cFileName);
    } while (FindNextFileW(h, &fd));
    const DWORD code = GetLastError();
    FindClose(h);
    if (code == ERROR_NO_MORE_FILES) return true;
    if (err) *err = "迁移目录枚举未完成: " + wide_to_utf8(dir);
    return false;
}

bool relocation_control(const std::wstring &path, RelocationControlFile *file, std::string *err) {
    DWORD attrs;
    if (!relocation_attributes(path, &attrs, err)) return false;
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !read_control_bytes(path, &file->bytes)) {
        if (err) *err = "迁移控制文件缺失、不可读或非普通文件: " + wide_to_utf8(path);
        return false;
    }
    file->path = path;
    return true;
}

std::string relocation_trim(std::string s) {
    const size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

// 只识别本地 config 的节 / 键，不展开 include，不调用 Git，也不解释路径值。
// 多行和不可识别语法留给后续版本，避免漏掉外部路径依赖。
bool relocation_local_config(const std::string &bytes, std::string *err) {
    std::string section;
    size_t pos = bytes.compare(0, 3, "\xEF\xBB\xBF") == 0 ? 3 : 0;
    auto unsupported = [&](const std::string &key) {
        if (err) *err = "迁移暂不支持 Git 配置依赖或语法: " + key;
        return false;
    };
    while (pos < bytes.size()) {
        size_t end = bytes.find('\n', pos);
        if (end == std::string::npos) end = bytes.size();
        std::string line = relocation_trim(bytes.substr(pos, end - pos));
        pos = end + 1;
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line.back() == '\\') return unsupported("continuation");
        if (line[0] == '[') {
            const size_t close = line.find(']');
            if (close == std::string::npos) return unsupported("section");
            section = relocation_trim(line.substr(1, close - 1));
            section.resize(section.find_first_of(" \t\".") == std::string::npos ? section.size() :
                           section.find_first_of(" \t\"."));
            for (char &c : section) c = (char)std::tolower((unsigned char)c);
            const std::string tail = relocation_trim(line.substr(close + 1));
            if (section.empty() || (!tail.empty() && tail[0] != '#' && tail[0] != ';')) return unsupported("section");
            if (section == "include" || section == "includeif") return unsupported(section);
            continue;
        }
        size_t key_end = 0;
        while (key_end < line.size() && (std::isalnum((unsigned char)line[key_end]) || line[key_end] == '-')) ++key_end;
        std::string key = line.substr(0, key_end);
        for (char &c : key) c = (char)std::tolower((unsigned char)c);
        const std::string tail = relocation_trim(line.substr(key_end));
        if (section.empty() || key.empty() || (!tail.empty() && tail[0] != '=' && tail[0] != '#' && tail[0] != ';'))
            return unsupported("key");
        if ((section == "core" && (key == "worktree" || key == "hookspath")) ||
            (section == "lfs" && key == "storage") ||
            (section == "remote" && (key == "promisor" || key == "partialclonefilter")) ||
            (section == "extensions" && (key == "partialclone" || key == "worktreeconfig" || key == "objectformat")))
            return unsupported(section + "." + key);
    }
    return true;
}

// 只验证 HEAD → commit → 根 tree；不递归子树或读取叶子 blob。
// open 不返回 errno；其余阶段保留后端返回码，不把失败统一折叠为 ENOENT。
bool relocation_local_head(const std::wstring &root, std::string *head, std::string *err) {
    auto store = GitObjectStore::open(root, {}, ObjectFetchPolicy::LocalOnly);
    if (!store || !store->is_loaded()) {
        if (err) *err = "迁移本地对象校验失败: open 不可用";
        return false;
    }
    auto checked = [&](const char *stage, int rc) {
        if (rc && err) *err = std::string("迁移本地对象校验失败: ") + stage + " backend_rc=" + std::to_string(rc);
        return rc == 0;
    };
    std::string tree;
    std::vector<GitTreeEntry> entries;
    return checked("resolve_head", store->resolve_head(head)) &&
           checked("commit_tree", store->commit_tree(*head, &tree)) &&
           checked("read_tree", store->read_tree(tree, &entries));
}

#ifdef FASTGIT_LOCAL_READ_TESTING
// 仅独立测试构建：在真实规划器预检查完成后、open 前同步改变自有夹具。
using RelocationLocalReadHook = void (*)(const std::wstring &, void *);
RelocationLocalReadHook relocation_local_read_hook = nullptr;
void *relocation_local_read_context = nullptr;
#endif

} // namespace

int plan_data_root_relocation(const std::wstring &project_input, const std::wstring &new_root_input,
                              DataRootRelocationPlan *out, std::string *err) {
    if (err) err->clear();
    if (out) *out = DataRootRelocationPlan{};
    auto fail = [&](const std::string &message) { if (err) *err = message; return -1; };
    if (!out || project_input.empty() || new_root_input.empty()) return fail("迁移规划需要项目、新根及输出参数");
    DataRootRelocationPlan plan;
    if (!control_absolute_path(project_input, &plan.project) ||
        !control_absolute_path(new_root_input, &plan.new_root)) return fail("迁移路径无效");
    if (!relocation_directory_chain(plan.project, false, err)) return -1;
    // 目标参数从不进入源根 resolver；即使 W/X 自动发现，也重新做显式映射校验。
    if (!resolve_existing_data_root(plan.project, L"", &plan.old_root, err) ||
        !control_absolute_path(plan.old_root, &plan.old_root) ||
        !relocation_directory_chain(plan.old_root, false, err) ||
        !resolve_existing_data_root(plan.project, plan.old_root, &plan.old_root, err)) return -1;
    std::map<std::wstring, std::wstring> fields;
    if (!read_state_fields(plan.old_root, &fields) || fields[L"layout"] != L"z")
        return fail("迁移首批仅支持明确 layout=z 的 Z→Z；W/X 暂不支持");
    // 生成文件按落盘路径的原有大小写核对，调用方的等价拼写不改变生成文本。
    control_absolute_path(fields[L"mount_point"], &plan.project);
    control_absolute_path(fields[L"data_root"], &plan.old_root);
    const std::wstring meta = plan.old_root + L"\\meta", git = plan.old_root + L"\\.git";
    for (const auto &dir : {meta, git, git + L"\\objects", git + L"\\hooks"})
        if (!relocation_directory_chain(dir, false, err)) return -1;
    for (const auto &dir : {plan.old_root + L"\\cow", meta + L"\\deleted", git + L"\\objects\\info", git + L"\\refs"})
        if (!relocation_directory_chain(dir, true, err)) return -1;
    std::vector<std::wstring> names;
    if (!relocation_entries(meta, &names, err)) return -1;
    for (const auto &name : names) {
        if (!_wcsicmp(name.c_str(), L"mounted.json") || !_wcsicmp(name.c_str(), L"unmount.request") ||
            !_wcsnicmp(name.c_str(), L"relocate-", 9)) return fail("迁移前须完成 unmount 或处理遗留迁移备份: " + wide_to_utf8(name));
    }
    {
        HostIdentity loc;
        loc.data_root.path = plan.old_root;
        DWORD host_attr = INVALID_FILE_ATTRIBUTES;
        if (!relocation_attributes(host_marker_path(loc), &host_attr, err)) return -1;
        if (host_attr != INVALID_FILE_ATTRIBUTES) {
            return fail("迁移前须完成受控宿主退出（存在 meta/host-exit/active.json）");
        }
    }
    names.clear();
    if (!relocation_entries(plan.project, &names, err)) return -1;
    for (const auto &name : names)
        if (_wcsicmp(name.c_str(), L".fastgit")) return fail("迁移前须回收项目残留: " + wide_to_utf8(name));
    auto capture = [&](const std::wstring &path) {
        RelocationControlFile file;
        if (!relocation_control(path, &file, err)) return false;
        plan.controls.push_back(std::move(file));
        return true;
    };
    if (!capture(meta + L"\\state.json") || !capture(plan.project + L"\\.fastgit")) return -1;
    std::wstring pointer;
    if (!read_pointer_target(plan.project + L"\\.fastgit", &pointer) || !equal_control_path(pointer, plan.old_root))
        return fail("迁移项目 .fastgit 指针缺失或冲突");
    // Z 的控制文件不能已经混入用户成果 / 删除记账。
    for (const auto &path : {plan.old_root + L"\\cow\\.fastgit", plan.old_root + L"\\cow\\.fastgit.wh",
                            meta + L"\\deleted\\.fastgit"}) {
        DWORD attrs;
        if (!relocation_attributes(path, &attrs, err)) return -1;
        if (attrs != INVALID_FILE_ATTRIBUTES) return fail("迁移前须回收控制文件记账: " + wide_to_utf8(path));
    }
    const std::wstring upper = plan.old_root + L"\\upper";
    DWORD attrs;
    if (!relocation_attributes(upper, &attrs, err)) return -1;
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (!relocation_directory_chain(upper, false, err)) return -1;
        names.clear();
        if (!relocation_entries(upper, &names, err)) return -1;
        for (const auto &name : names) {
            const std::wstring path = upper + L"\\" + name;
            if (!_wcsicmp(name.c_str(), L".fastgit")) {
                if (!capture(path)) return -1;
                if (!read_pointer_target(path, &pointer) || !equal_control_path(pointer, plan.old_root))
                    return fail("迁移 upper/.fastgit 指针冲突");
            } else if (!_wcsicmp(name.c_str(), L".git")) {
                std::wstring target;
                if (!read_mount_point_target(path, &target) || target.compare(0, 4, L"\\??\\"))
                    return fail("迁移 upper/.git 不是可识别的目录联接");
                if (!control_absolute_path(target.substr(4), &target) || !equal_control_path(target, git))
                    return fail("迁移 upper/.git 联接目标冲突");
                plan.upper_git_target = target;
            } else return fail("迁移前须回收 upper 残留: " + wide_to_utf8(name));
        }
    }
    for (const auto &rel : {L"commondir", L"worktrees", L"modules", L"shallow", L"config.worktree",
                            L"objects\\info\\alternates", L"objects\\info\\http-alternates"}) {
        if (!relocation_attributes(git + L"\\" + rel, &attrs, err)) return -1;
        if (attrs != INVALID_FILE_ATTRIBUTES) return fail("迁移暂不支持 Git 路径依赖: " + wide_to_utf8(rel));
    }
    RelocationControlFile config;
    if (!relocation_control(git + L"\\config", &config, err) || !relocation_local_config(config.bytes, err)) return -1;
    if (!capture(git + L"\\hooks\\pre-command")) return -1;
    if (!relocation_hook_cli(plan.controls.back().bytes, data_root_rel(plan.project, plan.old_root),
                             plan.project, &plan.hook_cli))
        return fail("迁移 pre-command 非原始 FastGit 生成文件");
    if (!capture(plan.old_root + L"\\repair.sh")) return -1;
    if (plan.controls.back().bytes != build_repair_script(plan.old_root, plan.project, LayoutPolicy::Centralized))
        return fail("迁移 repair.sh 非原始 FastGit 生成文件");
#ifdef FASTGIT_LOCAL_READ_TESTING
    if (relocation_local_read_hook) relocation_local_read_hook(plan.old_root, relocation_local_read_context);
#endif
    if (!relocation_local_head(plan.old_root, &plan.head, err)) return -1;
    if (!relocation_directory_chain(plan.new_root, true, err)) return -1;
    std::wstring physical_project, physical_old, physical_new;
    if (!physical_control_path(plan.project, &physical_project) || !physical_control_path(plan.old_root, &physical_old) ||
        !physical_control_path(plan.new_root, &physical_new)) return fail("迁移路径物理位置无法解析");
    plan.same_path = equal_control_path(physical_old, physical_new);
    if (!plan.same_path) {
        if (!relocation_attributes(plan.new_root, &attrs, err)) return -1;
        if (attrs != INVALID_FILE_ATTRIBUTES) return fail("迁移目标已存在，不能覆盖空目录或其他文件");
    }
    if (contains_control_path(physical_project, physical_new) || contains_control_path(physical_new, physical_project) ||
        (!plan.same_path && (contains_control_path(physical_old, physical_new) || contains_control_path(physical_new, physical_old))))
        return fail("迁移新旧根与项目不能互相包含");
    if (!same_volume(plan.old_root, plan.new_root) || !same_volume(plan.project, plan.new_root))
        return fail("迁移仅支持项目 / 新旧根同卷");
    *out = std::move(plan);
    return 0;
}

namespace {

// state 已经由 A1 验证为 v1 扁平 JSON；仅替换 data_root 的字符串 token，保留其余原文。
bool relocation_state_bytes(const std::string &original, const std::wstring &root, std::string *result) {
    std::wstring text = utf8_to_wide(original);
    size_t pos = 0;
    auto space = [&]() { while (pos < text.size() && iswspace(text[pos])) ++pos; };
    space();
    if (pos == text.size() || text[pos++] != L'{') return false;
    while (pos < text.size()) {
        space();
        std::wstring key, value;
        if (!read_state_string(text, &pos, &key)) return false;
        space();
        if (pos == text.size() || text[pos++] != L':') return false;
        space();
        const size_t begin = pos;
        if (key == L"version") ++pos; // A1 已确认恰为数字 1。
        else if (!read_state_string(text, &pos, &value)) return false;
        if (key == L"data_root") {
            text.replace(begin, pos - begin, L"\"" + utf8_to_wide(json_path(root)) + L"\"");
            *result = wide_to_utf8(text);
            return true;
        }
        space();
        if (pos == text.size() || text[pos++] != L',') return false;
    }
    return false;
}

bool relocation_same_controls(const DataRootRelocationPlan &a, const DataRootRelocationPlan &b) {
    if (a.project != b.project || a.old_root != b.old_root || a.new_root != b.new_root ||
        a.head != b.head || a.upper_git_target != b.upper_git_target || a.controls.size() != b.controls.size()) return false;
    for (size_t i = 0; i < a.controls.size(); ++i)
        if (a.controls[i].path != b.controls[i].path || a.controls[i].bytes != b.controls[i].bytes) return false;
    return true;
}

bool relocation_matches(const std::wstring &path, const std::string &expected) {
    RelocationControlFile actual;
    return relocation_control(path, &actual, nullptr) && actual.bytes == expected;
}

bool relocation_absent(const std::wstring &path) {
    DWORD attrs;
    return relocation_attributes(path, &attrs, nullptr) && attrs == INVALID_FILE_ATTRIBUTES;
}

bool relocation_new_file(const std::wstring &path, const std::string &bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &written, nullptr) && written == bytes.size();
    if (ok) ok = FlushFileBuffers(h) != FALSE;
    CloseHandle(h);
    return ok;
}

// 只给已确认缺失的 link 建目录，再写联接本体；目标允许暂时缺失（回滚 rename 前）。
// 使用正确的 reparse 字节长度，不经过 shell，也不沿目标遍历。
bool relocation_restore_link(const std::wstring &link, const std::wstring &target) {
    if (!relocation_absent(link) || !CreateDirectoryW(link.c_str(), nullptr)) return false;
    const std::wstring substitute = L"\\??\\" + target;
    const size_t sub_bytes = substitute.size() * sizeof(wchar_t), print_bytes = target.size() * sizeof(wchar_t);
    std::vector<BYTE> buffer(16 + sub_bytes + 2 + print_bytes + 2, 0);
    DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
    memcpy(buffer.data(), &tag, sizeof(tag));
    USHORT fields[] = {(USHORT)(buffer.size() - 8), 0, 0, (USHORT)sub_bytes,
                       (USHORT)(sub_bytes + 2), (USHORT)print_bytes};
    memcpy(buffer.data() + 4, fields, sizeof(fields));
    memcpy(buffer.data() + 16, substitute.data(), sub_bytes);
    memcpy(buffer.data() + 16 + sub_bytes + 2, target.data(), print_bytes);
    HANDLE h = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    DWORD written = 0;
    const bool ok = h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_SET_REPARSE_POINT,
        buffer.data(), (DWORD)buffer.size(), nullptr, 0, &written, nullptr);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (!ok) RemoveDirectoryW(link.c_str()); // 本函数刚建的空目录；不递归。
    return ok;
}

bool relocation_link_matches(const std::wstring &link, const std::wstring &expected) {
    std::wstring target;
    return read_mount_point_target(link, &target) && !target.compare(0, 4, L"\\??\\") &&
           control_absolute_path(target.substr(4), &target) && equal_control_path(target, expected);
}

struct RelocationUpdate {
    RelocationControlFile original;
    std::string replacement, stage;
    bool applied = false;
};

int relocate_data_root(const std::wstring &project, const std::wstring &new_root, std::string *err,
                       bool (*inject)(const char *)) {
    auto error = [&](const std::string &s) { if (err) *err = s; return -1; };
    auto fails = [&](const char *stage) { return inject && inject(stage); };
    DataRootRelocationPlan plan, repeated;
    if (plan_data_root_relocation(project, new_root, &plan, err)) return -1;
    if (plan.same_path) return 0; // 包括控制文件校验；没有备份、改写或改大小写的 rename。
    std::vector<RelocationUpdate> updates;
    for (const auto &control : plan.controls) {
        RelocationUpdate update{control, {}, {}, false};
        if (control.path == plan.project + L"\\.fastgit") {
            update.stage = "pointer";
            update.replacement = wide_to_utf8(plan.new_root);
        } else if (control.path == plan.old_root + L"\\meta\\state.json") {
            update.stage = "state";
            if (!relocation_state_bytes(control.bytes, plan.new_root, &update.replacement))
                return error("迁移无法保留 state 其余原文");
        } else if (control.path == plan.old_root + L"\\upper\\.fastgit") {
            update.stage = "upper";
            update.replacement = wide_to_utf8(plan.new_root);
        } else if (control.path == plan.old_root + L"\\.git\\hooks\\pre-command") {
            update.stage = "hook";
            update.replacement = build_relocation_hook(data_root_rel(plan.project, plan.new_root), plan.hook_cli, plan.project);
        } else {
            update.stage = "repair";
            update.replacement = build_repair_script(plan.new_root, plan.project, LayoutPolicy::Centralized);
        }
        updates.push_back(std::move(update));
    }
    if (plan_data_root_relocation(project, new_root, &repeated, err)) return -1;
    if (!relocation_same_controls(plan, repeated)) return error("迁移规划依赖已改变，未写入");
    if (fails("before-backup")) return error("迁移 before-backup 注入失败，未写入");

    GUID guid;
    wchar_t token[40];
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, token, 40)) return error("迁移无法生成备份标识");
    const std::wstring relative_backup = L"\\meta\\relocate-" + std::wstring(token);
    std::wstring actual_root = plan.old_root;
    auto backup = [&]() { return actual_root + relative_backup; };
    if (!CreateDirectoryW(backup().c_str(), nullptr)) return error("迁移备份目录创建失败，未搬动数据根");
    std::set<std::wstring> owned_files;
    auto save = [&](const std::wstring &name, const std::string &bytes) {
        if (!relocation_absent(backup() + L"\\" + name)) return false;
        owned_files.insert(name);
        return relocation_new_file(backup() + L"\\" + name, bytes);
    };
    auto cleanup = [&]() {
        if (!relocation_directory_chain(backup(), false, nullptr)) return false;
        std::vector<std::wstring> entries;
        if (!relocation_entries(backup(), &entries, nullptr)) return false;
        for (const auto &name : entries) {
            DWORD attrs;
            if (!owned_files.count(name) || !relocation_attributes(backup() + L"\\" + name, &attrs, nullptr) ||
                (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
        }
        // manifest 最后移除；失败仍留下可识别的本次记录。
        for (const auto &name : entries)
            if (name != L"manifest.json" && !DeleteFileW((backup() + L"\\" + name).c_str())) return false;
        if (!relocation_absent(backup() + L"\\manifest.json") &&
            !DeleteFileW((backup() + L"\\manifest.json").c_str())) return false;
        return RemoveDirectoryW(backup().c_str()) != FALSE;
    };
    std::string manifest = "{\"project\":\"" + json_path(plan.project) + "\",\"old_root\":\"" +
        json_path(plan.old_root) + "\",\"new_root\":\"" + json_path(plan.new_root) +
        "\",\"upper_git_target\":\"" + json_path(plan.upper_git_target) + "\",\"controls\":[";
    for (size_t i = 0; i < updates.size(); ++i)
        manifest += (i ? "," : "") + std::string("{\"path\":\"") + json_path(updates[i].original.path) +
                    "\",\"backup\":\"original-" + std::to_string(i) + "\"}";
    manifest += "]}\n";
    bool backed_up = save(L"manifest.json", manifest) && !fails("backup");
    for (size_t i = 0; backed_up && i < updates.size(); ++i)
        backed_up = save(L"original-" + std::to_wstring(i), updates[i].original.bytes);
    if (!backed_up) {
        const bool cleaned = cleanup();
        return error("迁移 backup 原始引用备份失败，未搬动数据根" +
                     (cleaned ? std::string() : "; 备份待处理: " + wide_to_utf8(backup())));
    }
    auto actual_path = [&](const RelocationUpdate &update) {
        return update.stage == "pointer" ? update.original.path : actual_root + update.original.path.substr(plan.old_root.size());
    };
    unsigned temporary_id = 0;
    auto replace = [&](const std::wstring &path, const std::string &expected, const std::string &bytes) {
        if (!relocation_matches(path, expected)) return false;
        const std::wstring name = L"replace-" + std::to_wstring(temporary_id++);
        if (!save(name, bytes) || !relocation_matches(path, expected)) return false;
        return ReplaceFileW(path.c_str(), (backup() + L"\\" + name).c_str(), nullptr,
                            REPLACEFILE_IGNORE_MERGE_ERRORS, nullptr, nullptr) != FALSE;
    };
    bool moved = false, link_removed = false;
    std::string phase = "before-rename";
    auto rollback = [&](const std::string &cause) {
        std::string unfinished;
        for (auto &update : updates) {
            if (update.stage == "pointer" || !update.applied) continue;
            if (fails("rollback-control") || !replace(actual_path(update), update.replacement, update.original.bytes))
                unfinished += " 引用:" + wide_to_utf8(actual_path(update));
            else update.applied = false;
        }
        if (link_removed) {
            const std::wstring link = actual_root + L"\\upper\\.git";
            if (!relocation_restore_link(link, plan.upper_git_target)) unfinished += " 联接:" + wide_to_utf8(link);
            else link_removed = false;
        }
        if (moved && unfinished.empty()) {
            if (fails("rollback-rename") || !relocation_absent(plan.old_root) ||
                !MoveFileExW(actual_root.c_str(), plan.old_root.c_str(), MOVEFILE_WRITE_THROUGH))
                unfinished += " 整根 rename 回原位置";
            else { actual_root = plan.old_root; moved = false; }
        }
        if (unfinished.empty()) {
            for (auto &update : updates) {
                if (update.stage != "pointer" || !update.applied) continue;
                if (fails("rollback-pointer") || !replace(update.original.path, update.replacement, update.original.bytes))
                    unfinished += " 项目指针:" + wide_to_utf8(update.original.path);
                else update.applied = false;
            }
        }
        if (unfinished.empty()) {
            std::wstring resolved;
            if (!resolve_existing_data_root(plan.project, L"", &resolved, nullptr) || !equal_control_path(resolved, plan.old_root))
                unfinished = " 原根映射复核";
        }
        if (unfinished.empty()) {
            if (cleanup()) return error(cause + "; 已回滚到原根");
            return error(cause + "; 已回滚到原根，备份待处理: " + wide_to_utf8(backup()));
        }
        const std::string detail = cause + "; 回滚未完成; phase=" + phase + "; project=" + wide_to_utf8(plan.project) +
            "; old_root=" + wide_to_utf8(plan.old_root) + "; new_root=" + wide_to_utf8(plan.new_root) +
            "; actual_root=" + wide_to_utf8(actual_root) + "; 未恢复:" + unfinished + "; 备份=" + wide_to_utf8(backup());
        save(L"failure.txt", detail + "\n");
        return error(detail);
    };
    for (const auto &update : updates)
        if (!relocation_matches(update.original.path, update.original.bytes)) return rollback("迁移备份后控制文件已改变");
    if (fails("before-rename") || !relocation_absent(plan.new_root) ||
        !MoveFileExW(plan.old_root.c_str(), plan.new_root.c_str(), MOVEFILE_WRITE_THROUGH))
        return rollback("迁移 before-rename / 整根 rename 失败");
    actual_root = plan.new_root;
    moved = true;
    phase = "after-rename";
    if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    for (auto &update : updates) {
        if (update.stage == "pointer") continue;
        phase = "update-" + update.stage;
        if (!replace(actual_path(update), update.original.bytes, update.replacement)) return rollback("迁移 " + phase + " 条件替换失败");
        update.applied = true;
        phase = "after-" + update.stage;
        if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    }
    if (!plan.upper_git_target.empty()) {
        phase = "remove-junction";
        const std::wstring link = actual_root + L"\\upper\\.git";
        if (!relocation_link_matches(link, plan.upper_git_target) || !RemoveDirectoryW(link.c_str()))
            return rollback("迁移 upper/.git 联接本体移除失败");
        link_removed = true;
        phase = "after-junction";
        if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    }
    phase = "validate-inner";
    for (const auto &update : updates)
        if (!relocation_matches(actual_path(update), update.stage == "pointer" ? update.original.bytes : update.replacement))
            return rollback("迁移根内结果不匹配: " + update.stage);
    std::map<std::wstring, std::wstring> fields;
    std::string head, object_error;
    std::wstring state_root;
    const bool valid_inner = read_state_fields(actual_root, &fields) && control_absolute_path(fields[L"data_root"], &state_root) &&
        equal_control_path(state_root, plan.new_root) &&
        relocation_local_head(actual_root, &head, &object_error) && head == plan.head;
    if (!valid_inner)
        return rollback("迁移新根 state / HEAD 校验失败" + (object_error.empty() ? "" : ": " + object_error));
    phase = "before-pointer";
    if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    for (auto &update : updates) {
        if (update.stage != "pointer") continue;
        if (!replace(update.original.path, update.original.bytes, update.replacement)) return rollback("迁移项目指针条件发布失败");
        update.applied = true;
    }
    phase = "after-pointer";
    if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    std::wstring discovered;
    if (!resolve_existing_data_root(plan.project, L"", &discovered, nullptr) || !equal_control_path(discovered, plan.new_root))
        return rollback("迁移发布后普通项目发现失败");
    phase = "after-verify";
    if (fails(phase.c_str())) return rollback("迁移 " + phase + " 注入失败");
    if (fails("cleanup") || !cleanup())
        return error("迁移已完成、备份待处理: " + wide_to_utf8(backup()));
    return 0;
}

} // namespace

int fastgit_relocate(const std::wstring &project, const std::wstring &new_root, std::string *err) {
    return relocate_data_root(project, new_root, err, nullptr);
}

#ifdef FASTGIT_RELOCATION_TEST
int fastgit_relocate_for_test(const std::wstring &project, const std::wstring &new_root, std::string *err,
                             bool (*fail)(const char *)) {
    return relocate_data_root(project, new_root, err, fail);
}
#endif

int fastgit_enable(const std::wstring &repo_input, EnableResult *out, std::string *err,
                   const std::wstring &cli_data_dir) {
    if (err) err->clear();
    const LayoutPolicy policy = layout_policy();
    const bool centralized = policy == LayoutPolicy::Centralized;
    const bool in_place = policy == LayoutPolicy::WinGit;
    std::wstring repo = repo_input;
    if (centralized && !control_absolute_path(repo_input, &repo)) {
        if (err) *err = "Z 项目路径无效";
        return -1;
    }

    // 1. 校验前置条件
    DWORD a = GetFileAttributesW((repo + L"\\.git").c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        if (err) *err = "repo/.git 不存在或不是目录";
        return -1;
    }
    std::wstring data_root = resolve_data_root(repo, cli_data_dir);
    if (centralized && !control_absolute_path(data_root, &data_root)) {
        if (err) *err = "Z 数据根路径无效（用户目录或 --data-dir 不可用）";
        return -1;
    }
    if (GetFileAttributesW(data_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "数据根已存在（先 stop 或 repair）: " + wide_to_utf8(data_root);
        return -1;
    }
    // 必须早于 dirty scan（Git 可能刷新 index）、建父目录和搬仓。
    if (centralized) {
        if (GetFileAttributesW((repo + L"\\.fastgit").c_str()) != INVALID_FILE_ATTRIBUTES ||
            (GetFileAttributesW(repo.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (err) *err = "Z 转换拒绝：项目内 .fastgit 已存在或项目是重解析点";
            return -1;
        }
        std::wstring physical_repo, physical_root;
        if (!physical_control_path(repo, &physical_repo) ||
            !physical_control_path(data_root, &physical_root) ||
            contains_control_path(physical_repo, physical_root) ||
            contains_control_path(physical_root, physical_repo)) {
            if (err) *err = "Z 数据根与项目不能互相包含，且必须能解析既存父目录";
            return -1;
        }
        if (!check_z_locations(repo, data_root, true, err)) return -1;
    }
    if (!in_place && !same_volume(repo, data_root)) {
        if (err) *err = "数据根与仓库不在同一卷（已拒绝）：请用 --data-dir "
                        "指定仓库同卷的完整数据根: " + wide_to_utf8(data_root);
        return -1;
    }
    {
        GitCli cli(repo);
        if (centralized) {
            auto tracked = cli.run({L"ls-files", L"-z", L"--", L":(icase).fastgit"});
            std::string exclude;
            if (tracked.exit_code != 0 || !tracked.out.empty() ||
                !read_control_bytes(project_git_dir(repo) + L"\\info\\exclude", &exclude) ||
                exclude.find("# fastgit: begin Z pointer") != std::string::npos) {
                if (err) *err = "Z 转换拒绝：受管 .fastgit 或专用 exclude 标记冲突";
                return -1;
            }
        }
        if (cli.rev_parse_commit(L"HEAD").empty()) {
            if (err) *err = "HEAD 无法解析（git 不可用或仓库损坏）";
            return -1;
        }
    }

    // 1.5 收集 gitlink 列表 + 子模块脏判定（§8.7；必须 rename 前——
    // 此时子模块 .git 指针仍有效，rename 后指针断、无法问子模块状态）
    std::map<std::wstring, std::string> gitlinks;
    std::set<std::wstring> dirty_subs;
    {
        GitCli cli(repo);
        collect_gitlinks(cli, repo, &gitlinks, &dirty_subs);
    }
    // 1.6 采集脏路径（D4；同样必须 rename 前——此时仓库完整，status 的
    //     比较链含 clean filter / eol 归一，能区分"干净的 LFS 文件"与
    //     "用户真改过的文件"，逐字节比较做不到）
    DirtyScan dirty = scan_dirty_paths(repo);

    // 2. 待分流目录准备（两种布局的**唯一**实质差异）
    //    X（兄弟布局）：整仓 rename 到 data_root/.old（同盘原子、秒级）
    //    W（W-in-.git）：仓库**原地不动**，只把工作树顶层条目（除 .git）移进
    //                    <repo>/.fastgit-stage —— .git 位置不变是 W 的核心
    std::wstring old_dir;
    if (!in_place) {
        if (centralized) ensure_dir(data_root.substr(0, data_root.rfind(L'\\')));
        if (!CreateDirectoryW(data_root.c_str(), nullptr)) {
            if (err) *err = "创建数据根失败: " + wide_to_utf8(data_root);
            return -1;
        }
        old_dir = data_root + L"\\.old";
        if (!MoveFileW(repo.c_str(), old_dir.c_str())) {
            if (err) *err = "rename 原目录失败: " + wide_to_utf8(repo);
            RemoveDirectoryW(data_root.c_str());
            return -1;
        }
        // 3. 重建空挂载点 + .git 移入数据根
        if (!CreateDirectoryW(repo.c_str(), nullptr)) {
            if (err) *err = "重建挂载点失败: " + wide_to_utf8(repo);
            return -1;
        }
        if (!MoveFileW((old_dir + L"\\.git").c_str(),
                       (data_root + L"\\.git").c_str())) {
            if (err) *err = "移动 .git 失败";
            return -1;
        }
    } else {
        // W：数据根 + 暂存目录都要先建；.git 原地不动
        ensure_dir(data_root);
        if (GetFileAttributesW(data_root.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (err) *err = "创建数据根失败: " + wide_to_utf8(data_root);
            return -1;
        }
        old_dir = repo + L"\\.fastgit-stage";
        if (!CreateDirectoryW(old_dir.c_str(), nullptr) &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            if (err) *err = "创建暂存目录失败: " + wide_to_utf8(old_dir);
            return -1;
        }
        if (!move_worktree_entries(repo, old_dir, err)) {
            return -1;
        }
    }

    // 4. 打开对象库，遍历待分流目录（受管删 / 用户文件移 cow）
    //    W 时代码库仍挂在仓库自己的 .git 上（仓库原地），X 时 .git 已在数据根
    auto store = GitObjectStore::open(in_place ? repo : data_root);
    if (!store || !store->is_loaded()) {
        if (err) *err = "GitObjectStore 打开失败（zlib1.dll 不可用？）";
        return -1;
    }
    EnableResult res;
    res.mount_point = repo;
    res.data_root = data_root;
    std::set<std::string> tainted_dirs;
    std::vector<std::wstring> clean_dirs;
    std::vector<std::wstring> deferred_empty_dirs;
    if (dirty.ok)
        tainted_dirs = build_tainted_dirs(dirty, gitlinks);
    process_old_dir(store.get(), old_dir, L"", data_root + L"\\cow",
                    gitlinks, dirty_subs, dirty, &res,
                    dirty.ok ? &tainted_dirs : nullptr,
                    dirty.ok ? &clean_dirs : nullptr,
                    &deferred_empty_dirs);
    if (!clean_dirs.empty()) {
        char async_env[16]{};
        DWORD nenv = GetEnvironmentVariableA("FASTGIT_CONVERT_ASYNC_CLEANUP",
                                             async_env, sizeof(async_env));
        bool async_requested = (nenv > 0 && strcmp(async_env, "1") == 0);

        wchar_t exe_buf[MAX_PATH]{};
        std::wstring exe_path;
        bool self_is_cli = false;
        DWORD exe_len = GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
        if (exe_len > 0 && exe_len < MAX_PATH) {
            exe_path.assign(exe_buf, exe_len);
            size_t sl = exe_path.find_last_of(L"\\/");
            const wchar_t *base = (sl == std::wstring::npos)
                                  ? exe_path.c_str()
                                  : exe_path.c_str() + sl + 1;
            if (_wcsicmp(base, L"dwarfs-union.exe") == 0 ||
                _wcsicmp(base, L"fastgit.exe") == 0) {
                self_is_cli = true;
            }
        }

        std::vector<std::wstring> sync_dirs;
        if (async_requested && self_is_cli) {
            std::wstring trash_dir = data_root + L"\\fastgit-trash-" +
                                     std::to_wstring(GetCurrentProcessId()) + L"-" +
                                     std::to_wstring(GetTickCount64());
            if (CreateDirectoryW(trash_dir.c_str(), nullptr)) {
                std::wstring marker = trash_dir + L"\\.fastgit-trash-marker";
                HANDLE hm = CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr,
                                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                static const char kTrashMarker[] = "FASTGIT_SAFE_TRASH_V1\n";
                DWORD written = 0;
                bool marker_ok = (hm != INVALID_HANDLE_VALUE) &&
                                 WriteFile(hm, kTrashMarker, sizeof(kTrashMarker) - 1,
                                           &written, nullptr) &&
                                 written == sizeof(kTrashMarker) - 1;
                if (hm != INVALID_HANDLE_VALUE) CloseHandle(hm);

                int moved_cnt = 0;
                if (marker_ok) {
                    for (size_t i = 0; i < clean_dirs.size(); ++i) {
                        const std::wstring &src = clean_dirs[i];
                        size_t sl = src.find_last_of(L"\\/");
                        std::wstring name = (sl == std::wstring::npos) ? src : src.substr(sl + 1);
                        std::wstring dst = trash_dir + L"\\" + std::to_wstring(i) + L"_" + name;
                        if (MoveFileW(src.c_str(), dst.c_str()))
                            moved_cnt++;
                        else
                            sync_dirs.push_back(src);
                    }
                } else {
                    sync_dirs = clean_dirs;
                }

                bool spawned = false;
                if (moved_cnt > 0) {
                    std::wstring cmd = L"\"" + exe_path + L"\" gitfs _reap-trash \"" +
                                       trash_dir + L"\"";
                    std::vector<wchar_t> cmd_mut(cmd.begin(), cmd.end());
                    cmd_mut.push_back(L'\0');
                    STARTUPINFOW si{};
                    si.cb = sizeof(si);
                    PROCESS_INFORMATION pi{};
                    if (CreateProcessW(exe_path.c_str(), cmd_mut.data(), nullptr, nullptr,
                                       FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS,
                                       nullptr, nullptr, &si, &pi)) {
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        spawned = true;
                    }
                }
                if (!spawned) {
                    if (moved_cnt > 0)
                        fastgit_reap_trash(trash_dir, nullptr);
                    else {
                        DeleteFileW(marker.c_str());
                        RemoveDirectoryW(trash_dir.c_str());
                    }
                    if (!marker_ok) sync_dirs = clean_dirs;
                }
            } else {
                sync_dirs = clean_dirs;
            }
        } else {
            sync_dirs = std::move(clean_dirs);
        }

        if (!sync_dirs.empty()) {
            int parallel_removed = 0;
            if (!delete_clean_subtrees_parallel(old_dir, sync_dirs, &parallel_removed)) {
                for (const auto &d : sync_dirs)
                    delete_subtree_safe(d, &parallel_removed);
            }
            res.removed_files += parallel_removed;
        }
    }
    for (const auto &d : deferred_empty_dirs)
        safe_remove_dir(d);
    safe_remove_dir(old_dir.c_str());
    if (out) *out = res;

    // 5. meta/state.json（记录布局档位）+ skip-worktree 全量设位
    if (!write_state(data_root, repo, policy)) {
        if (err) *err = "写 meta/state.json 失败";
        return -1;
    }
    if (centralized && !update_z_exclude(repo_git_dir(repo, data_root), true)) {
        if (err) *err = "写 Z 指针的专用 exclude 条目失败";
        return -1;
    }
    const bool enable_fsm = fsmonitor_enabled_env();
    bool fsm_installed = false;
    if (enable_fsm) {
        update_fsmonitor_config(repo_git_dir(repo, data_root), true, &fsm_installed);
    }
    std::string serr;
    {
        const std::wstring git_dir = repo_git_dir(repo, data_root);
        MutationGitRequest req;
        req.work_tree = repo;
        req.git_dir = git_dir;
        req.index = git_dir + L"\\index";
        req.allow_detached_git_dir = !in_place;
        req.allow_overlay_work_tree = false;
        req.native_index_io = true;
        req.seed_fsmonitor_extensions = fsm_installed;
        if (centralized) {
            req.binding.control_paths = {L".fastgit"};
        }
        const MutationGitResult nat = apply_set_all_skip_worktree_native(req);
        if (!nat.success()) {
            SkipWorktreeManager swm(git_op_dir(repo, data_root));
            if (swm.set_all(&serr) != 0) {
                if (err) *err = "skip-worktree 设位失败: " + serr;
                return -1;
            }
        } else if (!gitlinks.empty()) {
            // apply_set_all_skip_worktree_native 仅置常规条目(100644/100755/120000)，
            // 含子模块(160000)时补齐 gitlink skip-worktree，避免 status 报缺失 D。
            std::vector<std::string> gl_paths;
            gl_paths.reserve(gitlinks.size());
            for (const auto &kv : gitlinks) {
                gl_paths.push_back(to_git_path(kv.first));
            }
            SkipWorktreeManager swm(git_op_dir(repo, data_root));
            if (swm.set_paths(gl_paths, true, &serr) != 0) {
                if (err) *err = "gitlink skip-worktree 设位失败: " + serr;
                return -1;
            }
        }
    }
    // 6. hook 四步守卫：数据根下任何 git 操作全挡（§8.3）
    //    hook 装在**真实 .git** 里（W：<p>/.git；X：<data_root>/.git）；
    //    @REL@ 是数据根相对仓库根的路径（W 默认 ".git/fastgit"）。
    if (!install_precommand_hook(repo_git_dir(repo, data_root),
                                 data_root_rel(repo, data_root), repo)) {
        if (err) *err = "写 pre-command hook 失败";
        return -1;
    }
    // 6.5 数据根 recovery 脚本（M4-0）：fastgit 不可用时的逃生路径，
    //   用户 cd 数据根跑 sh repair.sh restore 即可静态恢复。
    if (!install_repair_script(data_root, repo, policy)) {
        // 非致命：警告但继续（用户用 fastgit 二进制恢复即可）
        fprintf(stderr, "[fastgit] 警告：写 repair.sh 失败（fastgit 不可用时"
                "无法静态恢复）\n");
    }
    // 6.6 位置指针（仅当数据根不在档位默认位置时；= 项目级配置）
    if (!write_data_root_pointer(repo, data_root)) {
        if (err) *err = "写数据根指针文件失败: " +
                        wide_to_utf8(data_root_pointer_path(repo, data_root));
        return -1;
    }
    // 7. LFS filter 装（M4-4）：仅 LFS 仓库装 .git/config [filter "lfs"]
    //   + 4 hooks。git lfs install --local 在数据根内会被 pre-command hook
    //   拒，调用方（fastgit_convert）走 HookBypassScope 放行（见下）。
    return 0;
}

int fastgit_convert(const std::wstring &repo, EnableResult *out,
                    std::string *err, const std::wstring &cli_data_dir) {
    // M4-0 改名：enable → convert。行为完全一致，仅名字更明确（"装 fastgit
    // 到仓库"——全局行为），不再误导"启用某功能"。
    int rc = fastgit_enable(repo, out, err, cli_data_dir);
    if (rc != 0) return rc;
    // M4-4 LFS：装 filter（仅 LFS 仓库；非 LFS 仓库 is_lfs_repo 返回 false，
    // 跳过 lfs install，零额外操作）。此处不能直接用 HookBypassScope
    // （类定义在 fastgit_convert 之后——保持函数声明顺序，lfs_install_local
    // 内部已通过 GitCli::run_with_env 注入 FASTGIT_HOOK_BYPASS=1 放行
    // 数据根 pre-command hook 拦截，详见 lfs.cpp 注释）。
    //
    // is_lfs_repo 必须传 data_root（不是 repo）——fastgit_enable 末尾已把
    // .git 移到 data_root/.git；此时 repo/.git 不存在，git show 无 .git 报错。
    std::wstring data_root = resolve_data_root(repo);
    // LFS filter 装在**真实 .git** 所在目录（W：<p>；X：数据根）
    std::wstring lfs_dir = git_op_dir(repo, data_root);
    if (is_lfs_repo(lfs_dir)) {
        std::string lfs_err;
        if (lfs_install_local(lfs_dir, &lfs_err) != 0) {
            // 非致命：LFS 仓库但装 filter 失败（git-lfs 未安装？），警告但
            // 继续——用户首次 cat LFS 文件会看到指针，文档说明可手动跑
            // `git lfs install`。
            fprintf(stderr, "[fastgit] 警告：LFS filter 装失败（不影响 convert"
                    " 主流程，可手动 git lfs install --local 修复）: %s\n",
                    lfs_err.c_str());
        }
    }
    return 0;
}

// 原stop作用域的Git请求使用私有子环境，不改父进程。
GitCliOptions stop_git_options() {
    GitCliOptions options;
    options.environment.push_back({L"FASTGIT_HOOK_BYPASS", L"1"});
    return options;
}

std::vector<ProcessEnvironmentEdit> fastgit_git_bypass_environment() {
    return stop_git_options().environment;
}

/// 解析 .gitmodules（git show HEAD:.gitmodules 输出）→ path → 模块名。
/// 格式 `[submodule "name"]` + `path = <path>`（name 决定 modules/<name>
/// 目录名；默认 = 路径尾段，此处仅覆盖显式条目）
void parse_gitmodules(const std::string &content,
                      std::map<std::wstring, std::wstring> *path_to_name) {
    std::string cur_name;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) eol = content.size();
        std::string line = content.substr(pos, eol - pos);
        pos = eol + 1;
        // 去首尾空白
        size_t b = line.find_first_not_of(" \t\r");
        if (b == std::string::npos) continue;
        size_t e = line.find_last_not_of(" \t\r");
        line = line.substr(b, e - b + 1);
        if (line[0] == '[') {
            size_t q1 = line.find('"', 1);
            size_t q2 = q1 == std::string::npos ? std::string::npos
                                                : line.find('"', q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                cur_name = line.substr(q1 + 1, q2 - q1 - 1);
        } else if (!cur_name.empty() && line.compare(0, 6, "path =") == 0) {
            std::string p = line.substr(6);
            size_t pb = p.find_first_not_of(" \t");
            if (pb != std::string::npos)
                (*path_to_name)[utf8_to_wide(p.substr(pb))] =
                    utf8_to_wide(cur_name);
        }
    }
}
/// stop 时修正 update 实体化子模块的 .git 指针（§8.7 实测发现）：
/// `git submodule update` 重建时把指针写成数据根布局的相对路径
/// （../../parent.fastgit/.git/modules/<name>）——stop 后 .git 移回仓库、
/// 数据根删除，指针必须重写为传统布局（../.git/modules/<name>）。
/// 脏场景子模块（cow 内指针原样）无需修正，重写为相同值亦无害。
void fix_submodule_gitdirs(const std::wstring &git_op,
                           const std::wstring &repo) {
    GitCli cli(git_op, stop_git_options());
    auto lr = cli.run({L"ls-tree", L"-r", L"HEAD"});
    if (lr.exit_code != 0) return;
    std::map<std::wstring, std::string> links;
    parse_ls_tree_gitlinks(lr.out, &links);
    if (links.empty()) return;
    // 模块名：.gitmodules 显式条目优先，否则路径尾段（git 默认）
    std::map<std::wstring, std::wstring> path_to_name;
    auto gm = cli.run({L"show", L"HEAD:.gitmodules"});
    if (gm.exit_code == 0)
        parse_gitmodules(gm.out, &path_to_name);
    for (const auto &[rel, sha] : links) {
        (void)sha;
        std::wstring gitfile = repo + L"\\" + rel + L"\\.git";
        if (GetFileAttributesW(gitfile.c_str()) == INVALID_FILE_ATTRIBUTES)
            continue;   // 未实体化（无 .git 指针）无需修
        std::wstring name;
        auto it = path_to_name.find(rel);
        if (it != path_to_name.end()) {
            name = it->second;
        } else {
            size_t slash = rel.find_last_of(L"\\/");
            name = slash == std::wstring::npos ? rel : rel.substr(slash + 1);
        }
        // 写传统布局指针（相对子模块目录 → 仓库 .git/modules/<name>）。
        // 必须写 ASCII 字节（git read_gitfile 按字节读，UTF-16 的 \0 会截断）
        // 并先清只读属性（git 写过的文件可能只读，CreateFileW 会失败）
        std::string content =
            "gitdir: ../.git/modules/" + wide_to_utf8(name) + "\n";
        SetFileAttributesW(gitfile.c_str(), FILE_ATTRIBUTE_NORMAL);
        HANDLE h = CreateFileW(gitfile.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(h, content.data(), (DWORD)content.size(), &w, nullptr);
            CloseHandle(h);
        }
    }
}

int fastgit_stop(const std::wstring &target, std::string *err,
                 const std::wstring &cli_data_dir) {
    if (err) err->clear();

    // 识别输入：数据根 or 仓库（自动推导）
    std::wstring data_root, repo;
    if (!cli_data_dir.empty()) {
        repo = target;
        if (!resolve_existing_data_root(repo, cli_data_dir, &data_root, err))
            return -1;
    } else if (is_data_root(target)) {
        data_root = target;
        // 集中根不从目录名推断项目；v1 映射先解码再作双向校验。
        std::map<std::wstring, std::wstring> fields;
        if (read_state_fields(data_root, &fields)) {
            repo = fields[L"mount_point"];
            if (!resolve_existing_data_root(repo, data_root, &data_root, err)) return -1;
        } else if (GetFileAttributesW((data_root + L"\\" + kStateFile).c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (err) *err = "restore 数据根的 state 映射损坏；未执行写入";
            return -1;
        }
        if (repo.empty() && data_root.size() > 8 &&
            _wcsicmp(data_root.c_str() + data_root.size() - 8, L".fastgit") == 0)
            repo = data_root.substr(0, data_root.size() - 8);   // 兄弟布局
    } else {
        repo = target;
        if (!resolve_existing_data_root(repo, L"", &data_root, err)) return -1;
        if (!is_data_root(data_root)) {
            if (err) *err = "未找到 fastgit 数据根: " + wide_to_utf8(data_root);
            return -1;
        }
    }
    if (repo.empty()) {
        if (err) *err = "无法从数据根反推挂载点（meta/state.json 缺失或损坏）: " +
                        wide_to_utf8(data_root);
        return -1;
    }
    const bool centralized = layout_is_z(data_root);

    // 0. 优雅卸载（M2-3）：检测受控宿主 active.json / 旧 meta/mounted.json → pid 存活校验
    //    受控宿主存在或残留时拒绝旧入口直接销毁数据根或假装幂等成功。
    {
        std::string marker_detail;
        if (check_controlled_host_marker(data_root, nullptr, &marker_detail)) {
            if (err) *err = marker_detail;
            return -1;
        }
    }
    std::wstring mounted_path = data_root + L"\\meta\\" + kMountedFile;
    if (GetFileAttributesW(mounted_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        DWORD pid = mounted_pid(mounted_path);
        // 判活看 GetExitCodeProcess（进程对象未释放时 OpenProcess 仍成功，
        // 会白等 30s 再失败——FG-W4 D5）
        if (pid && mount_process_alive(pid)) {
            std::wstring request_path = data_root + L"\\meta\\" + kUnmountRequest;
            HANDLE h = CreateFileW(request_path.c_str(), GENERIC_WRITE, 0,
                                   nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                   nullptr);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            if (!wait_unmount_exit(mounted_path, pid, 30000)) {
                if (err) *err = "挂载进程未在 30s 内退出（可 kill 后重试 stop）";
                return -1;
            }
        } else {
            // pid 不存在（挂载进程被 kill）→ 清残留标记，走传统清理流程
            fprintf(stderr, "[fastgit] 挂载进程 pid=%lu 已不存在（kill 残留），"
                    "清理挂载残留\n", pid);
            DeleteFileW(mounted_path.c_str());
        }
    }

    // 0.4 挂载点残留联接 → 清理成空目录（overlay 前端进程被强杀时残留；
    //     Dokany 挂载点是 reparse point，卷消失后目录不可访问，后面 checkout /
    //     清理都打不开）。必须在 0 步优雅退出之后：此时进程已退出（或从未活着），
    //     联接一定是死的；提前清理会误删正在挂载的活联接。
    if (!ensure_mount_point_dir(repo, err))
        return -1;

    // 0.5 挂载残留清理 + 挂载点实体收集（M2-2）：进程被杀/异常退出后
    //    junction + ProjFS placeholder + 根 tag 残留（checkout 写文件会
    //    EINVAL）；水合实体文件（用户修改/新文件）移 cow——checkout --force
    //    重建后由 apply_cow 拷回，**不丢挂载期间的修改**。
    if (cleanup_mount_residue(repo, data_root, err, stop_git_options().environment) != 0)
        return -1;

    // 1. 清 skip-worktree（必须：否则 checkout 跳过写入，工作树重建不完整）
    {
        std::string serr;
        if (SkipWorktreeManager(git_op_dir(repo, data_root)).clear_all(&serr) != 0) {
            if (err) *err = "清 skip-worktree 失败: " + serr;
            return -1;
        }
    }

    // 2. checkout 重建受管文件到挂载点（--git-dir 指向真实 .git，工作树 = repo）
    {
        GitCli cli(repo, stop_git_options());
        auto r = cli.run({L"--git-dir", repo_git_dir(repo, data_root), L"checkout",
                          L"--force", L"HEAD"});
        if (r.exit_code != 0) {
            if (err) *err = "checkout 重建失败: " + r.err;
            return -1;
        }
    }

    // 3. COW与删除登记全部应用后才进入原收尾；失败保留材料并直接回传。
    return materialize_restore_files(data_root, repo, [&]() -> int {
        // 3.5 修正 update 实体化子模块的 .git 指针（数据根布局 → 传统布局，
        // 必须在 .git 移回前——此时数据根 .git 仍可读，§8.7 实测发现）
        fix_submodule_gitdirs(git_op_dir(repo, data_root), repo);

        // 4. 清守卫 hook（.git 即将移回，不留残余）→ .git 移回 → 数据根进回收站
        remove_precommand_hook(repo_git_dir(repo, data_root));
        update_fsmonitor_config(repo_git_dir(repo, data_root), false);
        remove_repair_script(data_root);
        // W-in-.git：.git 从未离开仓库 → 无需移回
        if (!layout_is_w(repo, data_root) &&
            !MoveFileW((data_root + L"\\.git").c_str(),
                       (repo + L"\\.git").c_str())) {
            if (err) *err = "移动 .git 回仓库失败";
            return -1;
        }
        // M4-4 LFS：restore 末尾物化已 fetch 的 LFS blob 到工作树（仅 LFS
        // 仓库 + .git/lfs/objects/ 有对象时）。lfs_checkout 不下载、只写。
        // 在 .git 移回 + 数据根未删前——LFS 对象路径 = repo/.git/lfs/objects/。
        // 失败非阻塞（warn）：用户首次跑 lfs pull 也能补。
        {
            std::wstring lfs_objects = repo + L"\\.git\\lfs\\objects";
            if (GetFileAttributesW(lfs_objects.c_str()) != INVALID_FILE_ATTRIBUTES) {
                std::string lfs_err;
                if (lfs_checkout(repo, &lfs_err) != 0) {
                    fprintf(stderr, "[fastgit] 警告：LFS checkout 物化失败（不阻塞"
                            " restore，可手动 git lfs checkout 修复）: %s\n",
                            lfs_err.c_str());
                }
            }
        }
        {
            if (centralized) {
                if (!update_z_exclude(repo + L"\\.git", false)) {
                    if (err) *err = "清理 Z 专用 exclude 条目失败；数据根保留";
                    return -1;
                }
                const std::wstring pointer = repo + L"\\.fastgit";
                if (GetFileAttributesW(pointer.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    std::wstring owned_root;
                    if (!read_pointer_target(pointer, &owned_root) ||
                        !equal_control_path(owned_root, data_root) || !DeleteFileW(pointer.c_str())) {
                        if (err) *err = "清理 Z 指针失败或指针已改写；数据根保留";
                        return -1;
                    }
                }
            }
            // 回收站删除（AGENTS.md：删除到回收站优先）
            SHFILEOPSTRUCTW fo = {};
            fo.wFunc = FO_DELETE;
            std::wstring from = data_root;   // 双 NUL 结尾
            from.push_back(L'\0');
            fo.pFrom = from.c_str();
            fo.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT;
            const int rc = SHFileOperationW(&fo);
            if (centralized && (rc || fo.fAnyOperationsAborted)) {
                if (err) *err = "Z 数据根回收失败，传统仓库已恢复；请检查数据根: " + wide_to_utf8(data_root);
                return -1;
            }
        }
        // 数据根已销毁 → 位置指针文件一并清理（X 布局下该路径是目录，函数内自判）
        if (!centralized) remove_data_root_pointer(repo);
        return 0;
    }, nullptr, err);
}

int fastgit_restore(const std::wstring &target, std::string *err,
                    const std::wstring &cli_data_dir) {
    // M4-0 改名：stop → restore（"恢复传统 git 仓库"——明确销毁数据根）。
    // 真正的实现仍在 fastgit_stop（保持代码单点）；此处仅加 deprecated 提示。
    fprintf(stderr,
        "[fastgit] 提示: 'restore' = 恢复传统 git 仓库（销毁数据根）；"
        "如需仅停止挂载保留数据根，用 'unmount'。\n");
    return fastgit_stop(target, err, cli_data_dir);
}

int fastgit_unmount(const std::wstring &repo, std::string *err,
                    const std::wstring &cli_data_dir) {
    if (err) err->clear();

    // 推导数据根 + 校验状态（仅挂载态有效；已 Enabled 时返回 0 幂等）
    std::wstring data_root;
    if (!resolve_existing_data_root(repo, cli_data_dir, &data_root, err, true))
        return -1;
    if (GetFileAttributesW(data_root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "未找到 fastgit 数据根（unmount 前需 convert）";
        return -1;
    }

    // 检查挂载中
    {
        std::string marker_detail;
        if (check_controlled_host_marker(data_root, nullptr, &marker_detail)) {
            if (err) *err = marker_detail;
            return -1;
        }
    }
    std::wstring mounted_path = data_root + L"\\meta\\" + kMountedFile;
    if (GetFileAttributesW(mounted_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        // Z 无标记也可能有丢失的物理指针 / 目录，必须核对并补回。
        if (layout_is_z(data_root) && cleanup_mount_residue(repo, data_root, err) != 0) return -1;
        fprintf(stdout, "[fastgit] unmount：未挂载（幂等）\n");
        return 0;
    }

    // 复用 fastgit_stop 内的优雅退出逻辑（0~0.5 步）：写 unmount.request
    // 等挂载进程退出，最长 30s。
    // 判"进程还活着"用 mount_process_alive（不是 OpenProcess）——进程被 kill
    // 后对象可能未释放，OpenProcess 仍成功 → 会白等 30s 再失败（FG-W4 D5）。
    DWORD pid = mounted_pid(mounted_path);
    if (pid && mount_process_alive(pid)) {
        std::wstring request_path = data_root + L"\\meta\\" + kUnmountRequest;
        HANDLE h = CreateFileW(request_path.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (!wait_unmount_exit(mounted_path, pid, 30000)) {
            if (err) *err = "挂载进程未在 30s 内退出（可 kill 后重试 unmount）";
            return -1;
        }
    } else {
        // pid 不存在（挂载进程被 kill）→ 清残留标记
        fprintf(stderr, "[fastgit] 挂载进程 pid=%lu 已不存在（kill 残留），"
                "清理挂载残留\n", pid);
        DeleteFileW(mounted_path.c_str());
    }

    // 挂载残留清理（junction + placeholder）——mount.cpp 的 cleanup_mount_residue
    if (cleanup_mount_residue(repo, data_root, err) != 0)
        return -1;

    fprintf(stdout, "[fastgit] unmount 完成——数据根保留，可重新 mount\n");
    return 0;
}

int fastgit_status(const std::wstring &repo, std::string *err,
                   const std::wstring &cli_data_dir) {
    // M4-0：等价 fastgit_repair 的只读模式 + 打印状态。CLI 层 "status" 命令
    // 比 "repair" 更直白。
    FastgitState st;
    if (fastgit_repair(repo, &st, err, cli_data_dir) != 0)
        return -1;
    const char *name = st == FastgitState::NormalRepo ? "NormalRepo"
                     : st == FastgitState::Mounted ? "Mounted"
                     : st == FastgitState::Enabled ? "Enabled"
                     : "Partial";
    fprintf(stdout, "%s: %s\n", wide_to_utf8(repo).c_str(), name);
    if (err && !err->empty())
        fprintf(stdout, "  %s\n", err->c_str());
    return 0;
}

int fastgit_repair(const std::wstring &repo, FastgitState *state, std::string *err,
                   const std::wstring &cli_data_dir) {
    if (err) err->clear();
    std::wstring data_root;
    if (!resolve_existing_data_root(repo, cli_data_dir, &data_root, err))
        return -1;
    // 数据根目录不存在 → 传统仓库（或从未转换）
    if (GetFileAttributesW(data_root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        *state = FastgitState::NormalRepo;
        return 0;
    }
    // 数据根存在：meta/.git 任一缺失 → Partial（布局损坏）；齐全 → Enabled
    // （不能先用 is_data_root 整体判定——它要求 .git 存在，会掩盖 Partial）
    if (GetFileAttributesW((data_root + L"\\meta").c_str()) ==
        INVALID_FILE_ATTRIBUTES) {
        *state = FastgitState::Partial;
        if (err) *err = "数据根 meta 缺失（布局损坏，可 stop 尝试恢复）";
        return 0;
    }
    // state.json = 数据根↔挂载点的反向映射（repair.sh 静态恢复靠它定位挂载点）。
    // 缺失时布局已降级 → 判 Partial（fail-closed），否则静态恢复路径静默失效
    // （FG-W4 D9，2026-10-20 实测：原实现只判 meta 目录存在，state.json 单独
    // 缺失仍报 Enabled）。
    if (GetFileAttributesW((data_root + L"\\" + kStateFile).c_str()) ==
        INVALID_FILE_ATTRIBUTES) {
        *state = FastgitState::Partial;
        if (err) *err = "数据根 meta/state.json 缺失（布局损坏：反向映射丢失，"
                        "静态恢复脚本无法定位挂载点；可 stop 尝试恢复）";
        return 0;
    }
    // 真实 .git 必须在（W：<p>/.git；X：<data_root>/.git）
    DWORD a = GetFileAttributesW(repo_git_dir(repo, data_root).c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        *state = FastgitState::Partial;
        if (err) *err = "仓库 .git 缺失（布局损坏，可 stop 尝试恢复）";
        return 0;
    }

    // 挂载中检测（M2-3）：mounted.json 存在且 **pid 仍在运行** → Mounted
    // （布局完整但挂载进程在跑，任何写操作必须先 stop 走优雅卸载）。
    // kill 残留的 mounted.json（进程已退出）不挡——判活看 GetExitCodeProcess
    // 是否 STILL_ACTIVE，不能只看 OpenProcess（对象未释放时它仍成功，
    // 会误报 Mounted 并让 unmount 白等 30s，FG-W4 D5）。
    {
        bool alive = false;
        std::string marker_detail;
        if (check_controlled_host_marker(data_root, &alive, &marker_detail)) {
            if (alive) {
                *state = FastgitState::Mounted;
                if (err) *err = marker_detail;
                return 0;
            }
            if (err) *err = marker_detail;
        }
    }
    std::wstring mounted_path = data_root + L"\\meta\\" + kMountedFile;
    if (GetFileAttributesW(mounted_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        DWORD pid = mounted_pid(mounted_path);
        if (pid && mount_process_alive(pid)) {
            *state = FastgitState::Mounted;
            if (err) *err = "挂载中（pid " + std::to_string(pid) +
                            "），先 stop 再操作";
            return 0;
        }
        if (pid) {
            // 进程已退出但标记还在（崩溃残留）→ 状态按 Enabled 走（可操作），
            // 同时提示残留待 unmount 清理
            if (err) *err = "挂载进程已退出（pid " + std::to_string(pid) +
                            "，崩溃残留），执行 unmount 清理后再操作";
        }
    }

    // 深度校验（M2-3）：HEAD 可解析才判 Enabled——布局目录齐全但 HEAD/
    // refs 损坏（手动改动、磁盘坏块）时 checkout 重建会失败，提前判损坏
    {
        auto store = GitObjectStore::open(git_op_dir(repo, data_root));
        std::string head;
        if (!store || store->resolve_head(&head) != 0) {
            *state = FastgitState::Partial;
            if (err) *err = "HEAD 不可解析（仓库内容损坏，可 stop 尝试恢复）";
            return 0;
        }
    }
    *state = FastgitState::Enabled;
    return 0;
}

int fastgit_reap_trash(const std::wstring &trash_dir, std::string *err) {
    if (err) err->clear();
    std::wstring td = trim_trailing_slashes(trash_dir);
    if (!is_safe_abs_drive_path(td)) {
        if (err) *err = "拒绝清理非法 trash 路径";
        return -1;
    }
    size_t sl = td.find_last_of(L"\\/");
    std::wstring base = (sl == std::wstring::npos) ? td : td.substr(sl + 1);
    if (wcsncmp(base.c_str(), L"fastgit-trash-", 14) != 0) {
        if (err) *err = "trash 目录名必须以 fastgit-trash- 开头";
        return -1;
    }
    DWORD attr = GetFileAttributesW(td.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "trash 目录不存在";
        return -1;
    }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (err) *err = "trash 路径不是普通目录或为重解析点";
        return -1;
    }
    std::wstring marker = td + L"\\.fastgit-trash-marker";
    DWORD mattr = GetFileAttributesW(marker.c_str());
    if (mattr == INVALID_FILE_ATTRIBUTES || (mattr & FILE_ATTRIBUTE_DIRECTORY) ||
        (mattr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (err) *err = "缺少有效 .fastgit-trash-marker";
        return -1;
    }
    HANDLE hm = CreateFileW(marker.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                            nullptr);
    if (hm == INVALID_HANDLE_VALUE) {
        if (err) *err = "打开 .fastgit-trash-marker 失败";
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION bfi{};
    char buf[64]{};
    DWORD rd = 0;
    bool info_ok = GetFileInformationByHandle(hm, &bfi) != FALSE;
    bool read_ok = ReadFile(hm, buf, sizeof(buf), &rd, nullptr) != FALSE;
    CloseHandle(hm);
    static const char kExpectedMarker[] = "FASTGIT_SAFE_TRASH_V1\n";
    const DWORD kExpectedLen = sizeof(kExpectedMarker) - 1;
    if (!info_ok || (bfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !read_ok || rd != kExpectedLen ||
        memcmp(buf, kExpectedMarker, kExpectedLen) != 0) {
        if (err) *err = ".fastgit-trash-marker 内容校验失败";
        return -1;
    }

    std::vector<std::wstring> subdirs;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW((td + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0 ||
                _wcsicmp(fd.cFileName, L".fastgit-trash-marker") == 0)
                continue;
            std::wstring full = td + L"\\" + fd.cFileName;
            if (!is_safe_child_under_root(td, full)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    safe_remove_dir(full);
                else
                    subdirs.push_back(std::move(full));
            } else {
                safe_delete_file(full, fd.dwFileAttributes);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!subdirs.empty()) {
        int removed = 0;
        if (!delete_clean_subtrees_parallel(td, subdirs, &removed)) {
            if (err) *err = "并行清理 trash 子树失败";
            return -1;
        }
    }
    safe_delete_file(marker, mattr);
    safe_remove_dir(td);
    return 0;
}

// ==================================================================
// FG-N5.2：秒级 COW Agent 沙盒生命周期实现
// ==================================================================
namespace {

const wchar_t kSandboxJsonFile[] = L"meta\\sandbox.json";

bool is_valid_snapshot_name(const std::wstring &w) {
    if (w.empty() || w.size() > 64) return false;
    if (w == L"." || w == L".." || _wcsicmp(w.c_str(), L"base") == 0) return false;
    if (w.front() == L'.' || w.front() == L'-') return false;
    if (w.find(L"..") != std::wstring::npos) return false;
    for (wchar_t c : w) {
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-';
        if (!ok) return false;
    }
    return true;
}

bool is_valid_branch_name(const std::string &b) {
    if (b.empty() || b.size() > 128 || b == "HEAD") return false;
    if (b.front() == '/' || b.back() == '/' || b.front() == '.' || b.back() == '.') return false;
    if (b.find("..") != std::string::npos || b.find("//") != std::string::npos ||
        b.find("@{") != std::string::npos) return false;
    if (b.size() >= 5 && b.compare(b.size() - 5, 5, ".lock") == 0) return false;
    for (unsigned char c : b) {
        if (c <= 0x20 || c == 0x7f || c == '~' || c == '^' || c == ':' ||
            c == '?' || c == '*' || c == '[' || c == '\\')
            return false;
    }
    return true;
}

bool has_reparse_point(const std::wstring &path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool dir_is_empty(const std::wstring &dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool empty = true;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
            empty = false;
            break;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return empty;
}

std::wstring sb_to_forward_slash_w(std::wstring p) {
    for (wchar_t &c : p) if (c == L'\\') c = L'/';
    return p;
}

bool read_flat_json(const std::wstring &path, std::map<std::wstring, std::wstring> *fields) {
    bool complete = false;
    const std::wstring text = read_text_file(path, &complete);
    if (!complete) return false;
    size_t pos = 0;
    auto skip_space = [&]() {
        while (pos < text.size() &&
               (text[pos] == L' ' || text[pos] == L'\t' ||
                text[pos] == L'\r' || text[pos] == L'\n')) ++pos;
    };
    auto take = [&](wchar_t c) {
        skip_space();
        if (pos == text.size() || text[pos] != c) return false;
        ++pos;
        return true;
    };
    if (!take(L'{')) return false;
    fields->clear();
    do {
        skip_space();
        if (take(L'}')) {
            skip_space();
            return pos == text.size();
        }
        std::wstring key, value;
        if (!read_state_string(text, &pos, &key) || !take(L':')) return false;
        skip_space();
        if (pos < text.size() && text[pos] == L'"') {
            if (!read_state_string(text, &pos, &value)) return false;
        } else {
            size_t start = pos;
            while (pos < text.size() && text[pos] != L',' && text[pos] != L'}' &&
                   text[pos] != L' ' && text[pos] != L'\t' &&
                   text[pos] != L'\r' && text[pos] != L'\n') {
                ++pos;
            }
            if (pos == start) return false;
            value = text.substr(start, pos - start);
        }
        if (!fields->emplace(key, value).second) return false;
        skip_space();
        if (take(L'}')) {
            skip_space();
            return pos == text.size();
        }
    } while (take(L','));
    return false;
}

bool write_sandbox_json(const std::wstring &data_root, const SandboxInfo &info,
                        const std::wstring &parent_sandbox = L"") {
    const unsigned long long now_s = static_cast<unsigned long long>(_time64(nullptr));
    std::string json =
        "{\n"
        "  \"version\": 1,\n"
        "  \"kind\": \"fastgit-sandbox\",\n"
        "  \"sandbox_path\": \"" + json_path(info.sandbox_path) + "\",\n"
        "  \"data_root\": \"" + json_path(info.data_root) + "\",\n"
        "  \"base_git_dir\": \"" + json_path(info.base_git_dir) + "\",\n"
        "  \"base_commit\": \"" + json_escape(info.base_commit) + "\",\n"
        "  \"branch\": \"" + json_escape(info.branch) + "\",\n";
    if (!parent_sandbox.empty())
        json += "  \"parent_sandbox\": \"" + json_path(parent_sandbox) + "\",\n";
    json += "  \"created_at\": " + std::to_string(now_s) + "\n}\n";
    ensure_dir(data_root + L"\\meta");
    return write_control_bytes(data_root + L"\\" + kSandboxJsonFile, json);
}

bool read_sandbox_meta(const std::wstring &data_root, SandboxInfo *info) {
    std::map<std::wstring, std::wstring> f;
    if (!read_flat_json(data_root + L"\\" + kSandboxJsonFile, &f)) return false;
    if (f[L"version"] != L"1" || f[L"kind"] != L"fastgit-sandbox") return false;
    std::wstring sp, dr, bg;
    if (!control_absolute_path(f[L"sandbox_path"], &sp) ||
        !control_absolute_path(f[L"data_root"], &dr) ||
        !control_absolute_path(f[L"base_git_dir"], &bg))
        return false;
    if (!equal_control_path(dr, data_root)) return false;
    info->sandbox_path = sp;
    info->data_root = dr;
    info->base_git_dir = bg;
    info->base_commit = wide_to_utf8(f[L"base_commit"]);
    info->branch = wide_to_utf8(f[L"branch"]);
    return !info->base_commit.empty();
}

bool resolve_base_git_dir(const std::wstring &base_repo, std::wstring *base_git_dir_out,
                          std::string *err) {
    std::wstring base_abs;
    if (!control_absolute_path(base_repo, &base_abs)) {
        if (err) *err = "无效的 base 仓库路径";
        return false;
    }
    DWORD a = GetFileAttributesW(base_abs.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
        (a & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (err) *err = "base 仓库路径不存在、非目录或为重解析点: " + wide_to_utf8(base_abs);
        return false;
    }
    auto has_git_layout = [](const std::wstring &dir) -> bool {
        DWORD da = GetFileAttributesW(dir.c_str());
        if (da == INVALID_FILE_ATTRIBUTES || !(da & FILE_ATTRIBUTE_DIRECTORY) ||
            (da & FILE_ATTRIBUTE_REPARSE_POINT))
            return false;
        if (GetFileAttributesW((dir + L"\\HEAD").c_str()) == INVALID_FILE_ATTRIBUTES)
            return false;
        DWORD oa = GetFileAttributesW((dir + L"\\objects").c_str());
        return oa != INVALID_FILE_ATTRIBUTES && (oa & FILE_ATTRIBUTE_DIRECTORY) &&
               !(oa & FILE_ATTRIBUTE_REPARSE_POINT);
    };

    std::wstring cand_dot_git = base_abs + L"\\.git";
    if (has_git_layout(cand_dot_git)) {
        *base_git_dir_out = cand_dot_git;
        return true;
    }
    if (has_git_layout(base_abs)) {
        *base_git_dir_out = base_abs;
        return true;
    }
    // 检查 FastGit X/Z 托管 base（<base>.fastgit / <base>/.fastgit）
    std::wstring fg_root;
    std::string ignore_err;
    if (resolve_existing_data_root(base_abs, L"", &fg_root, &ignore_err, true)) {
        std::wstring g = repo_git_dir(base_abs, fg_root);
        if (has_git_layout(g)) {
            *base_git_dir_out = g;
            return true;
        }
    }
    if (err) *err = "未能识别有效的 base git 对象库（需传统仓库 / bare / FastGit 仓库）: " +
                    wide_to_utf8(base_abs);
    return false;
}

std::wstring sandbox_data_root_for_create(const std::wstring &sandbox_abs,
                                          const std::wstring &cli_data_dir) {
    if (!cli_data_dir.empty()) {
        std::wstring abs;
        return control_absolute_path(cli_data_dir, &abs) ? abs : L"";
    }
    wchar_t env_buf[1024]{};
    DWORD n = GetEnvironmentVariableW(L"FASTGIT_DATA_DIR", env_buf, 1024);
    if (n > 0 && n < 1024) {
        std::wstring root;
        const std::wstring id = z_repo_id(sandbox_abs);
        if (!id.empty() && control_absolute_path(env_buf, &root))
            return root + L"\\" + id;
    }
    return z_default_root(sandbox_abs);
}

bool is_hex40_str(const std::string &s) {
    if (s.size() != 40) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

std::string to_lower_ascii_str(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    }
    return s;
}

bool peel_to_commit_sha(GitObjectStore &store, std::string sha,
                        std::string *commit_out, std::string *err) {
    sha = to_lower_ascii_str(sha);
    for (int depth = 0; depth < 8; ++depth) {
        GitObjectType type = GitObjectType::Unknown;
        uint64_t sz = 0;
        if (store.stat_object(sha, &type, &sz) != 0) {
            if (err) *err = "引用指向的对象不存在或无法读取: " + sha;
            return false;
        }
        if (type == GitObjectType::Commit) {
            *commit_out = sha;
            return true;
        }
        if (type == GitObjectType::Tag) {
            std::vector<uint8_t> raw;
            if (store.read_object(sha, &type, &raw) != 0) break;
            std::string body(reinterpret_cast<const char *>(raw.data()), raw.size());
            if (body.compare(0, 7, "object ") == 0) {
                size_t eol = body.find('\n');
                std::string target = body.substr(7, (eol == std::string::npos ? body.size() : eol) - 7);
                while (!target.empty() && target.back() == '\r') target.pop_back();
                if (is_hex40_str(target)) {
                    sha = to_lower_ascii_str(target);
                    continue;
                }
            }
        }
        break;
    }
    if (err) *err = "目标引用不是 commit 对象: " + sha;
    return false;
}

bool lookup_packed_ref(const std::wstring &git_dir, const std::string &full_ref,
                       std::string *sha_out) {
    std::string packed;
    if (!read_control_bytes(git_dir + L"\\packed-refs", &packed) || packed.empty())
        return false;
    size_t pos = 0;
    bool matched = false;
    while (pos < packed.size()) {
        size_t eol = packed.find('\n', pos);
        if (eol == std::string::npos) eol = packed.size();
        std::string line = packed.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (line[0] == '^') {
            if (matched && line.size() >= 41 && is_hex40_str(line.substr(1, 40))) {
                *sha_out = to_lower_ascii_str(line.substr(1, 40));
                return true;
            }
            matched = false;
            continue;
        }
        if (matched) return true;
        size_t sp = line.find(' ');
        if (sp == 40 && is_hex40_str(line.substr(0, 40))) {
            std::string ref = line.substr(41);
            if (ref == full_ref) {
                *sha_out = to_lower_ascii_str(line.substr(0, 40));
                matched = true;
            }
        }
    }
    return matched;
}

bool resolve_ref_to_commit(GitObjectStore &store, const std::wstring &git_dir,
                           const std::wstring &ref_w, std::string *commit_out,
                           std::string *branch_out, std::string *err) {
    if (branch_out) branch_out->clear();
    auto trim_ascii = [](std::string s) {
        while (!s.empty() && (s.back() == '\r' || s.back() == '\n' ||
                              s.back() == ' ' || s.back() == '\t')) s.pop_back();
        return s;
    };
    std::string ref = trim_ascii(wide_to_utf8(ref_w));
    if (ref.empty() || ref == "HEAD") {
        std::string head_bytes;
        if (read_control_bytes(git_dir + L"\\HEAD", &head_bytes)) {
            head_bytes = trim_ascii(head_bytes);
            static const std::string kSym = "ref: refs/heads/";
            if (head_bytes.compare(0, kSym.size(), kSym) == 0 && branch_out)
                *branch_out = head_bytes.substr(kSym.size());
        }
        std::string resolved;
        if (store.resolve_head(&resolved) == 0 &&
            peel_to_commit_sha(store, resolved, commit_out, err))
            return true;
        if (err && err->empty()) *err = "无法解析 base HEAD";
        return false;
    }

    if (is_hex40_str(ref))
        return peel_to_commit_sha(store, ref, commit_out, err);

    std::vector<std::string> candidates;
    if (ref.compare(0, 5, "refs/") == 0) {
        candidates.push_back(ref);
        if (ref.compare(0, 11, "refs/heads/") == 0 && branch_out)
            *branch_out = ref.substr(11);
    } else {
        candidates.push_back("refs/heads/" + ref);
        candidates.push_back("refs/tags/" + ref);
        candidates.push_back("refs/remotes/" + ref);
    }
    for (const auto &c : candidates) {
        std::wstring rel = utf8_to_wide(c);
        for (wchar_t &ch : rel) if (ch == L'/') ch = L'\\';
        std::string val;
        if (read_control_bytes(git_dir + L"\\" + rel, &val) && !val.empty()) {
            val = trim_ascii(val);
            if (is_hex40_str(val)) {
                if (branch_out && c.compare(0, 11, "refs/heads/") == 0)
                    *branch_out = c.substr(11);
                return peel_to_commit_sha(store, val, commit_out, err);
            }
        }
        if (lookup_packed_ref(git_dir, c, &val)) {
            if (branch_out && c.compare(0, 11, "refs/heads/") == 0)
                *branch_out = c.substr(11);
            return peel_to_commit_sha(store, val, commit_out, err);
        }
    }

    // 兜底：短 SHA / HEAD~1 等表达式走只读 git rev-parse
    GitCli cli(git_dir, stop_git_options());
    auto r = cli.run({L"--git-dir", git_dir, L"rev-parse", L"--verify",
                      ref_w + L"^{commit}"});
    if (r.exit_code == 0) {
        std::string sha = trim_ascii(r.out);
        if (is_hex40_str(sha)) {
            *commit_out = to_lower_ascii_str(sha);
            return true;
        }
    }
    if (err) *err = "无法解析引用到 commit: " + ref;
    return false;
}

bool collect_tree_entries_native(GitObjectStore &store, const std::string &commit_hex,
                                 std::vector<NativeTreeIndexEntry> *out,
                                 std::string *err) {
    out->clear();
    std::string root_tree;
    if (store.commit_tree(commit_hex, &root_tree) != 0) {
        if (err) *err = "读取 commit root tree 失败: " + commit_hex;
        return false;
    }
    auto walk = [&](auto &self, const std::string &prefix, const std::string &tree_sha) -> bool {
        std::shared_ptr<const std::vector<GitTreeEntry>> entries;
        if (store.read_tree_shared(tree_sha, &entries) != 0 || !entries) {
            if (err) *err = "读取 tree 对象失败: " + tree_sha;
            return false;
        }
        for (const auto &e : *entries) {
            const std::string full = prefix + e.name;
            if (e.is_dir()) {
                if (!self(self, full + "/", e.sha_hex)) return false;
                continue;
            }
            const char *mstr = "100644";
            if (e.mode == 0100755) mstr = "100755";
            else if (e.mode == 0120000) mstr = "120000";
            else if (e.mode == 0160000) mstr = "160000";
            out->push_back({full, mstr, e.sha_hex, true});
        }
        return true;
    };
    return walk(walk, "", root_tree);
}

bool copy_dir_recursive_safe(const std::wstring &src, const std::wstring &dst,
                             std::string *err,
                             const std::wstring &skip_rel_upper = L"") {
    DWORD sa = GetFileAttributesW(src.c_str());
    if (sa == INVALID_FILE_ATTRIBUTES) return true;
    if (!(sa & FILE_ATTRIBUTE_DIRECTORY) || (sa & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (err) *err = "拒绝复制非普通目录或重解析点: " + wide_to_utf8(src);
        return false;
    }
    ensure_dir(dst);
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((src + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool ok = true;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (!skip_rel_upper.empty() && _wcsicmp(fd.cFileName, skip_rel_upper.c_str()) == 0)
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (err) *err = "拒绝复制重解析点: " + wide_to_utf8(src + L"\\" + fd.cFileName);
            ok = false;
            break;
        }
        const std::wstring s_child = src + L"\\" + fd.cFileName;
        const std::wstring d_child = dst + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            std::wstring next_skip;
            if (_wcsicmp(fd.cFileName, L"info") == 0 && skip_rel_upper == L"INFO\\ALTERNATES")
                next_skip = L"ALTERNATES";
            if (!copy_dir_recursive_safe(s_child, d_child, err, next_skip)) {
                ok = false;
                break;
            }
        } else {
            if (!CopyFileW(s_child.c_str(), d_child.c_str(), FALSE)) {
                if (err) *err = "复制文件失败: " + wide_to_utf8(s_child);
                ok = false;
                break;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

bool clear_dir_contents_safe(const std::wstring &dir, std::string *err) {
    if (!is_safe_abs_drive_path(dir)) {
        if (err) *err = "拒绝清理非法目录路径";
        return false;
    }
    DWORD a = GetFileAttributesW(dir.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return true;
    if (!(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (err) *err = "拒绝清理重解析点或非目录: " + wide_to_utf8(dir);
        return false;
    }
    int removed = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            std::wstring full = dir + L"\\" + fd.cFileName;
            if (!is_safe_child_under_root(dir, full)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                FindClose(h);
                if (err) *err = "目录包含重解析点，拒绝清理: " + wide_to_utf8(full);
                return false;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                delete_subtree_safe(full, &removed);
            } else {
                safe_delete_file(full, fd.dwFileAttributes);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return dir_is_empty(dir);
}

void remove_created_tree_safe(const std::wstring &root) {
    if (!is_safe_abs_drive_path(root)) return;
    DWORD a = GetFileAttributesW(root.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
        (a & FILE_ATTRIBUTE_REPARSE_POINT))
        return;
    std::string ignore;
    clear_dir_contents_safe(root, &ignore);
    safe_remove_dir(root);
}

bool is_sandbox_mounted_now(const std::wstring &data_root, bool *stale_residue_out,
                            std::string *detail_out) {
    if (stale_residue_out) *stale_residue_out = false;
    bool alive = false;
    std::string mdetail;
    if (check_controlled_host_marker(data_root, &alive, &mdetail)) {
        if (alive) {
            if (detail_out) *detail_out = mdetail;
            return true;
        }
        if (stale_residue_out) *stale_residue_out = true;
        if (detail_out) *detail_out = mdetail;
    }
    const std::wstring mp = data_root + L"\\meta\\" + kMountedFile;
    if (GetFileAttributesW(mp.c_str()) != INVALID_FILE_ATTRIBUTES) {
        DWORD pid = mounted_pid(mp);
        if (pid && mount_process_alive(pid)) {
            if (detail_out) *detail_out = "沙盒挂载中（pid=" + std::to_string(pid) + "），请先 unmount";
            return true;
        }
        if (stale_residue_out) *stale_residue_out = true;
        if (detail_out) *detail_out = "检测到旧挂载进程崩溃残留（mounted.json），请先 unmount 或使用 --force";
    }
    return false;
}

std::vector<std::string> list_sandbox_snapshots(const std::wstring &data_root) {
    std::vector<std::string> names;
    const std::wstring snap_root = data_root + L"\\meta\\snapshots";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((snap_root + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return names;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            const std::wstring sdir = snap_root + L"\\" + fd.cFileName;
            if (GetFileAttributesW((sdir + L"\\snap.json").c_str()) != INVALID_FILE_ATTRIBUTES)
                names.push_back(wide_to_utf8(fd.cFileName));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(names.begin(), names.end());
    return names;
}

bool fill_sandbox_info(const std::wstring &data_root, SandboxInfo *out) {
    SandboxInfo info;
    if (!read_sandbox_meta(data_root, &info)) return false;
    bool stale = false;
    std::string ignore;
    info.mounted = is_sandbox_mounted_now(data_root, &stale, &ignore);
    info.snapshots = list_sandbox_snapshots(data_root);
    auto store = GitObjectStore::open(data_root + L"\\.git");
    if (store) {
        std::string head;
        if (store->resolve_head(&head) == 0) info.head_commit = head;
    }
    if (out) *out = std::move(info);
    return true;
}

bool install_sandbox_git_layout(const std::wstring &sandbox_abs,
                                const std::wstring &data_root,
                                const std::wstring &base_git_dir,
                                const std::string &commit_hex,
                                const std::string &branch_name,
                                const std::vector<NativeTreeIndexEntry> &entries,
                                std::string *err) {
    const std::wstring git_dir = data_root + L"\\.git";
    ensure_dir(data_root + L"\\meta");
    ensure_dir(data_root + L"\\cow");
    ensure_dir(git_dir + L"\\objects\\info");
    ensure_dir(git_dir + L"\\objects\\pack");
    ensure_dir(git_dir + L"\\refs\\heads");
    ensure_dir(git_dir + L"\\refs\\tags");
    ensure_dir(git_dir + L"\\info");
    ensure_dir(git_dir + L"\\hooks");

    const std::string alt_line =
        wide_to_utf8(sb_to_forward_slash_w(base_git_dir + L"\\objects")) + "\n";
    if (!write_control_bytes(git_dir + L"\\objects\\info\\alternates", alt_line)) {
        if (err) *err = "写入沙盒 objects/info/alternates 失败";
        return false;
    }
    const std::string cfg =
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = false\n"
        "\tbare = false\n"
        "\tignorecase = true\n";
    if (!write_control_bytes(git_dir + L"\\config", cfg)) {
        if (err) *err = "写入沙盒 .git/config 失败";
        return false;
    }
    if (!branch_name.empty()) {
        std::wstring ref_rel = utf8_to_wide(branch_name);
        for (wchar_t &c : ref_rel) if (c == L'/') c = L'\\';
        const size_t sl = ref_rel.find_last_of(L'\\');
        if (sl != std::wstring::npos)
            ensure_dir(git_dir + L"\\refs\\heads\\" + ref_rel.substr(0, sl));
        if (!write_control_bytes(git_dir + L"\\refs\\heads\\" + ref_rel, commit_hex + "\n") ||
            !write_control_bytes(git_dir + L"\\HEAD", "ref: refs/heads/" + branch_name + "\n")) {
            if (err) *err = "写入沙盒 HEAD / 分支引用失败";
            return false;
        }
    } else {
        if (!write_control_bytes(git_dir + L"\\HEAD", commit_hex + "\n")) {
            if (err) *err = "写入沙盒 detached HEAD 失败";
            return false;
        }
    }
    if (!update_z_exclude(git_dir, true)) {
        if (err) *err = "写入沙盒 info/exclude 失败";
        return false;
    }
    bool fsm_installed = false;
    if (fsmonitor_enabled_env())
        update_fsmonitor_config(git_dir, true, &fsm_installed);

    const MutationGitResult idx_res =
        write_skip_index_from_tree_native(git_dir, sandbox_abs, entries, fsm_installed);
    if (!idx_res.success()) {
        if (err) *err = "生成沙盒 CE_SKIP_WORKTREE index 失败: " + idx_res.detail;
        return false;
    }
    if (!write_state(data_root, sandbox_abs, LayoutPolicy::Centralized)) {
        if (err) *err = "写入沙盒 meta/state.json 失败";
        return false;
    }
    if (!install_precommand_hook(git_dir, data_root_rel(sandbox_abs, data_root), sandbox_abs)) {
        if (err) *err = "安装沙盒 pre-command 守卫失败";
        return false;
    }
    install_repair_script(data_root, sandbox_abs, LayoutPolicy::Centralized);
    return true;
}

} // namespace

int fastgit_sandbox_create(const std::wstring &sandbox_path, const std::wstring &base_repo,
                           const SandboxCreateOptions &opts, SandboxInfo *out, std::string *err) {
    if (err) err->clear();
    if (out) *out = {};
    std::wstring sandbox_abs;
    if (!control_absolute_path(sandbox_path, &sandbox_abs) || !is_safe_abs_drive_path(sandbox_abs)) {
        if (err) *err = "无效的沙盒目标路径";
        return -1;
    }
    if (has_reparse_point(sandbox_abs)) {
        if (err) *err = "沙盒目标路径为重解析点，拒绝操作";
        return -1;
    }
    std::wstring base_git_dir;
    if (!resolve_base_git_dir(base_repo, &base_git_dir, err))
        return -1;

    const std::wstring data_root = sandbox_data_root_for_create(sandbox_abs, opts.data_dir);
    if (data_root.empty() || !is_safe_abs_drive_path(data_root)) {
        if (err) *err = "无法解析有效的沙盒数据根目录";
        return -1;
    }
    if (contains_control_path(sandbox_abs, data_root) ||
        contains_control_path(data_root, sandbox_abs) ||
        contains_control_path(base_git_dir, data_root) ||
        contains_control_path(data_root, base_git_dir)) {
        if (err) *err = "沙盒工作目录、数据根与 base 对象库路径不能互相包含";
        return -1;
    }
    if (GetFileAttributesW(data_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "沙盒数据根已存在（拒绝覆盖）: " + wide_to_utf8(data_root);
        return -1;
    }

    bool created_sandbox_dir = false;
    const DWORD sa = GetFileAttributesW(sandbox_abs.c_str());
    if (sa != INVALID_FILE_ATTRIBUTES) {
        if (!(sa & FILE_ATTRIBUTE_DIRECTORY)) {
            if (err) *err = "沙盒目标路径已存在且不是目录";
            return -1;
        }
        if (!dir_is_empty(sandbox_abs)) {
            if (err) *err = "沙盒目标目录非空（拒绝覆盖既有文件）: " + wide_to_utf8(sandbox_abs);
            return -1;
        }
    } else {
        ensure_dir(sandbox_abs);
        DWORD na = GetFileAttributesW(sandbox_abs.c_str());
        if (na == INVALID_FILE_ATTRIBUTES || !(na & FILE_ATTRIBUTE_DIRECTORY)) {
            if (err) *err = "创建沙盒工作目录失败: " + wide_to_utf8(sandbox_abs);
            return -1;
        }
        created_sandbox_dir = true;
    }

    auto rollback = [&]() {
        DeleteFileW((sandbox_abs + L"\\.fastgit").c_str());
        remove_created_tree_safe(data_root);
        if (created_sandbox_dir) safe_remove_dir(sandbox_abs);
    };

    auto store = GitObjectStore::open(base_git_dir);
    if (!store || !store->is_loaded()) {
        if (err) *err = "无法打开 base git 对象库或 zlib 不可用";
        rollback();
        return -1;
    }

    std::string commit_hex, resolved_branch;
    const std::wstring ref_target = opts.ref.empty() ? L"HEAD" : opts.ref;
    if (!resolve_ref_to_commit(*store, base_git_dir, ref_target, &commit_hex, &resolved_branch, err)) {
        rollback();
        return -1;
    }

    std::string work_branch;
    if (!opts.branch.empty()) {
        work_branch = wide_to_utf8(opts.branch);
        if (!is_valid_branch_name(work_branch)) {
            if (err) *err = "非法的目标分支名: " + work_branch;
            rollback();
            return -1;
        }
    } else {
        work_branch = resolved_branch;
    }

    std::vector<NativeTreeIndexEntry> entries;
    if (!collect_tree_entries_native(*store, commit_hex, &entries, err)) {
        rollback();
        return -1;
    }

    if (!install_sandbox_git_layout(sandbox_abs, data_root, base_git_dir, commit_hex,
                                    work_branch, entries, err)) {
        rollback();
        return -1;
    }

    SandboxInfo info;
    info.sandbox_path = sandbox_abs;
    info.data_root = data_root;
    info.base_git_dir = base_git_dir;
    info.base_commit = commit_hex;
    info.head_commit = commit_hex;
    info.branch = work_branch;
    if (!write_sandbox_json(data_root, info)) {
        if (err) *err = "写入沙盒 meta/sandbox.json 失败";
        rollback();
        return -1;
    }
    if (!write_data_root_pointer(sandbox_abs, data_root)) {
        if (err) *err = "写入沙盒 .fastgit 指针失败";
        rollback();
        return -1;
    }
    if (out) *out = std::move(info);
    return 0;
}

int fastgit_sandbox_fork(const std::wstring &dst_sandbox_path, const std::wstring &src_sandbox_path,
                         const SandboxCreateOptions &opts, SandboxInfo *out, std::string *err) {
    if (err) err->clear();
    if (out) *out = {};
    std::wstring src_abs, dst_abs;
    if (!control_absolute_path(src_sandbox_path, &src_abs) ||
        !control_absolute_path(dst_sandbox_path, &dst_abs) ||
        !is_safe_abs_drive_path(dst_abs)) {
        if (err) *err = "无效的源或目标沙盒路径";
        return -1;
    }
    if (equal_control_path(src_abs, dst_abs) || has_reparse_point(src_abs) || has_reparse_point(dst_abs)) {
        if (err) *err = "源/目标沙盒路径冲突或为重解析点";
        return -1;
    }

    std::wstring src_root;
    if (!resolve_existing_data_root(src_abs, L"", &src_root, err))
        return -1;
    SandboxInfo src_info;
    if (!read_sandbox_meta(src_root, &src_info)) {
        if (err) *err = "源路径不是有效的 fastgit-sandbox: " + wide_to_utf8(src_abs);
        return -1;
    }
    bool stale = false;
    if (is_sandbox_mounted_now(src_root, &stale, err) || stale) {
        if (err && err->empty()) *err = "源沙盒未处于干净未挂载态，请先 unmount 再 fork";
        return -1;
    }

    const std::wstring dst_root = sandbox_data_root_for_create(dst_abs, opts.data_dir);
    if (dst_root.empty() || !is_safe_abs_drive_path(dst_root)) {
        if (err) *err = "无法解析有效的目标沙盒数据根";
        return -1;
    }
    if (equal_control_path(src_root, dst_root) ||
        contains_control_path(dst_abs, dst_root) ||
        contains_control_path(dst_root, dst_abs)) {
        if (err) *err = "目标沙盒工作目录与数据根路径冲突";
        return -1;
    }
    if (GetFileAttributesW(dst_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "目标沙盒数据根已存在（拒绝覆盖）: " + wide_to_utf8(dst_root);
        return -1;
    }

    bool created_dst_dir = false;
    const DWORD da = GetFileAttributesW(dst_abs.c_str());
    if (da != INVALID_FILE_ATTRIBUTES) {
        if (!(da & FILE_ATTRIBUTE_DIRECTORY) || !dir_is_empty(dst_abs)) {
            if (err) *err = "目标沙盒目录非空或不是目录: " + wide_to_utf8(dst_abs);
            return -1;
        }
    } else {
        ensure_dir(dst_abs);
        if (GetFileAttributesW(dst_abs.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (err) *err = "创建目标沙盒目录失败";
            return -1;
        }
        created_dst_dir = true;
    }

    auto rollback = [&]() {
        DeleteFileW((dst_abs + L"\\.fastgit").c_str());
        remove_created_tree_safe(dst_root);
        if (created_dst_dir) safe_remove_dir(dst_abs);
    };

    const std::wstring src_git = src_root + L"\\.git";
    const std::wstring dst_git = dst_root + L"\\.git";
    ensure_dir(dst_root + L"\\meta");
    ensure_dir(dst_root + L"\\cow");
    ensure_dir(dst_git + L"\\objects\\info");
    ensure_dir(dst_git + L"\\objects\\pack");
    ensure_dir(dst_git + L"\\refs\\heads");
    ensure_dir(dst_git + L"\\refs\\tags");
    ensure_dir(dst_git + L"\\info");
    ensure_dir(dst_git + L"\\hooks");

    if (!copy_dir_recursive_safe(src_root + L"\\cow", dst_root + L"\\cow", err) ||
        !copy_dir_recursive_safe(src_root + L"\\meta\\deleted", dst_root + L"\\meta\\deleted", err) ||
        !copy_dir_recursive_safe(src_git + L"\\objects", dst_git + L"\\objects", err, L"INFO\\ALTERNATES") ||
        !copy_dir_recursive_safe(src_git + L"\\refs", dst_git + L"\\refs", err)) {
        rollback();
        return -1;
    }
    const std::string alt_line =
        wide_to_utf8(sb_to_forward_slash_w(src_info.base_git_dir + L"\\objects")) + "\n";
    if (!write_control_bytes(dst_git + L"\\objects\\info\\alternates", alt_line)) {
        if (err) *err = "写入 fork alternates 失败";
        rollback();
        return -1;
    }
    for (const auto *rel : {L"HEAD", L"config", L"packed-refs"}) {
        std::string bytes;
        if (GetFileAttributesW((src_git + L"\\" + rel).c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!read_control_bytes(src_git + L"\\" + rel, &bytes) ||
                !write_control_bytes(dst_git + L"\\" + rel, bytes)) {
                if (err) *err = "复制 .git 元数据失败";
                rollback();
                return -1;
            }
        }
    }
    if (!update_z_exclude(dst_git, true)) {
        if (err) *err = "写入 fork exclude 失败";
        rollback();
        return -1;
    }

    auto store = GitObjectStore::open(dst_git);
    if (!store) {
        if (err) *err = "无法打开 fork 后的对象库";
        rollback();
        return -1;
    }
    std::string head_commit;
    if (store->resolve_head(&head_commit) != 0) {
        if (err) *err = "无法解析 fork 源沙盒的 HEAD";
        rollback();
        return -1;
    }

    std::string dst_branch = src_info.branch;
    if (!opts.branch.empty()) {
        dst_branch = wide_to_utf8(opts.branch);
        if (!is_valid_branch_name(dst_branch)) {
            if (err) *err = "非法的目标分支名: " + dst_branch;
            rollback();
            return -1;
        }
        std::wstring ref_rel = utf8_to_wide(dst_branch);
        for (wchar_t &c : ref_rel) if (c == L'/') c = L'\\';
        const size_t sl = ref_rel.find_last_of(L'\\');
        if (sl != std::wstring::npos)
            ensure_dir(dst_git + L"\\refs\\heads\\" + ref_rel.substr(0, sl));
        if (!write_control_bytes(dst_git + L"\\refs\\heads\\" + ref_rel, head_commit + "\n") ||
            !write_control_bytes(dst_git + L"\\HEAD", "ref: refs/heads/" + dst_branch + "\n")) {
            if (err) *err = "写入 fork 分支引用失败";
            rollback();
            return -1;
        }
    }

    if (GetFileAttributesW((src_git + L"\\index").c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!CopyFileW((src_git + L"\\index").c_str(), (dst_git + L"\\index").c_str(), FALSE)) {
            if (err) *err = "复制 fork .git/index 失败";
            rollback();
            return -1;
        }
    } else {
        std::vector<NativeTreeIndexEntry> entries;
        if (!collect_tree_entries_native(*store, head_commit, &entries, err)) {
            rollback();
            return -1;
        }
        MutationGitResult idx_res = write_skip_index_from_tree_native(dst_git, dst_abs, entries, false);
        if (!idx_res.success()) {
            if (err) *err = "生成 fork index 失败: " + idx_res.detail;
            rollback();
            return -1;
        }
    }

    if (!write_state(dst_root, dst_abs, LayoutPolicy::Centralized) ||
        !install_precommand_hook(dst_git, data_root_rel(dst_abs, dst_root), dst_abs)) {
        if (err) *err = "写入 fork 状态与守卫失败";
        rollback();
        return -1;
    }
    install_repair_script(dst_root, dst_abs, LayoutPolicy::Centralized);

    SandboxInfo info;
    info.sandbox_path = dst_abs;
    info.data_root = dst_root;
    info.base_git_dir = src_info.base_git_dir;
    info.base_commit = src_info.base_commit;
    info.head_commit = head_commit;
    info.branch = dst_branch;
    if (!write_sandbox_json(dst_root, info, src_abs) ||
        !write_data_root_pointer(dst_abs, dst_root)) {
        if (err) *err = "写入 fork sandbox.json 或 .fastgit 指针失败";
        rollback();
        return -1;
    }
    if (out) *out = std::move(info);
    return 0;
}

int fastgit_sandbox_snapshot(const std::wstring &sandbox_path, const std::wstring &snap_name,
                             const std::wstring &cli_data_dir, std::string *err) {
    if (err) err->clear();
    if (!is_valid_snapshot_name(snap_name)) {
        if (err) *err = "非法快照名称（仅支持 1-64 字符 [A-Za-z0-9._-]，不得为 base 或 ..）";
        return -1;
    }
    std::wstring sandbox_abs, data_root;
    if (!control_absolute_path(sandbox_path, &sandbox_abs) ||
        !resolve_existing_data_root(sandbox_abs, cli_data_dir, &data_root, err))
        return -1;
    SandboxInfo info;
    if (!read_sandbox_meta(data_root, &info)) {
        if (err) *err = "目标路径不是有效的 fastgit-sandbox: " + wide_to_utf8(sandbox_abs);
        return -1;
    }
    bool stale = false;
    if (is_sandbox_mounted_now(data_root, &stale, err) || stale) {
        if (err && err->empty()) *err = "沙盒未处于干净未挂载态，请先 unmount 再创建快照";
        return -1;
    }
    const std::wstring snap_dir = data_root + L"\\meta\\snapshots\\" + snap_name;
    if (GetFileAttributesW(snap_dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "快照已存在: " + wide_to_utf8(snap_name);
        return -1;
    }

    const std::wstring git_dir = data_root + L"\\.git";
    auto store = GitObjectStore::open(git_dir);
    std::string head_commit;
    if (!store || store->resolve_head(&head_commit) != 0) {
        if (err) *err = "解析沙盒 HEAD 失败";
        return -1;
    }

    auto rollback_snap = [&]() { remove_created_tree_safe(snap_dir); };
    ensure_dir(snap_dir);
    if (!copy_dir_recursive_safe(data_root + L"\\cow", snap_dir + L"\\cow", err) ||
        !copy_dir_recursive_safe(data_root + L"\\meta\\deleted", snap_dir + L"\\deleted", err) ||
        !copy_dir_recursive_safe(git_dir + L"\\refs", snap_dir + L"\\refs", err)) {
        rollback_snap();
        return -1;
    }
    for (const auto *rel : {L"HEAD", L"packed-refs", L"index"}) {
        const std::wstring s = git_dir + L"\\" + rel;
        if (GetFileAttributesW(s.c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!CopyFileW(s.c_str(), (snap_dir + L"\\" + rel).c_str(), FALSE)) {
                if (err) *err = "保存快照 .git 文件失败";
                rollback_snap();
                return -1;
            }
        }
    }
    const std::string sjson =
        "{\n"
        "  \"version\": 1,\n"
        "  \"name\": \"" + json_escape(wide_to_utf8(snap_name)) + "\",\n"
        "  \"head_commit\": \"" + json_escape(head_commit) + "\",\n"
        "  \"branch\": \"" + json_escape(info.branch) + "\",\n"
        "  \"created_at\": " + std::to_string(static_cast<unsigned long long>(_time64(nullptr))) + "\n"
        "}\n";
    if (!write_control_bytes(snap_dir + L"\\snap.json", sjson)) {
        if (err) *err = "写入 snap.json 失败";
        rollback_snap();
        return -1;
    }
    return 0;
}

int fastgit_sandbox_reset(const std::wstring &sandbox_path, const std::wstring &target_ref,
                          bool to_base, const std::wstring &cli_data_dir, std::string *err) {
    if (err) err->clear();
    std::wstring sandbox_abs, data_root;
    if (!control_absolute_path(sandbox_path, &sandbox_abs) ||
        !resolve_existing_data_root(sandbox_abs, cli_data_dir, &data_root, err))
        return -1;
    if (has_reparse_point(sandbox_abs)) {
        if (err) *err = "沙盒工作目录为重解析点，拒绝 reset";
        return -1;
    }
    SandboxInfo info;
    if (!read_sandbox_meta(data_root, &info)) {
        if (err) *err = "目标路径不是有效的 fastgit-sandbox: " + wide_to_utf8(sandbox_abs);
        return -1;
    }
    bool stale = false;
    if (is_sandbox_mounted_now(data_root, &stale, err) || stale) {
        if (err && err->empty()) *err = "沙盒当前处于挂载态或有崩溃残留，请先 unmount 再 reset";
        return -1;
    }
    const std::wstring git_dir = data_root + L"\\.git";

    if (!to_base) {
        if (target_ref.empty()) {
            if (err) *err = "reset 需要指定 --to <snap|ref> 或 --base";
            return -1;
        }
        const std::wstring snap_dir = data_root + L"\\meta\\snapshots\\" + target_ref;
        if (is_valid_snapshot_name(target_ref) &&
            GetFileAttributesW((snap_dir + L"\\snap.json").c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::map<std::wstring, std::wstring> sf;
            if (!read_flat_json(snap_dir + L"\\snap.json", &sf) || sf[L"head_commit"].empty()) {
                if (err) *err = "快照元数据损坏: " + wide_to_utf8(target_ref);
                return -1;
            }
            if (!clear_dir_contents_safe(data_root + L"\\cow", err) ||
                !clear_dir_contents_safe(data_root + L"\\meta\\deleted", err) ||
                !clear_dir_contents_safe(git_dir + L"\\refs", err))
                return -1;
            ensure_dir(data_root + L"\\cow");
            if (!copy_dir_recursive_safe(snap_dir + L"\\cow", data_root + L"\\cow", err) ||
                !copy_dir_recursive_safe(snap_dir + L"\\deleted", data_root + L"\\meta\\deleted", err) ||
                !copy_dir_recursive_safe(snap_dir + L"\\refs", git_dir + L"\\refs", err))
                return -1;
            for (const auto *rel : {L"HEAD", L"packed-refs", L"index"}) {
                const std::wstring src = snap_dir + L"\\" + rel;
                const std::wstring dst = git_dir + L"\\" + rel;
                if (GetFileAttributesW(src.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
                        if (err) *err = "恢复快照 .git 状态失败";
                        return -1;
                    }
                } else if (wcscmp(rel, L"packed-refs") == 0) {
                    DeleteFileW(dst.c_str());
                }
            }
            return 0;
        }
    }

    auto store = GitObjectStore::open(git_dir);
    if (!store) {
        if (err) *err = "无法打开沙盒 git 对象库";
        return -1;
    }
    std::string commit_hex;
    if (to_base) {
        commit_hex = info.base_commit;
    } else {
        std::string dummy_branch;
        if (!resolve_ref_to_commit(*store, git_dir, target_ref, &commit_hex, &dummy_branch, err))
            return -1;
    }

    std::vector<NativeTreeIndexEntry> entries;
    if (!collect_tree_entries_native(*store, commit_hex, &entries, err))
        return -1;
    if (!clear_dir_contents_safe(data_root + L"\\cow", err) ||
        !clear_dir_contents_safe(data_root + L"\\meta\\deleted", err))
        return -1;
    ensure_dir(data_root + L"\\cow");

    std::string head_bytes;
    read_control_bytes(git_dir + L"\\HEAD", &head_bytes);
    while (!head_bytes.empty() && (head_bytes.back() == '\r' || head_bytes.back() == '\n'))
        head_bytes.pop_back();
    if (head_bytes.compare(0, 5, "ref: ") == 0) {
        std::string sym_ref = head_bytes.substr(5);
        std::wstring rel = utf8_to_wide(sym_ref);
        for (wchar_t &c : rel) if (c == L'/') c = L'\\';
        const size_t sl = rel.find_last_of(L'\\');
        if (sl != std::wstring::npos) ensure_dir(git_dir + L"\\" + rel.substr(0, sl));
        if (!write_control_bytes(git_dir + L"\\" + rel, commit_hex + "\n")) {
            if (err) *err = "重置分支引用失败";
            return -1;
        }
    } else {
        if (!write_control_bytes(git_dir + L"\\HEAD", commit_hex + "\n")) {
            if (err) *err = "重置 HEAD 失败";
            return -1;
        }
    }

    const bool fsm = fsmonitor_enabled_env();
    const MutationGitResult idx_res =
        write_skip_index_from_tree_native(git_dir, sandbox_abs, entries, fsm);
    if (!idx_res.success()) {
        if (err) *err = "重建 skip-worktree index 失败: " + idx_res.detail;
        return -1;
    }
    return 0;
}

int fastgit_sandbox_list(const std::wstring &base_or_data_root,
                         std::vector<SandboxInfo> *out, std::string *err) {
    if (err) err->clear();
    if (!out) {
        if (err) *err = "内部错误：out 为空";
        return -1;
    }
    out->clear();

    std::vector<std::wstring> search_roots;
    std::wstring filter_base_git;
    if (!base_or_data_root.empty()) {
        std::wstring abs;
        if (!control_absolute_path(base_or_data_root, &abs)) {
            if (err) *err = "无效的列表查询路径";
            return -1;
        }
        DWORD a = GetFileAttributesW(abs.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
            if (err) *err = "查询路径不存在或不是目录: " + wide_to_utf8(abs);
            return -1;
        }
        std::string ignore;
        if (resolve_base_git_dir(abs, &filter_base_git, &ignore)) {
            // 指定 base 仓库：搜索集中默认根（FASTGIT_DATA_DIR 与 %LOCALAPPDATA%\unionfs-win\data）
        } else {
            search_roots.push_back(abs);
        }
    }

    if (search_roots.empty()) {
        wchar_t env_buf[1024]{};
        DWORD n = GetEnvironmentVariableW(L"FASTGIT_DATA_DIR", env_buf, 1024);
        if (n > 0 && n < 1024) {
            std::wstring abs;
            if (control_absolute_path(env_buf, &abs)) search_roots.push_back(abs);
        }
        PWSTR local = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY,
                                           nullptr, &local))) {
            search_roots.push_back(std::wstring(local) + L"\\unionfs-win\\data");
            CoTaskMemFree(local);
        }
    }

    std::set<std::wstring> seen;
    auto try_collect = [&](const std::wstring &cand_root) {
        std::wstring norm_root;
        if (!control_absolute_path(cand_root, &norm_root)) return;
        std::wstring key = norm_root;
        for (wchar_t &c : key) c = static_cast<wchar_t>(towlower(c));
        if (!seen.insert(key).second) return;
        SandboxInfo info;
        if (!fill_sandbox_info(norm_root, &info)) return;
        if (!filter_base_git.empty() && !equal_control_path(info.base_git_dir, filter_base_git))
            return;
        out->push_back(std::move(info));
    };

    for (const auto &root : search_roots) {
        try_collect(root);
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileExW((root + L"\\*").c_str(), FindExInfoBasic, &fd,
                                    FindExSearchNameMatch, nullptr, 0);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                continue;
            const std::wstring sub = root + L"\\" + fd.cFileName;
            if (GetFileAttributesW((sub + L"\\" + kSandboxJsonFile).c_str()) != INVALID_FILE_ATTRIBUTES) {
                try_collect(sub);
            } else {
                std::wstring ptr_target;
                if (read_pointer_target(sub + L"\\.fastgit", &ptr_target))
                    try_collect(ptr_target);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    std::sort(out->begin(), out->end(), [](const SandboxInfo &a, const SandboxInfo &b) {
        return CompareStringOrdinal(a.sandbox_path.c_str(), -1,
                                    b.sandbox_path.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });
    return 0;
}

int fastgit_sandbox_destroy(const std::wstring &sandbox_path, bool force,
                            const std::wstring &cli_data_dir, std::string *err) {
    if (err) err->clear();
    std::wstring sandbox_abs;
    if (!control_absolute_path(sandbox_path, &sandbox_abs) || !is_safe_abs_drive_path(sandbox_abs)) {
        if (err) *err = "无效的沙盒路径";
        return -1;
    }
    if (has_reparse_point(sandbox_abs)) {
        if (err) *err = "沙盒工作目录为重解析点，拒绝销毁";
        return -1;
    }
    std::wstring data_root;
    if (!resolve_existing_data_root(sandbox_abs, cli_data_dir, &data_root, err, force))
        return -1;
    SandboxInfo info;
    if (!read_sandbox_meta(data_root, &info)) {
        if (err) *err = "目标路径不是 fastgit-sandbox（拒绝销毁常规仓库或其他布局）: " +
                        wide_to_utf8(sandbox_abs);
        return -1;
    }
    bool stale = false;
    if (is_sandbox_mounted_now(data_root, &stale, err))
        return -1;
    if (stale && !force)
        return -1;

    // 校验工作树非空冲突：仅允许 .fastgit 指针文件；存在其余条目时无 --force 严格拒绝
    std::vector<std::wstring> extra_files;
    std::vector<std::wstring> extra_dirs;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((sandbox_abs + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr, 0);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (_wcsicmp(fd.cFileName, L".fastgit") == 0 &&
                !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                continue;
            std::wstring full = sandbox_abs + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                FindClose(h);
                if (err) *err = "沙盒内含重解析点，拒绝销毁: " + wide_to_utf8(full);
                return -1;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                extra_dirs.push_back(full);
            else
                extra_files.push_back(full);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!extra_files.empty() || !extra_dirs.empty()) {
        if (!force) {
            if (err) *err = "沙盒工作目录非空（包含额外文件或子目录），拒绝销毁（传 --force 确认）";
            return -1;
        }
        int removed = 0;
        for (const auto &f : extra_files) {
            DWORD fa = GetFileAttributesW(f.c_str());
            if (!safe_delete_file(f, fa)) {
                if (err) *err = "清理沙盒工作树文件失败: " + wide_to_utf8(f);
                return -1;
            }
        }
        for (const auto &d : extra_dirs) {
            delete_subtree_safe(d, &removed);
            if (GetFileAttributesW(d.c_str()) != INVALID_FILE_ATTRIBUTES) {
                if (err) *err = "清理沙盒工作树目录失败: " + wide_to_utf8(d);
                return -1;
            }
        }
    }

    const std::wstring ptr = sandbox_abs + L"\\.fastgit";
    if (GetFileAttributesW(ptr.c_str()) != INVALID_FILE_ATTRIBUTES &&
        !delete_z_control_file(ptr, err))
        return -1;
    safe_remove_dir(sandbox_abs);
    if (!is_safe_abs_drive_path(data_root) || has_reparse_point(data_root)) {
        if (err) *err = "数据根路径安全性校验未通过，拒绝销毁";
        return -1;
    }
    remove_created_tree_safe(data_root);
    if (GetFileAttributesW(data_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "数据根未能彻底删除（可能有文件占用）: " + wide_to_utf8(data_root);
        return -1;
    }
    return 0;
}

} // namespace gitfs
