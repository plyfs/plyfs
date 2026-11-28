/**
 * @file mount.cpp
 *
 * fastgit 挂载实现（M2）：junction 工具 + 虚拟视图组装。
 *
 * 视图组装（M2-0 定案，见 mount.h 注释）：
 *   - 挂载点 = ProjFS 虚拟化根（实体 upper）
 *   - lower_paths = [数据根/.git → GitBackend（HEAD 树）,
 *                    数据根/cow  → NtfsBackend（脏文件）]（从底到顶）
 *   - .git 透传 = 目录联接 repo\.git → 数据根\.git（实体 reparse point）
 *
 * 生命周期：mount 前建 junction → ProjFsFrontend::mount/run（阻塞）→
 * unmount（PrjStopVirtualizing）→ 删 junction。任何失败路径都保证
 * junction 被清理（不留半挂载状态）。
 */

#include "mount.h"
#include "git_cli.h"
#include "lifecycle.h"
#include "../backends/git_object_store.h"   // wide_to_utf8
#include "../vfsbridge/vfsbridge.h"
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cerrno>
#include <thread>
#include <vector>

namespace gitfs {

// 兼容迁移：旧版 cow/<rel>.wh 删除记录 → meta/deleted/<rel>（定义见下）
static void migrate_legacy_whiteouts(const std::wstring &data_root);

// ------------------------------------------------------------------
// 优雅退出（M2-3）：mounted.json + unmount.request 信号文件
// ------------------------------------------------------------------
// 挂载进程写 meta/mounted.json（pid + mount_point）；`gitfs stop` 检测到
// 后写 meta/unmount.request → 挂载进程 500ms 轮询发现 → 优雅退出
// （unmount + cleanup）。Ctrl+C 也走同路径（SetConsoleCtrlHandler 写
// 请求文件），避免 kill 残留。
// 挂载进程退出顺序：unmount → cleanup → 删 mounted.json（stop 等到
// mounted.json 消失 = 挂载进程完全退出，无竞态）。

static std::wstring g_unmount_request;   // Ctrl+C handler 写请求文件

static BOOL WINAPI ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
        type == CTRL_CLOSE_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        if (!g_unmount_request.empty()) {
            HANDLE h = CreateFileW(g_unmount_request.c_str(), GENERIC_WRITE, 0,
                                   nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                   nullptr);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        return TRUE;   // 吞掉信号——主循环 500ms 内发现请求并优雅退出
    }
    return FALSE;
}

// 写 meta/mounted.json（pid + mount_point，简单 JSON）
static void write_mounted_json(const std::wstring &path, const std::wstring &repo) {
    // 与 state 的路径格式一致，避免 Windows 反斜杠形成无效 JSON 转义。
    std::string point = wide_to_utf8(repo);
    for (char &c : point) if (c == '\\') c = '/';
    std::string json =
        "{\n"
        "  \"pid\": " + std::to_string(GetCurrentProcessId()) + ",\n"
        "  \"mount_point\": \"" + point + "\"\n"
        "}\n";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return;
    DWORD w = 0;
    WriteFile(h, json.data(), (DWORD)json.size(), &w, nullptr);
    CloseHandle(h);
}

// 读取 mounted.json 的 pid；失败返回 0
DWORD mounted_pid(const std::wstring &path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    char buf[256] = {};
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    // 解析 "pid": N（mounted.json 固定格式）
    const char *p = strstr(buf, "\"pid\"");
    if (!p)
        return 0;
    p = strchr(p, ':');
    if (!p)
        return 0;
    return (DWORD)strtoul(p + 1, nullptr, 10);
}

// ------------------------------------------------------------------
// 目录联接（junction）——NTFS reparse point（IO_REPARSE_TAG_MOUNT_POINT）
// ------------------------------------------------------------------

// MinGW 的 winnt.h 不提供 REPARSE_DATA_BUFFER（仅微软 SDK）→ 手动定义，
// 布局与 winnt.h 一致（tag + len + reserved + MountPoint 缓冲头 + 柔性数组）
#pragma pack(push, 8)
struct ReparseMountPointBuffer {
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR PathBuffer[1];   // 柔性数组（实际分配超量）
};
struct ReparseDataBuffer {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    ReparseMountPointBuffer MountPointReparseBuffer;
};
#pragma pack(pop)

bool create_junction(const std::wstring &link, const std::wstring &target) {
    // 目标必须存在（junction 不校验目标内容，但 layout 校验放这层）
    if (GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    // 链接本体 = 空目录 + reparse point
    DWORD la = GetFileAttributesW(link.c_str());
    if (la != INVALID_FILE_ATTRIBUTES) {
        if (!(la & FILE_ATTRIBUTE_DIRECTORY))
            return false;   // 实体文件占位，拒绝覆盖
        if (la & FILE_ATTRIBUTE_REPARSE_POINT) {
            // 已存在 junction（幂等场景：重复创建）→ 删除重建，
            // 避免对已有 reparse point 重复 SET（行为未定义）
            RemoveDirectoryW(link.c_str());
        }
    }
    if (!CreateDirectoryW(link.c_str(), nullptr))
        return false;

    HANDLE h = CreateFileW(link.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[fastgit] junction open fail err=%lu\n", GetLastError());
        return false;
    }

    // SubstituteName 用 NT 命名空间（\??\ 前缀，盘符路径必需）；
    // 二者都要求尾部反斜杠（mount point reparse 约定）
    std::wstring nt_target = L"\\??\\" + target;
    if (nt_target.back() != L'\\') nt_target.push_back(L'\\');
    std::wstring print_name = target;
    if (print_name.back() != L'\\') print_name.push_back(L'\\');

    size_t sub_len = (nt_target.size() + 1) * sizeof(wchar_t);   // 含 NUL
    size_t print_len = (print_name.size() + 1) * sizeof(wchar_t);

    // REPARSE_DATA_BUFFER.PathBuffer 是 [1] 柔性数组 → 分配超量缓冲
    std::vector<BYTE> buf(sizeof(ReparseDataBuffer) + sub_len + print_len);
    ReparseDataBuffer *rdb = reinterpret_cast<ReparseDataBuffer *>(buf.data());
    memset(rdb, 0, buf.size());
    rdb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rdb->ReparseDataLength = (USHORT)(sub_len + print_len);
    rdb->MountPointReparseBuffer.SubstituteNameOffset = 0;
    rdb->MountPointReparseBuffer.SubstituteNameLength = (USHORT)sub_len;
    rdb->MountPointReparseBuffer.PrintNameOffset = (USHORT)sub_len;
    rdb->MountPointReparseBuffer.PrintNameLength = (USHORT)print_len;
    memcpy(rdb->MountPointReparseBuffer.PathBuffer, nt_target.c_str(), sub_len);
    memcpy(rdb->MountPointReparseBuffer.PathBuffer + sub_len / sizeof(wchar_t),
           print_name.c_str(), print_len);

    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rdb, (DWORD)buf.size(),
                              nullptr, 0, &bytes, nullptr);
    if (!ok)
        fprintf(stderr, "[fastgit] FSCTL_SET_REPARSE_POINT fail err=%lu\n",
                GetLastError());
    CloseHandle(h);

    if (ok)
        return true;

    // 兜底：部分环境的安全软件按进程签名拦截 DeviceIoControl 的
    // FSCTL_SET_REPARSE_POINT（实测：cmd mklink / PowerShell New-Item 成功，
    // 未签名进程直接调用失败 4392/0xc0000278；ProjFS 挂载不受影响）。
    // 委托系统签名进程 cmd 执行 mklink /J（同样无需管理员，参数引号包裹）。
    // mklink 要求 link 不存在 → 先清掉我们刚建的空目录。
    RemoveDirectoryW(link.c_str());
    std::wstring cmdline = L"cmd.exe /c mklink /J \"" + link + L"\" \"" +
                           target + L"\"";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, &cmdline[0], nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        DWORD la = GetFileAttributesW(link.c_str());
        if (la != INVALID_FILE_ATTRIBUTES && (la & FILE_ATTRIBUTE_REPARSE_POINT)) {
            fprintf(stderr, "[fastgit] junction 经 cmd mklink 兜底创建成功\n");
            return true;
        }
    }
    fprintf(stderr, "[fastgit] cmd mklink 兜底失败（link=%ls）\n", link.c_str());
    return false;
}

bool remove_junction(const std::wstring &link) {
    DWORD a = GetFileAttributesW(link.c_str());
    if (a == INVALID_FILE_ATTRIBUTES)
        return false;   // 不存在 = 无需删（幂等）
    if (!(a & FILE_ATTRIBUTE_DIRECTORY))
        return false;   // 不是目录，拒绝误删
    // RemoveDirectoryW 删除 junction 本身（reparse 标记 + 空目录），
    // 不触碰目标内容；符号链接目录（SYMLINKD）同路径也会被删——
    // fastgit 布局内 .git 位置由 enable 独占管理，无歧义。
    if (RemoveDirectoryW(link.c_str()))
        return true;
    // 兜底：EDR 按进程签名拦截删除 reparse → 委托 cmd rmdir
    // （rmdir 对 junction 同样只删联接本体，不触碰目标）。
    std::wstring cmdline = L"cmd.exe /c rmdir \"" + link + L"\"";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, &cmdline[0], nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return GetFileAttributesW(link.c_str()) == INVALID_FILE_ATTRIBUTES;
}

// ------------------------------------------------------------------
// fastgit_mount — 虚拟视图组装 + 挂载运行
// ------------------------------------------------------------------

// REPARSE_DATA_BUFFER 的挂载点视图（MinGW 未提供 REPARSE_DATA_BUFFER，
// 按 Win32 内存布局声明：8 字节头 + 8 字节 mount-point 头 + PathBuffer）
struct ReparseMountPoint {
    ULONG  tag;
    USHORT data_length;
    USHORT reserved;
    USHORT substitute_offset;   // 字节偏移，相对 path_buffer
    USHORT substitute_length;   // 字节长度
    USHORT print_offset;
    USHORT print_length;
    WCHAR  path_buffer[1];
};

// 读挂载点联接（IO_REPARSE_TAG_MOUNT_POINT）的目标；非联接或失败返回 false。
// 必须绕过 reparse 解析打开本体：悬空联接普通打开会失败（ERROR_NO_SUCH_DEVICE）。
bool read_mount_point_target(const std::wstring &path, std::wstring *target) {
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    std::vector<BYTE> buf(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                              buf.data(), (DWORD)buf.size(), &bytes, nullptr);
    CloseHandle(h);
    if (!ok || bytes < sizeof(ReparseMountPoint)) return false;

    auto *rp = reinterpret_cast<const ReparseMountPoint *>(buf.data());
    if (rp->tag != IO_REPARSE_TAG_MOUNT_POINT || rp->substitute_length == 0)
        return false;

    const size_t header = sizeof(ReparseMountPoint) - sizeof(WCHAR);
    const size_t total = (bytes - header) / sizeof(WCHAR);
    const size_t off = rp->substitute_offset / sizeof(WCHAR);
    const size_t len = rp->substitute_length / sizeof(WCHAR);
    if (off + len > total) return false;
    target->assign(rp->path_buffer + off, len);
    return true;
}

bool ensure_mount_point_dir(const std::wstring &repo, std::string *err) {
    if (repo.empty()) return true;

    DWORD attrs = GetFileAttributesW(repo.c_str());
    const DWORD attrs_error = attrs == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    const bool reachable = attrs != INVALID_FILE_ATTRIBUTES;
    if (reachable && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT))
        return true;   // 普通目录 = 正常挂载点，无需处理

    std::wstring target;
    if (!read_mount_point_target(repo, &target)) {
        // 先绕过解析识别悬空联接；确实缺失的目录才补建（WinFsp 卸载会删除它）。
        if (reachable) return true;
        if (attrs_error == ERROR_FILE_NOT_FOUND || attrs_error == ERROR_PATH_NOT_FOUND) {
            if (CreateDirectoryW(repo.c_str(), nullptr))
                return true;
            const DWORD error = GetLastError();
            if (err) *err = "挂载点缺失且补建失败（err=" + std::to_string(error) + "）";
            return false;
        }
        if (err) *err = "挂载点不可访问且不是可修复的挂载点联接";
        return false;
    }

    // 只清"确定是死挂载残留"的联接：
    //   - 目标是 Dokan 卷（overlay 前端 Dokany 的挂载点），或
    //   - 目标已不可达（悬空）。
    // 其余（用户自己的活联接）一律不动，交给上层按原逻辑报错。
    // 调用方必须保证此刻未挂载（mount 前 state=Enabled / stop 后进程已退出）。
    std::wstring lower = target;
    for (auto &c : lower) c = (wchar_t)towlower(c);
    const bool dokan_volume = lower.find(L"\\device\\dokan") == 0;
    // SubstituteName 使用 NT 路径；转成 Win32 路径后再判断目标是否存活。
    // 直接查询 "\??\D:\..." 总会失败，不能据此把用户的活联接当残留清理。
    std::wstring query_target = target;
    if (query_target.compare(0, 4, L"\\??\\") == 0)
        query_target = L"\\\\?\\" + query_target.substr(4);
    else if (query_target.compare(0, 8, L"\\Device\\") == 0)
        query_target = L"\\\\?\\GLOBALROOT" + query_target;
    if (!dokan_volume) {
        if (GetFileAttributesW(query_target.c_str()) != INVALID_FILE_ATTRIBUTES) {
            // 不能继续挂载：前端拒绝后会进入残留回收，沿联接搬走用户目标内容。
            if (err) *err = "挂载点联接目标仍存活，拒绝自动处理";
            return false;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND &&
            error != ERROR_NOT_READY && error != ERROR_NO_SUCH_DEVICE) {
            if (err) *err = "无法确认联接目标已失效（err=" + std::to_string(error) + "）";
            return false;
        }
    }

    // 删除联接本体（不触碰目标）+ 重建空目录；rmdir 兜底与 remove_junction 同策略
    bool removed = RemoveDirectoryW(repo.c_str()) != 0;
    if (!removed) {
        std::wstring cmdline = L"cmd.exe /c rmdir \"" + repo + L"\"";
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        if (CreateProcessW(nullptr, &cmdline[0], nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 15000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        removed = GetFileAttributesW(repo.c_str()) == INVALID_FILE_ATTRIBUTES;
    }
    if (!removed) {
        if (err) *err = "清理残留挂载点联接失败（err=" +
                        std::to_string(GetLastError()) + "）";
        return false;
    }
    if (!CreateDirectoryW(repo.c_str(), nullptr)) {
        if (err) *err = "重建挂载点目录失败（err=" +
                        std::to_string(GetLastError()) + "）";
        return false;
    }
    fprintf(stderr, "[fastgit] 已清理残留挂载点联接（%ls → 空目录）\n",
            target.c_str());
    return true;
}

// overlay 前端（WinFsp/Dokany）的成果/记账 helpers（定义见下方清理区）
static bool ensure_dir(const std::wstring &dir);
static void seed_upper_whiteouts(const std::wstring &data_root);
static void merge_upper_to_cow(const std::wstring &data_root);

/// 挂载视图准备结果（含 Z 物理指针失败回滚 / 成功恢复 RAII）
struct PreparedMountView {
    std::wstring repo;
    std::wstring data_root;
    std::wstring git_dir;
    std::string *err = nullptr;
    bool centralized = false;
    bool overlay_frontend = false;
    bool rollback_active = false;
    std::unique_ptr<VfsFrontend> frontend;

    bool restore_pointer() {
        if (!rollback_active) return true;
        rollback_active = false;
        std::string detail;
        if (ensure_mount_point_dir(repo, &detail) && ensure_z_pointer_at(repo, data_root, &detail)) return true;
        if (err) *err += "; Z 指针恢复失败: " + detail;
        return false;
    }

    ~PreparedMountView() { restore_pointer(); }
};

static bool prepare_fastgit_mount_view(const std::wstring &repo, const std::wstring &cli_data_dir,
                                       PreparedMountView &view, std::string *err) {
    view.repo = repo;
    view.err = err;

    // 1. Z 先定位；显式根或环境定位到既有 Z 时允许缺失指针，随后在未挂载态补回。
    if (!resolve_existing_data_root(repo, cli_data_dir, &view.data_root, err, true)) return false;
    view.centralized = layout_is_z(view.data_root);
    FastgitState st = FastgitState::NormalRepo;
    if (fastgit_repair(repo, &st, err, view.centralized ? view.data_root : cli_data_dir) != 0)
        return false;
    if (st != FastgitState::Enabled) {
        if (err) *err = st == FastgitState::NormalRepo
                            ? "不是 fastgit 仓库（先 enable 再挂载）"
                        : st == FastgitState::Mounted
                            ? "已在挂载中（先 stop 再挂载）"
                            : "数据根布局损坏（先 stop 或 repair）";
        return false;
    }
    // 布局：W-in-.git 仓库原地；X/Z 的 .git 在数据根。
    const bool in_place = layout_is_w(repo, view.data_root);
    view.git_dir = repo_git_dir(repo, view.data_root);

    // 1.5 挂载点残留联接（上次 overlay 前端进程被强杀）→ 清理成空目录。
    //     必须放在 state=Enabled（确认未挂载）之后，否则会删掉活联接。
    if (!ensure_mount_point_dir(repo, err))
        return false;
    if (view.centralized && cleanup_mount_residue(repo, view.data_root, err) != 0) return false;

    // 2. 挂载点必须存在；.git 不得已存在（防二次挂载/实体残留）
    DWORD a = GetFileAttributesW(repo.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        if (err) *err = "挂载点不存在或不是目录";
        return false;
    }
    // W 布局下 <p>/.git 是真实仓库（必须存在，绝不删除）；
    // X 布局下挂载点里的 .git 只应是**联接**——实体目录 = 残留/二次挂载。
    if (!in_place && GetFileAttributesW((repo + L"\\.git").c_str()) !=
                         INVALID_FILE_ATTRIBUTES) {
        if (err) *err = "挂载点已含 .git（已在挂载中？先 stop）";
        return false;
    }

    // 3. 确保 cow 存在（enable 无脏文件时不创建；NtfsBackend 需要实体目录）
    std::wstring cow_dir = view.data_root + L"\\cow";
    if (GetFileAttributesW(cow_dir.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(cow_dir.c_str(), nullptr)) {
            if (err) *err = "创建 cow 目录失败: " + std::to_string(GetLastError());
            return false;
        }
    }
    // 3.5 兼容迁移：旧版把虚拟删除记录写在 cow/<rel>.wh（会泄漏到视图，且
    //     内容层不解释白障 → 被删文件复活，FG-W4 D6）→ 迁到 meta/deleted/
    migrate_legacy_whiteouts(view.data_root);

    // 4. 前端选择（提前：它决定 .git 通道与 upper 落点）
    //    FASTGIT_FRONTEND=projfs|dokan|winfsp；缺插件时明确拒绝，不静默回退到
    //    ProjFS（否则"对照"测的不是被选的前端）。
    FrontendType frontend = FrontendType::ProjFs;
    {
        wchar_t fe_buf[32] = {};
        DWORD n = GetEnvironmentVariableW(L"FASTGIT_FRONTEND", fe_buf, 32);
        if (n > 0 && n < 32) {
            std::wstring want = fe_buf;
            if (want == L"projfs") frontend = FrontendType::ProjFs;
            else if (want == L"dokan") frontend = FrontendType::Dokan;
            else if (want == L"winfsp") frontend = FrontendType::WinFsp;
            else {
                if (err) *err = "FASTGIT_FRONTEND 取值非法（支持 projfs|dokan|winfsp）: " +
                                 wide_to_utf8(want);
                return false;
            }
        }
    }
    // overlay 前端（WinFsp / Dokany）把视图整体盖在挂载点上，挂载期间挂载点内的
    // 物理内容**不可见**；而 W-in-.git 的仓库恰在挂载点内 → 视图里的 .git 只能
    // 来自 upper，而 upper 的联接若指回 <p>/.git 会成为**重解析环**
    // （<p>/.git → 视图 → upper/.git → <p>/.git → …）。
    // ⇒ overlay 前端要求仓库在挂载点之外（X/Z 档）；W 档明确拒绝，不静默降级。
    view.overlay_frontend = frontend != FrontendType::ProjFs;
    if (view.overlay_frontend && in_place) {
        if (err) *err = "该前端（WinFsp/Dokany）不支持 W-in-.git 布局：仓库在挂载点"
                        "内，挂载后视图里的 .git 无法回指（会形成重解析环）。"
                        "请改用 ProjFS，或在 convert 时指定 FASTGIT_LAYOUT=x"
                        "（数据根/仓库移到项目外）后重试";
        return false;
    }

    // 5. .git 通道：
    //    ProjFS（就地虚拟化）：X → 挂载点内 junction → 真实 .git；
    //                           W → 真实 .git 本来就在挂载点内，什么都不做；
    //    overlay（WinFsp/Dokany）：视图内容全部来自 lower/upper，物理挂载点被
    //                           盖住 → .git 通道放 **upper 内**（junction 指向
    //                           挂载点之外的 .git ✓，git 在视图内可直接用）
    std::wstring upper_dir;
    if (view.overlay_frontend) {
        upper_dir = view.data_root + L"\\upper";
        if (!ensure_dir(upper_dir)) {
            if (err) *err = "创建 upper 目录失败: " + wide_to_utf8(upper_dir);
            return false;
        }
        std::wstring up_git = upper_dir + L"\\.git";
        if (GetFileAttributesW(up_git.c_str()) == INVALID_FILE_ATTRIBUTES &&
            !create_junction(up_git, view.git_dir)) {
            if (err) *err = "创建 upper/.git 目录联接失败 (err=" +
                            std::to_string(GetLastError()) + ")";
            return false;
        }
        // 跨会话删除记账（meta/deleted/）→ 上层白障（视图按 <name>.wh 解释）
        seed_upper_whiteouts(view.data_root);
        if (view.centralized) {
            // 视图指针准备成功后才移出物理指针；后续任何失败由 guard 补回。
            if (!ensure_z_pointer_at(upper_dir, view.data_root, err)) return false;
            view.rollback_active = true;
            if (!remove_z_pointer_at(repo, view.data_root, err)) return false;
        }
    } else if (!in_place) {
        std::wstring git_link = repo + L"\\.git";
        if (!create_junction(git_link, view.git_dir)) {
            if (err) *err = "创建 .git 目录联接失败 (err=" +
                            std::to_string(GetLastError()) + ")";
            return false;
        }
    }

    // 6. 视图组装：lower 从底到顶 = [HEAD 树（GitBackend）, cow（NtfsBackend）]
    //    （前端自动识别：真实 .git 是 git 仓库目录 → GitBackend；cow → Ntfs）
    FrontendConfig cfg;
    cfg.mount_point = repo;
    cfg.lower_paths.push_back(view.git_dir);
    cfg.lower_paths.push_back(cow_dir);
    cfg.lower_path = cow_dir;   // 兼容单层回退字段
    if (view.overlay_frontend)
        cfg.upper_path = upper_dir;   // overlay 必须；ProjFS 就地虚拟化，无需

    view.frontend = create_vfsbridge(frontend, cfg, err);
    if (!view.frontend) {
        std::string detail;
        cleanup_mount_residue(repo, view.data_root, &detail);
        return false;
    }
    return true;
}

int fastgit_mount(const std::wstring &repo, std::string *err,
                  const std::wstring &cli_data_dir) {
    if (err) err->clear();
    PreparedMountView view;
    if (!prepare_fastgit_mount_view(repo, cli_data_dir, view, err))
        return -1;
    auto &fe = view.frontend;
    auto cleanup = [&]() {
        std::string detail;
        if (cleanup_mount_residue(repo, view.data_root, &detail) == 0) return true;
        if (err) *err += "; 挂载清理失败: " + detail;
        return false;
    };
    if (fe->mount() != 0) {
        if (err) *err = "挂载失败: " + fe->last_error();
        fe->unmount();
        cleanup();
        return -1;
    }

    // 6.5 overlay 前端的 run() 是**阻塞**的服务循环（WinFsp FspServiceRun /
    //     DokanMain），与 ProjFS（mount 内部起线程、run 只是等 stop）不同 →
    //     放到工作线程，主线程仍按 mounted.json/unmount.request 协议轮询。
    std::thread runner;
    int running_result = 0;
    if (view.overlay_frontend) {
        runner = std::thread([&fe, &running_result] { running_result = fe->run(); });
        const int ready = fe->wait_ready(20000);
        if (ready != 0) {
            fe->stop();
            if (runner.joinable())
                runner.join();
            if (err) *err = "前端就绪失败（ready=" + std::to_string(ready) +
                            "）: " + fe->last_error();
            fe->unmount();
            cleanup();
            return -1;
        }
    }

    // 6. 优雅退出（M2-3）：写 mounted.json（pid）→ Ctrl+C / stop 写
    //    unmount.request → 本循环 500ms 轮询发现请求 → 退出顺序：
    //    unmount → cleanup → 删 mounted.json（stop 等到 mounted.json
    //    消失 = 挂载进程完全退出，无竞态）。
    std::wstring meta_dir = view.data_root + L"\\meta";
    if (GetFileAttributesW(meta_dir.c_str()) == INVALID_FILE_ATTRIBUTES)
        CreateDirectoryW(meta_dir.c_str(), nullptr);   // enable 已建，仅兜底
    std::wstring mounted_path = meta_dir + L"\\" + kMountedFile;
    std::wstring request_path = meta_dir + L"\\" + kUnmountRequest;
    DeleteFileW(request_path.c_str());   // 清历史残留请求（重复挂载场景）
    write_mounted_json(mounted_path, repo);
    g_unmount_request = request_path;
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    HANDLE meta_chg = FindFirstChangeNotificationW(meta_dir.c_str(), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    while (GetFileAttributesW(request_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (meta_chg != INVALID_HANDLE_VALUE) {
            WaitForSingleObject(meta_chg, 250);
            FindNextChangeNotification(meta_chg);
        } else {
            Sleep(100);
        }
    }
    if (meta_chg != INVALID_HANDLE_VALUE)
        FindCloseChangeNotification(meta_chg);
    DeleteFileW(request_path.c_str());   // 消费请求（幂等）
    SetConsoleCtrlHandler(ctrl_handler, FALSE);

    // 停止顺序：overlay 先 stop()（FspServiceStop / DokanRemoveMountPoint）让
    // run() 返回并 join，再 unmount()；ProjFS 的 unmount() 内部即停服务。
    if (view.overlay_frontend) {
        fe->stop();
        if (runner.joinable())
            runner.join();
    }
    fe->unmount();
    // 挂载残留清理：junction + ProjFS placeholder + 根 tag（保持挂载点
    // 干净，stop 直接走传统流程；清理或指针补回失败必须返回非零）
    const bool cleaned = cleanup();
    DeleteFileW(mounted_path.c_str());
    const bool restored = view.restore_pointer();
    if (running_result != 0 && err) *err += "; 前端运行失败: " + fe->last_error();
    return cleaned && restored && running_result == 0 ? 0 : -1;
}

int fastgit_mount_controlled(const ControlledMountRequest &request,
                             ControlledHostResult *out, std::string *err) {
    if (out) *out = {};
    if (err) err->clear();
    if (request.gate_epoch == 0 || request.request_id.empty()) {
        if (err) *err = "受控挂载拒绝：缺少有效 gate_epoch 或 request_id";
        return -1;
    }

    PreparedMountView view;
    if (!prepare_fastgit_mount_view(request.repo, request.cli_data_dir, view, err))
        return -1;

    if (view.overlay_frontend && request.enable_consumer && !view.frontend->mutation_source()) {
        std::string cerr;
        cleanup_mount_residue(request.repo, view.data_root, &cerr);
        const bool ptr_ok = view.restore_pointer();
        if (err) {
            *err = "受控挂载拒绝：overlay 前端（WinFsp/Dokany）尚未实现 ViewMutationSource / ProvenSourceBarrier，"
                   "已在预挂载前阻断并回滚（不挂载、不发布 marker、不回退旧入口）";
            if (!cerr.empty()) *err += "; cleanup: " + cerr;
            if (!ptr_ok) *err += "; Z 指针恢复失败";
        }
        return -1;
    }

    ControlledHostConfig cfg;
    cfg.repo = request.repo;
    cfg.data_root = view.data_root;
    cfg.mount_point = request.repo;
    cfg.gate_epoch = request.gate_epoch;
    cfg.request_id = request.request_id;
    cfg.overlay_frontend = view.overlay_frontend;
    cfg.enable_consumer = request.enable_consumer;
    cfg.use_source_barrier = request.use_source_barrier;
    cfg.require_source_barrier = request.require_source_barrier;
    cfg.centralized_pointer = view.centralized;
    cfg.ready_timeout_ms = request.ready_timeout_ms;
    cfg.poll_interval_ms = request.poll_interval_ms;
    cfg.drain_timeout_ms = request.drain_timeout_ms;
    cfg.abort_event = request.abort_event;
    cfg.on_ready = request.on_ready;

    cfg.coordination.git.executable = request.git_exe.empty() ? GitCli::find_git() : request.git_exe;
    cfg.coordination.git.work_tree = request.repo;
    cfg.coordination.git.git_dir = view.git_dir;
    cfg.coordination.git.index = view.git_dir + L"\\index";
    cfg.coordination.git.allow_detached_git_dir = !layout_is_w(request.repo, view.data_root);
    cfg.coordination.git.allow_overlay_work_tree = view.overlay_frontend;
    cfg.coordination.git.native_index_io = true;
    {
        wchar_t fsm_env[16]{};
        const DWORD nf = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR", fsm_env, 16);
        cfg.coordination.git.preserve_fsmonitor_extensions = !(nf > 0 && wcscmp(fsm_env, L"0") == 0);
    }
    cfg.coordination.lease_timeout_ms = 60000;
    cfg.coordination.input_limit = 4096;
    cfg.coordination.compact_acknowledged = true;
    cfg.coordination.batch_coalesce_ms = 25;
    if (view.centralized) {
        cfg.coordination.git.binding.control_paths = {L".fastgit"};
    }
    cfg.coordination.custody = request.custody;

    const auto bypass_env = fastgit_git_bypass_environment();
    cfg.cleanup = [&](MountCleanupResult *mc_out, std::string *cerr) -> int {
        return cleanup_mount_residue(request.repo, view.data_root, cerr, bypass_env, mc_out);
    };
    cfg.restore_pointer = [&](std::string *perr) -> bool {
        const size_t before = err ? err->size() : 0;
        const bool ok = view.restore_pointer();
        if (!ok) {
            if (perr && err && err->size() > before) *perr = err->substr(before);
            return false;
        }
        if (!view.centralized) return true;
        std::string detail;
        if (!ensure_mount_point_dir(request.repo, &detail) ||
            !ensure_z_pointer_at(request.repo, view.data_root, &detail)) {
            if (perr) *perr = detail;
            return false;
        }
        return true;
    };

    const int rc = run_controlled_mount_host(*view.frontend, cfg, out, err);
    view.restore_pointer();
    return rc;
}

// ------------------------------------------------------------------
// 挂载残留清理（M2-2）
// ------------------------------------------------------------------

// ProjFS placeholder 的 reparse tag（微软 SDK ntifs.h 值，MinGW 未定义）
static constexpr ULONG kReparseTagProjFS = 0x9000001C;
// ProjFS tombstone 物化残留（M2-3 实测：挂载中删除虚拟文件 → 内核 tombstone
// → 卸载/kill 后物化为 reparse tag 0xA0000022，Name Surrogate + reparse 数据
// 长度 0，非 junction/symlink 标准 tag）。挂载点实体枚举时据此识别"删除标记"。
static constexpr ULONG kReparseTagProjFsTombstone = 0xA0000022;

// 确保目录存在（递归创建）
static bool ensure_dir(const std::wstring &dir) {
    if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES)
        return true;
    size_t pos = dir.rfind(L'\\');
    if (pos != std::wstring::npos && pos > 0) {
        if (!ensure_dir(dir.substr(0, pos)))
            return false;
    }
    return CreateDirectoryW(dir.c_str(), nullptr) != FALSE;
}

/// 写一条虚拟删除记录（meta/deleted/<rel>，空文件 = 一条记录）
///
/// 记账放在**虚拟化层**（数据根 meta/），不放内容层（cow/）：cow 是视图的
/// 只读数据源，记账混进去会泄漏成用户可见的 `*.wh` 文件，且内容层不解释
/// 白障 → 被删文件在重挂后复活（FG-W4 D6）。
static void write_deleted_record(const std::wstring &deleted_dir,
                                 const std::wstring &rel) {
    std::wstring rec = deleted_dir + L"\\" + rel;
    size_t slash = rec.find_last_of(L'\\');
    if (slash != std::wstring::npos)
        ensure_dir(rec.substr(0, slash));
    HANDLE h = CreateFileW(rec.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}

/// 挂载点路径是否为 ProjFS tombstone（用户在视图里删除虚拟文件 → 内核墓碑）
bool is_projfs_tombstone(const std::wstring &path) {
    DWORD a = GetFileAttributesW(path.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_REPARSE_POINT))
        return false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    BYTE buf[1024];
    DWORD br = 0;
    ULONG tag = 0;
    if (DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buf, sizeof(buf),
                         &br, nullptr))
        tag = *(ULONG *)buf;
    CloseHandle(h);
    return tag == kReparseTagProjFsTombstone;
}

/// whiteout 标记名判断（与 unionfs 约定一致：<name>.wh）
static bool is_whiteout_name(const std::wstring &name) {
    return name.size() > 3 && name.compare(name.size() - 3, 3, L".wh") == 0;
}

/// <name>.wh → <name>
static std::wstring whiteout_base_name(const std::wstring &name) {
    return name.substr(0, name.size() - 3);
}

// ------------------------------------------------------------------
// overlay 前端（WinFsp/Dokany）的成果与记账搬运
//
// ProjFS 就地虚拟化：用户成果落在挂载点实体文件上 → cleanup 收集到 cow。
// overlay 前端：成果落在 **upper**（可写层）→ 卸载时同样要收进 cow；删除是
// upper 里的 <name>.wh → 转成 meta/deleted/ 记账（跨会话，与 ProjFS 一致）。
// ------------------------------------------------------------------

/// meta/deleted/<rel> → upper/<rel>.wh（跨会话删除 → 本次视图白障）
static void seed_upper_whiteouts_walk(const std::wstring &deleted_dir,
                                      const std::wstring &upper_dir,
                                      const std::wstring &rel_prefix, bool centralized) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((deleted_dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (centralized && rel_prefix.empty() && _wcsicmp(fd.cFileName, L".fastgit") == 0)
            continue;
        std::wstring rel = rel_prefix.empty() ? fd.cFileName
                                              : rel_prefix + L"\\" + fd.cFileName;
        std::wstring full = deleted_dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            seed_upper_whiteouts_walk(full, upper_dir, rel, centralized);
            continue;
        }
        std::wstring wh = upper_dir + L"\\" + rel + L".wh";
        size_t slash = wh.find_last_of(L'\\');
        if (slash != std::wstring::npos)
            ensure_dir(wh.substr(0, slash));
        HANDLE f = CreateFileW(wh.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE)
            CloseHandle(f);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void seed_upper_whiteouts(const std::wstring &data_root) {
    seed_upper_whiteouts_walk(data_root + L"\\meta\\deleted",
                              data_root + L"\\upper", L"", layout_is_z(data_root));
}

/// 兼容迁移：旧版本把虚拟删除记录写成 cow/<rel>.wh（会作为普通文件泄漏到
/// 视图；且内容层不解释白障 → 被删文件重挂后复活，FG-W4 D6）。迁移到
/// meta/deleted/<rel>（去 .wh 后缀），并把 .wh 从 cow 删除（cow 只留用户成果）。
static void migrate_legacy_whiteouts_dir(const std::wstring &cow_dir,
                                         const std::wstring &deleted_dir,
                                         const std::wstring &rel_prefix) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((cow_dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = cow_dir + L"\\" + fd.cFileName;
        std::wstring rel = rel_prefix.empty() ? fd.cFileName
                                              : rel_prefix + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            migrate_legacy_whiteouts_dir(full, deleted_dir, rel);
            continue;
        }
        if (!is_whiteout_name(fd.cFileName))
            continue;
        write_deleted_record(deleted_dir, rel.substr(0, rel.size() - 3));
        DeleteFileW(full.c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void migrate_legacy_whiteouts(const std::wstring &data_root) {
    migrate_legacy_whiteouts_dir(data_root + L"\\cow",
                                 data_root + L"\\meta\\deleted", L"");
}

// tree条目存在性与blob是否在本地分开；不能把resolve_path的ENOENT直接当缺席。
static CleanupSourceResult cleanup_source_presence(GitObjectStore *store, const std::wstring &rel) {
    if (!store) return {CleanupSourcePresence::Unknown, EIO};
    std::string head, tree;
    int rc = store->resolve_head(&head);
    if (!rc) rc = store->commit_tree(head, &tree);
    if (rc) return {CleanupSourcePresence::Unknown, rc};
    size_t start = 0;
    while (start < rel.size()) {
        const auto end = rel.find_first_of(L"\\/", start);
        const auto name = rel.substr(start, end == std::wstring::npos ? end : end - start);
        std::vector<GitTreeEntry> entries;
        rc = store->read_tree(tree, &entries);
        if (rc) return {CleanupSourcePresence::Unknown, rc};
        const GitTreeEntry *hit = nullptr;
        const auto exact = wide_to_utf8(name);
        for (const auto &entry : entries) if (entry.name == exact) { hit = &entry; break; }
        if (!hit) for (const auto &entry : entries)
            if (!_wcsicmp(utf8_to_wide(entry.name).c_str(), name.c_str())) { hit = &entry; break; }
        if (!hit) return {CleanupSourcePresence::Absent, 0};
        if (end == std::wstring::npos) return {CleanupSourcePresence::Provided, 0};
        if (!hit->is_dir()) return {CleanupSourcePresence::Unknown, ENOTDIR};
        tree = hit->sha_hex; start = end + 1;
    }
    return {CleanupSourcePresence::Unknown, EINVAL};
}

int cleanup_mount_residue(const std::wstring &repo, const std::wstring &data_root,
                          std::string *err,
                          const std::vector<ProcessEnvironmentEdit> &environment,
                          MountCleanupResult *result) {
    MountCleanupRequest request;
    request.repo = repo; request.data_root = data_root;
    request.in_place = layout_is_w(repo, data_root); request.centralized = layout_is_z(data_root);
    request.prepare = [&]() -> CleanupHookResult {
        std::string detail;
        if (request.centralized && (!ensure_mount_point_dir(repo, &detail) ||
            !prepare_z_control_cleanup(repo, data_root, &detail))) return {false, detail};
        const auto a = GetFileAttributesW((repo + L"\\.git").c_str());
        if (request.centralized && a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_REPARSE_POINT))
            return {false, "Z 项目已含实体 .git，停止回收并保留数据根"};
        return {};
    };
    std::unique_ptr<GitObjectStore> store;
    bool opened = false;
    request.source = [&](const std::wstring &rel) {
        if (!opened) { opened = true; store = GitObjectStore::open(git_op_dir(repo, data_root), environment); }
        return cleanup_source_presence(store.get(), rel);
    };
    request.restore_pointer = [&]() -> CleanupHookResult {
        std::string detail;
        return !request.centralized || ensure_z_pointer_at(repo, data_root, &detail) ? CleanupHookResult{} : CleanupHookResult{false, detail};
    };
    return collect_mount_residue(request, result, err);
}

} // namespace gitfs
