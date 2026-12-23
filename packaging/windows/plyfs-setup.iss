#ifndef MyAppVersion
  #define MyAppVersion "0.5.7"
#endif
#ifndef MyPeVersion
  #define MyPeVersion "0.5.7.0"
#endif
#ifndef MyStageDir
  #define MyStageDir "stage-mit"
#endif
#ifndef MyOutDir
  #define MyOutDir "dist"
#endif
#ifndef MyGplTarXzSha256
  #define MyGplTarXzSha256 ""
#endif
#ifndef MyGplZipSha256
  #define MyGplZipSha256 ""
#endif
#ifndef MyBundledGplPlugins
  #if FileExists(AddBackslash(MyStageDir) + "bin\plugins\dwarfs-backend.dll")
    #define MyBundledGplPlugins "1"
  #else
    #define MyBundledGplPlugins "0"
  #endif
#endif
#ifndef MyWinFspMsiPath
  #if FileExists(AddBackslash(MyStageDir) + "prereq\winfsp-2.2.26323.msi")
    #define MyWinFspMsiPath AddBackslash(MyStageDir) + "prereq\winfsp-2.2.26323.msi"
  #else
    #define MyWinFspMsiPath ""
  #endif
#endif
#ifndef MyBundledWinFspMsi
  ; WinFsp MSI may only be bundled in open-source Full-GPL installers (WinFsp GPLv3 FLOSS Exception).
  #if MyBundledGplPlugins == "1" && MyWinFspMsiPath != "" && FileExists(MyWinFspMsiPath)
    #define MyBundledWinFspMsi "1"
  #else
    #define MyBundledWinFspMsi "0"
  #endif
#endif
#ifndef MyDokanyMsiPath
  #if FileExists(AddBackslash(MyStageDir) + "prereq\Dokan_x64.msi")
    #define MyDokanyMsiPath AddBackslash(MyStageDir) + "prereq\Dokan_x64.msi"
  #else
    #define MyDokanyMsiPath ""
  #endif
#endif
#ifndef MyBundledDokanyMsi
  #if MyDokanyMsiPath != "" && FileExists(MyDokanyMsiPath)
    #define MyBundledDokanyMsi "1"
  #else
    #define MyBundledDokanyMsi "0"
  #endif
#endif

[Setup]
AppId={{8D6B5E2E-2E3D-4B21-A53F-98C47B6B7C11}
AppName=PlyFS
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyPeVersion}
AppVerName=PlyFS {#MyAppVersion}
AppPublisher=PlyFS Contributors
AppPublisherURL=https://plyfs.github.io
AppSupportURL=https://github.com/plyfs/plyfs
DefaultDirName={autopf}\PlyFS
DisableProgramGroupPage=yes
LicenseFile={#MyStageDir}\LICENSE
OutputDir={#MyOutDir}
OutputBaseFilename=plyfs-setup-{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
LZMANumFastBytes=273
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
DisableDirPage=no
UsePreviousTasks=no
WizardStyle=modern
ChangesEnvironment=yes
; Never use Windows Restart Manager to shut down explorer.exe (shell extension DLLs
; are handled via rename-aside + MOVEFILE_DELAY_UNTIL_REBOOT, and PlyFS user processes
; are stopped explicitly in PrepareToInstall/CurUninstallStepChanged).
CloseApplications=no
RestartIfNeededByRun=no
UsePreviousLanguage=no
ShowLanguageDialog=yes
LanguageDetectionMethod=uilanguage

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "languages\ChineseSimplified.isl"

[CustomMessages]
english.TaskAddPath=Add plyfs CLI (bin\) to PATH
chinesesimplified.TaskAddPath=将 plyfs 命令行工具 (bin\) 添加到 PATH 环境变量
english.TaskCowgitShim=Optional: Enable reversible CowGit PATH git shim (auto-accelerates git worktree; revert anytime via `cowgit shim disable`)
chinesesimplified.TaskCowgitShim=可选：启用可逆 CowGit PATH 透明代理（自动加速 git worktree；随时可用 cowgit shim disable 一键还原）
english.TaskCowgitShimEnabled=CowGit PATH git shim (already enabled; will refresh on upgrade)
chinesesimplified.TaskCowgitShimEnabled=CowGit PATH 透明代理（已启用，本次安装将同步更新）
english.TaskEnableProjFs=Optional: Enable built-in Windows ProjFS (zero-driver fallback / technical validation, pure MIT)
chinesesimplified.TaskEnableProjFs=可选：启用 Windows 内置 ProjFS（免驱兜底 / 技术验证可选项，纯 MIT）
english.TaskProjFsReady=Built-in Windows ProjFS (already enabled)
chinesesimplified.TaskProjFsReady=Windows 内置 ProjFS（已开启）
english.TaskProjFsNeedAdmin=Optional: Enable built-in Windows ProjFS (requires Administrator privileges)
chinesesimplified.TaskProjFsNeedAdmin=可选：启用 Windows 内置 ProjFS（需要管理员权限）
english.TaskInstallService=Install and start PlyFS Windows Service (enables Explorer context menu & background mounts)
chinesesimplified.TaskInstallService=安装并启动 PlyFS Windows 服务（启用资源管理器右键菜单与后台挂载）
english.TaskRegisterShell=Add Explorer context menu (PlyFS cascading menu & folder unmount; requires PlyFS Windows Service)
chinesesimplified.TaskRegisterShell=添加资源管理器右键菜单（PlyFS 级联菜单与目录卸载，依赖 PlyFS Windows 服务）
english.TaskAutoUpdate=Optional: Enable zero-UAC automatic background updates (Ed25519 verified; skips active mounts & auto-rolls back on error)
chinesesimplified.TaskAutoUpdate=可选：启用免 UAC 后台自动更新（Ed25519 签名校验；活跃挂载自动避让，异常自动回滚）
english.TaskUpdateCheck=Enable daily background update notifications (non-intrusive Toast & CLI hint)
chinesesimplified.TaskUpdateCheck=启用每日后台更新提醒（轻量系统通知与命令行非阻塞提示）
english.TaskGplPlugins=Optional: Online download & install GPL/LGPL plugins (WinFsp / Dokany 2 frontends, DwarFS, ntfs-3g, fuse2fs)
chinesesimplified.TaskGplPlugins=可选：在线下载并安装 GPL/LGPL 扩展插件（WinFsp / Dokany 2 前端、DwarFS、ntfs-3g、fuse2fs）
english.TaskGplPluginsInstalled=Optional GPL/LGPL plugins (already installed for v%1)
chinesesimplified.TaskGplPluginsInstalled=可选 GPL/LGPL 扩展插件（已安装当前版本 v%1）
english.TaskGplPluginsUpdate=Update optional GPL/LGPL plugins to v%1 (previously installed)
chinesesimplified.TaskGplPluginsUpdate=更新可选 GPL/LGPL 扩展插件至 v%1（检测到已安装旧版）
english.DownloadUsingCache=Using verified local cache for %1...
chinesesimplified.DownloadUsingCache=正在使用已校验的本地缓存：%1...
english.TaskInstallWinFsp=Recommended (GPLv3+FLOSS): Online download & install WinFsp 2.2 driver (primary zero-disk-write engine; select GPL/LGPL plugins above)
chinesesimplified.TaskInstallWinFsp=推荐（GPLv3+FLOSS）：在线下载并安装 WinFsp 2.2 驱动（首选零盘写入主引擎；需勾选上方 GPL/LGPL 插件）
english.TaskInstallWinFspBundled=Recommended (GPLv3+FLOSS): Install built-in official WinFsp 2.2 driver (offline, primary zero-disk-write engine)
chinesesimplified.TaskInstallWinFspBundled=推荐（GPLv3+FLOSS）：安装内置官方 WinFsp 2.2 驱动（离线免下载，首选零盘写入主引擎）
english.TaskWinFspLatest=WinFsp driver (already up to date: %1)
chinesesimplified.TaskWinFspLatest=WinFsp 驱动（已安装最新版 %1）
english.TaskWinFspUpdate=Recommended: Update WinFsp driver (%1 -> %2)
chinesesimplified.TaskWinFspUpdate=推荐：更新 WinFsp 驱动（%1 -> %2）
english.TaskInstallDokany=Optional (LGPL-3.0): Online download & install Dokany 2.3.1 driver (secondary fallback engine)
chinesesimplified.TaskInstallDokany=可选（LGPL-3.0）：在线下载并安装 Dokany 2.3.1 驱动（备选引擎）
english.TaskInstallDokanyBundled=Optional (LGPL-3.0): Install built-in official Dokany 2.3.1 driver (offline, secondary fallback engine)
chinesesimplified.TaskInstallDokanyBundled=可选（LGPL-3.0）：安装内置官方 Dokany 2.3.1 驱动（离线免下载，备选引擎）
english.TaskDokanyLatest=Dokany 2 driver (already up to date: %1)
chinesesimplified.TaskDokanyLatest=Dokany 2 驱动（已安装最新版 %1）
english.TaskDokanyUpdate=Optional: Update Dokany 2 driver (%1 -> %2)
chinesesimplified.TaskDokanyUpdate=可选：更新 Dokany 2 驱动（%1 -> %2）
english.DriverRebootHint=The driver installation succeeded, and Windows requested a reboot (code 3010) to activate the new driver.%nPlease reboot when convenient to finalize driver activation.
chinesesimplified.DriverRebootHint=驱动已安装成功，Windows 需要重启一次（退出码 3010）以激活新版驱动。%n请在方便时重启计算机以完成驱动激活。
english.BundledWinFspHashMismatch=Built-in winfsp-2.2.26323.msi SHA-256 verification failed; skipped driver installation for safety.
chinesesimplified.BundledWinFspHashMismatch=内置 winfsp-2.2.26323.msi 的 SHA-256 校验未通过，已出于安全原因跳过驱动安装。
english.BundledDokanyHashMismatch=Built-in Dokan_x64.msi SHA-256 verification failed; skipped driver installation for safety.
chinesesimplified.BundledDokanyHashMismatch=内置 Dokan_x64.msi 的 SHA-256 校验未通过，已出于安全原因跳过驱动安装。
english.RunRestartExplorer=Restart Windows Explorer to activate the updated context menu immediately (closes open folder windows)
chinesesimplified.RunRestartExplorer=重新启动 Windows 资源管理器以立即启用新版右键菜单（将关闭当前打开的文件夹窗口）
english.RunDoctor=Run plyfs doctor to verify environment readiness
chinesesimplified.RunDoctor=运行 plyfs doctor 检查运行环境状态
english.ShortcutSettings=PlyFS Settings
chinesesimplified.ShortcutSettings=PlyFS 设置
english.ExistingInstallPrefix=Existing installation detected: PlyFS
chinesesimplified.ExistingInstallPrefix=检测到已安装版本：PlyFS
english.ExistingInstallSuffix=. Continuing will upgrade or repair this installation.
chinesesimplified.ExistingInstallSuffix=。继续安装将直接覆盖升级或修复当前安装。
english.DetectedDriversTitle=Detected mount drivers on this PC:
chinesesimplified.DetectedDriversTitle=当前计算机已检测到的挂载驱动：
english.DriverWinFsp=  - WinFsp (recommended primary engine, GPLv3+FLOSS):
chinesesimplified.DriverWinFsp=  - WinFsp（推荐主引擎，GPLv3+FLOSS）：
english.DriverDokany=  - Dokany 2 (optional secondary engine, LGPL):
chinesesimplified.DriverDokany=  - Dokany 2（可选备选引擎，LGPL）：
english.DriverProjFs=  - Windows ProjFS (built-in fallback / validation):
chinesesimplified.DriverProjFs=  - Windows ProjFS（系统内置，兜底/技术验证）：
english.StatusReady=Enabled
chinesesimplified.StatusReady=已开启
english.StatusNotEnabledAuto=Not enabled (optional)
chinesesimplified.StatusNotEnabledAuto=未开启（可选）
english.StatusNotEnabledAdmin=Not enabled (requires Admin)
chinesesimplified.StatusNotEnabledAdmin=未开启（需要管理员权限）
english.StatusInstalled=Installed
chinesesimplified.StatusInstalled=已安装
english.StatusLatest=Up to date (%1)
chinesesimplified.StatusLatest=已安装最新版 (%1)
english.StatusOutdated=Installed %1 (update to %2 available)
chinesesimplified.StatusOutdated=已安装旧版 %1（可更新至 %2）
english.StatusNotInstalled=Not installed
chinesesimplified.StatusNotInstalled=未安装
english.ReparseDirError1=The selected installation path passes through a symbolic link or directory junction:
chinesesimplified.ReparseDirError1=所选安装路径经过了符号链接或目录联接（Reparse Point）：
english.ReparseDirError2=For security reasons, PlyFS Windows Service refuses to launch workers from symbolic link or junction paths.%nPlease select the real physical drive path directly (for example, C:\Program Files\PlyFS or D:\PlyFS).
chinesesimplified.ReparseDirError2=出于安全原因，PlyFS Windows 服务拒绝从符号链接或目录联接路径启动工作进程。%n请直接选择真实物理磁盘路径（例如 C:\Program Files\PlyFS 或 D:\PlyFS）。
english.StepFailedSuffix=failed (exit code:
chinesesimplified.StepFailedSuffix=失败（退出码：
english.StepFailedCmd=Command:
chinesesimplified.StepFailedCmd=命令：
english.StepFailedHint=Core CLI files remain installed. Run `plyfs doctor` in a terminal to diagnose.
chinesesimplified.StepFailedHint=核心 CLI 文件已安装。请在终端运行 `plyfs doctor` 排查环境状态。
english.StepEnableProjFs=Enabling built-in Windows ProjFS (Client-ProjFS)...
chinesesimplified.StepEnableProjFs=正在启用 Windows 内置 ProjFS (Client-ProjFS)...
english.StepDownloadGpl=Downloading optional GPL/LGPL plugins...
chinesesimplified.StepDownloadGpl=正在下载可选 GPL/LGPL 插件...
english.StepVerifySvcRoot=Verifying PlyFS Windows Service security root...
chinesesimplified.StepVerifySvcRoot=正在校验 PlyFS Windows 服务安全根目录...
english.StepStageSvc=Staging minimal PlyFS Windows Service runtime under Common Files...
chinesesimplified.StepStageSvc=正在将 PlyFS Windows 服务最小运行时部署至 Common Files...
english.StepInstallSvc=Installing PlyFS Windows Service...
chinesesimplified.StepInstallSvc=正在安装 PlyFS Windows 服务...
english.StepBootstrapCarrier=Initializing PlyFS mount carrier...
chinesesimplified.StepBootstrapCarrier=正在初始化 PlyFS 挂载载体...
english.StepStartSvc=Starting PlyFS Windows Service...
chinesesimplified.StepStartSvc=正在启动 PlyFS Windows 服务...
english.StepSmokeCheck=Verifying PlyFS startup health (plyfs doctor --smoke)...
chinesesimplified.StepSmokeCheck=正在执行 PlyFS 启动自检（plyfs doctor --smoke）...
english.UpgradeRollbackSucceeded=Post-upgrade startup check (plyfs doctor --smoke) failed (exit code %1).%n%nPrevious binaries have been automatically restored from prev-version\. Please report this issue before retrying the upgrade.
chinesesimplified.UpgradeRollbackSucceeded=升级后启动自检（plyfs doctor --smoke）失败（退出码 %1）。%n%n已自动从 prev-version\ 恢复升级前的版本。请在重试升级前反馈此问题。
english.UpgradeRollbackFailed=Post-upgrade startup check (plyfs doctor --smoke) failed (exit code %1), and automatic rollback from prev-version\ did not complete cleanly.%n%nYour previous binaries remain backed up in:%n%2
chinesesimplified.UpgradeRollbackFailed=升级后启动自检（plyfs doctor --smoke）失败（退出码 %1），且从 prev-version\ 自动回滚未完全成功。%n%n升级前的备份仍保留在：%n%2
english.StepRegisterShell=Registering Explorer context menu (migrating legacy entries if present)...
chinesesimplified.StepRegisterShell=正在注册资源管理器右键菜单（如有旧版注册将自动迁移）...
english.StepInstallWinFsp=Installing/updating WinFsp 2.2 driver (primary zero-write engine)...
chinesesimplified.StepInstallWinFsp=正在安装/更新 WinFsp 2.2 驱动（首选零写入主引擎）...
english.StepInstallDokany=Installing/updating optional Dokany 2.3.1 driver...
chinesesimplified.StepInstallDokany=正在安装/更新可选 Dokany 2.3.1 驱动...
english.StepRemoveOldDokany=Removing legacy Dokany 2.x driver before upgrading to 2.3.1...
chinesesimplified.StepRemoveOldDokany=正在卸载旧版 Dokany 2.x 驱动以准备升级至 2.3.1...
english.DokanyOldUninstallRebootHint=Legacy Dokany 2.x driver was uninstalled, but Windows requires a reboot to release the old kernel driver before Dokany 2.3.1 can be installed.%n%nPlease reboot Windows and run the installer (or `winget install Dokan-dev.Dokany`) again to install Dokany 2.3.1. PlyFS already works immediately with WinFsp.
chinesesimplified.DokanyOldUninstallRebootHint=已卸载旧版 Dokany 2.x 驱动，但 Windows 需要重启以释放旧内核驱动后才能安装 Dokany 2.3.1。%n%n请重启电脑后再次运行安装程序（或运行 `winget install Dokan-dev.Dokany`）完成 Dokany 2.3.1 安装。重启前 PlyFS 已可直接通过 WinFsp 正常工作。
english.DokanyUpgradeConflictHint=Dokany 2.3.1 MSI returned exit code 1603 because an existing Dokany driver installed by another installer is still present or pending reboot.%n%nPlease uninstall the older "Dokan Library" entry in Windows Settings > Apps, reboot if prompted, and retry. PlyFS core and WinFsp are unaffected.
chinesesimplified.DokanyUpgradeConflictHint=Dokany 2.3.1 安装包返回退出码 1603：检测到旧版 Dokany 驱动仍由其他安装程序保留或等待重启释放。%n%n请在「Windows 设置 → 应用」中卸载旧版 “Dokan Library”，按提示重启后再重试安装。PlyFS 核心与 WinFsp 主引擎不受影响。
english.StepApplyGpl=Applying verified GPL/LGPL plugins...
chinesesimplified.StepApplyGpl=正在应用已校验的 GPL/LGPL 扩展插件...
english.DownloadPageTitle=Downloading Optional Components
chinesesimplified.DownloadPageTitle=正在在线下载可选组件
english.DownloadPageDesc=Downloading and verifying selected optional components (SHA-256 verified with mirror fallback)...
chinesesimplified.DownloadPageDesc=正在下载并校验所选可选组件（内置 SHA-256 校验与镜像源自动回退）...
english.DownloadAttemptDesc=Downloading %1 — Source: %2 (%3/%4)
chinesesimplified.DownloadAttemptDesc=正在在线下载 %1 — 来源：%2（%3/%4）
english.DownloadDirectLabel=github.com (direct)
chinesesimplified.DownloadDirectLabel=github.com（直连）
english.DownloadMirrorListFetching=Checking optional mirror configuration...
chinesesimplified.DownloadMirrorListFetching=正在检查可选镜像源配置...
english.DownloadChecksumFetching=Fetching SHA-256 checksum for %1...
chinesesimplified.DownloadChecksumFetching=正在获取 %1 的 SHA-256 校验码...
english.DownloadChecksumFailed=Unable to retrieve SHA-256 checksum from GitHub or mirrors (version v{#MyAppVersion} may not be published yet, or network unreachable)
chinesesimplified.DownloadChecksumFailed=无法从 GitHub 或镜像站获取 SHA-256 校验码（版本 v{#MyAppVersion} 可能尚未发布，或网络不可达）
english.DownloadChecksumMismatch=Mirror SHA-256 mismatch (%1 vs %2)
chinesesimplified.DownloadChecksumMismatch=镜像站 SHA-256 校验码不一致（%1 与 %2）
english.DownloadGplName=GPL/LGPL Plugins (v{#MyAppVersion})
chinesesimplified.DownloadGplName=GPL/LGPL 扩展插件 (v{#MyAppVersion})
english.DownloadWinFspName=WinFsp 2.2 Driver
chinesesimplified.DownloadWinFspName=WinFsp 2.2 驱动
english.DownloadDokanyName=Dokany 2.3.1 Driver
chinesesimplified.DownloadDokanyName=Dokany 2.3.1 驱动
english.DownloadPartialFailHeader=The following optional online components could not be downloaded from any source:
chinesesimplified.DownloadPartialFailHeader=以下可选在线组件在全部下载源均下载失败：
english.DownloadPartialFailFooter=PlyFS core (with built-in Windows ProjFS) does not require these downloads.%nYou can also retry later or pass /MIRROR=https://your-mirror/ to the installer.%n%nClick Yes to continue installing PlyFS core, or No to go back.
chinesesimplified.DownloadPartialFailFooter=PlyFS 核心功能（基于 Windows 内置 ProjFS）不依赖上述可选下载。%n您也可以稍后手动安装，或在启动安装程序时传入 /MIRROR=https://你的镜像站/。%n%n单击“是”继续安装 PlyFS 核心，或单击“否”返回上一页。
english.UninstallActiveMountsHeader=The following PlyFS / CowGit mounted directories were detected:
chinesesimplified.UninstallActiveMountsHeader=检测到以下 PlyFS / CowGit 挂载目录：
english.UninstallActiveMountsMore=  ... and %1 more mounted director(ies)
chinesesimplified.UninstallActiveMountsMore=  ……以及另外 %1 个挂载目录
english.UninstallActiveMountsFooter=Before uninstalling, PlyFS will gracefully unmount all of them, clean up virtual directory placeholders, and remove pinned mount entries.%nPlease save and close any applications currently accessing these folders.%n%nUnmount them and continue uninstalling PlyFS?
chinesesimplified.UninstallActiveMountsFooter=卸载前将自动优雅卸载上述全部挂载、清理虚拟目录占位，并移除固定挂载配置。%n请先保存并关闭正在访问这些目录的程序，以免目录被占用。%n%n是否卸载这些挂载并继续卸载 PlyFS？
english.UninstallManagedReposHeader=The following CowGit managed repositories (Geek Mode) were also detected:
chinesesimplified.UninstallManagedReposHeader=同时检测到以下 CowGit 托管仓库（极客模式）：
english.UninstallManagedReposNote=Your Git data inside `.cowgit/` is NEVER deleted on uninstall, but after uninstalling PlyFS these directories will show `_COWGIT_NOT_MOUNTED.txt` until you reinstall PlyFS or run `cowgit restore <path>` beforehand.
chinesesimplified.UninstallManagedReposNote=卸载绝不会删除 `.cowgit/` 中的任何 Git 数据，但卸载后上述目录将显示 `_COWGIT_NOT_MOUNTED.txt`，直到重新安装 PlyFS 或事先运行 `cowgit restore <目录>` 还原为标准 Git 仓库。
english.UninstallConfirm2=Second confirmation: Active mounts or CowGit managed repositories are still present.%n%nAre you sure you want to unmount them and proceed with uninstalling PlyFS now?
chinesesimplified.UninstallConfirm2=二次确认：当前仍存在活跃挂载或未还原的 CowGit 托管仓库。%n%n确定要立即卸载上述挂载并继续卸载 PlyFS 吗？
english.UninstallCowLayersHeader=The following writable CoW overlay paths (plyfs --cow / .slab) were found in recent history:
chinesesimplified.UninstallCowLayersHeader=同时检测到以下近期使用过的可写叠加层（plyfs --cow / .slab）：
english.UninstallCowLayersNote=Uninstalling PlyFS NEVER deletes your write layers. You can export them anytime with `plyfs cow salvage <path> -o <dir>` or keep these paths for later.
chinesesimplified.UninstallCowLayersNote=卸载软件绝不会删除您的任何写层数据；建议记住上述路径，或随时使用 `plyfs cow salvage <路径> -o <导出目录>` 免驱动导出。
english.UninstallKeepMetadataPrompt=Keep PlyFS configuration, unmount history, and recovery metadata in %LOCALAPPDATA%\PlyFS?%n%nRecommended (Yes): Takes only a few KB and lets you quickly recover prior mounts after reinstalling or using portable rescue tools.
chinesesimplified.UninstallKeepMetadataPrompt=是否保留 %LOCALAPPDATA%\PlyFS 中的配置、卸载日志与恢复元数据？%n%n推荐选择“是”：仅占用极少空间，方便后续重装或使用免安装救援工具一键找回历史挂载与写层。
english.UpgradeActiveMountsHeader=This upgrade requires stopping the service or updating a kernel driver, which will disconnect the following active mounted directories:
chinesesimplified.UpgradeActiveMountsHeader=本次升级需要重启服务或更新内核驱动，将导致以下正在使用的挂载目录暂时断开：
english.UpgradeActiveMountsChoice=Choose how you want to proceed:%n  • YES (Recommended): Keep all active mounts running undisturbed and automatically apply this upgrade on next Windows reboot.%n  • NO: Gracefully unmount the listed directories now and upgrade immediately (requires second confirmation).%n  • CANCEL: Go back without making changes.
chinesesimplified.UpgradeActiveMountsChoice=请选择升级方式：%n  • 是（推荐）：保持当前正在读写的挂载不断线，在下次重启电脑后自动实装本次升级。%n  • 否：立即优雅卸载上述挂载并立刻升级（需二次确认）。%n  • 取消：返回上一页，不做任何更改。
english.UpgradeUnmountConfirm2=Second confirmation: Proceeding now will gracefully unmount the listed active directories before upgrading.%nPlease save open files and close terminals/editors inside those paths.%n%nContinue with immediate unmount and upgrade?
chinesesimplified.UpgradeUnmountConfirm2=二次确认：立即升级将先优雅卸载上述活跃挂载目录。%n请确认已保存文件并退出位于挂载目录内的终端或编辑器。%n%n确定立即卸载并开始升级吗？
english.UpgradeStagedOnRebootDone=Upgrade scheduled for next Windows reboot.%n%nAll current mounted directories remain active and untouched. After rebooting, the staged installer will run automatically before mounts resume.
chinesesimplified.UpgradeStagedOnRebootDone=已将本次升级暂存为「重启后自动实装」。%n%n您当前正在使用的挂载目录完全不受影响。下次重启 Windows 后，安装程序将自动启动并完成升级。
english.UpgradeUnmountBlockedError=Could not gracefully unmount one or more active CowGit directories (files or shells are still open inside them).%n%nUpgrade was aborted safely without touching your files. Please close the occupying apps or choose "Schedule on next reboot".
chinesesimplified.UpgradeUnmountBlockedError=无法优雅卸载部分活跃 CowGit 目录（仍有程序或终端占用目录句柄）。%n%n为保护数据，本次升级已安全中止且未修改任何文件。请关闭占用程序后重试，或选择「重启后自动实装」。
english.MountTagTemp=temporary
chinesesimplified.MountTagTemp=临时
english.MountTagPersistent=persistent
chinesesimplified.MountTagPersistent=固定
english.WineUnsupportedError=Wine compatibility layer detected.%n%nPlyFS for Windows relies on Windows kernel filesystem drivers (ProjFS / Dokany 2 / WinFsp) and cannot mount under Wine or Proton.%n%nPlease install the native Linux FUSE3 or macOS Universal build directly on your host OS:%n  curl -fsSL https://plyfs.github.io/install.sh | sh%n%n(On Linux/Steam Deck, mount your image on the host with native PlyFS and point Wine/Proton at the mounted directory.)
chinesesimplified.WineUnsupportedError=检测到当前运行在 Wine 兼容层环境下。%n%nPlyFS Windows 版依赖 Windows 内核级文件系统驱动（ProjFS / Dokany 2 / WinFsp），无法在 Wine 或 Proton 中完成挂载。%n%n请直接在宿主机安装原生 Linux FUSE3 或 macOS Universal 版本：%n  curl -fsSL https://plyfs.github.io/install.sh | sh%n%n（如需在 Linux / Steam Deck 的 Proton 中运行镜像内游戏，请用宿主机原生 PlyFS 挂载后将挂载目录提供给 Wine/Proton。）

[Tasks]
Name: "addpath"; Description: "{cm:TaskAddPath}"
Name: "cowgitshim"; Description: "{cm:TaskCowgitShim}"; Flags: unchecked
Name: "installservice"; Description: "{cm:TaskInstallService}"; Check: IsAdminInstallMode
Name: "registershell"; Description: "{cm:TaskRegisterShell}"; Check: IsAdminInstallMode
Name: "gplplugins"; Description: "{cm:TaskGplPlugins}"; Check: ShouldOfferGplDownload; Flags: unchecked
#if MyBundledWinFspMsi == "1"
Name: "installwinfsp"; Description: "{cm:TaskInstallWinFspBundled}"
#else
Name: "installwinfsp"; Description: "{cm:TaskInstallWinFsp}"; Flags: unchecked
#endif
#if MyBundledDokanyMsi == "1"
Name: "installdokany"; Description: "{cm:TaskInstallDokanyBundled}"; Flags: unchecked
#else
Name: "installdokany"; Description: "{cm:TaskInstallDokany}"; Flags: unchecked
#endif
Name: "enableprojfs"; Description: "{cm:TaskEnableProjFs}"; Flags: unchecked
Name: "updatecheck"; Description: "{cm:TaskUpdateCheck}"
Name: "autoupdate"; Description: "{cm:TaskAutoUpdate}"; Check: IsAdminInstallMode; Flags: unchecked

[Files]
Source: "{#MyStageDir}\*"; DestDir: "{app}"; Excludes: "prereq\Dokan_x64.msi,prereq\winfsp-2.2.26323.msi"; Flags: ignoreversion recursesubdirs createallsubdirs restartreplace uninsrestartdelete
Source: "download-gpl-plugins.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "install-driver-prereq.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "restart-explorer.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
#if MyBundledWinFspMsi == "1"
; Official unmodified signed winfsp-2.2.26323.msi (GPLv3 with FLOSS Exception;
; WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, https://github.com/winfsp/winfsp).
; Bundled only in open-source Full-GPL installers and extracted on demand when install/upgrade is selected.
Source: "{#MyWinFspMsiPath}"; DestName: "winfsp-2.2.26323.msi"; Flags: dontcopy
#endif
#if MyBundledDokanyMsi == "1"
; Official unmodified WHQL-signed Dokan_x64.msi (LGPL-3.0); extracted on demand only when selected.
Source: "{#MyDokanyMsiPath}"; DestName: "Dokan_x64.msi"; Flags: dontcopy
#endif

[Icons]
Name: "{autoprograms}\PlyFS\{cm:ShortcutSettings}"; Filename: "{app}\bin\plyfs-shell-open.exe"; Parameters: "--settings"; WorkingDir: "{app}\bin"

[Run]
; Detach Explorer restart from Inno Setup's RedirectionGuard process tree via Task Scheduler
; so the restarted explorer.exe runs as the original interactive user with RedirectionTrust=0.
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\scripts\restart-explorer.ps1"" -RestartExplorer"; Description: "{cm:RunRestartExplorer}"; Check: ShouldOfferRestartExplorer; Flags: postinstall unchecked nowait skipifsilent runhidden
Filename: "cmd.exe"; Parameters: "/c ""chcp 65001 >nul && ""{app}\bin\plyfs.exe"" doctor && echo. && pause"""; Description: "{cm:RunDoctor}"; Flags: postinstall unchecked nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\bin\plugins"
Type: files; Name: "{app}\bin\*.plyfs-old.*"
Type: filesandordirs; Name: "{app}\licenses"
Type: files; Name: "{app}\THIRD_PARTY_NOTICES.txt"
Type: files; Name: "{app}\release-manifest.json"
Type: files; Name: "{app}\release-manifest.json.sha256"

[Code]
const
  PLYFS_ATTR_REPARSE_POINT = $00000400;
  PLYFS_INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
  PLYFS_GENERIC_WRITE = $40000000;
  PLYFS_OPEN_EXISTING = 3;
  PLYFS_FILE_ATTRIBUTE_NORMAL = $00000080;
  PLYFS_INVALID_HANDLE_VALUE = $FFFFFFFF;
  PLYFS_MOVEFILE_REPLACE_EXISTING = $00000001;
  PLYFS_MOVEFILE_DELAY_UNTIL_REBOOT = $00000004;
  PLYFS_ERROR_ACCESS_DENIED = 5;
  PLYFS_ERROR_SHARING_VIOLATION = 32;
  PLYFS_ERROR_LOCK_VIOLATION = 33;
  APP_UNINSTALL_KEY = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8D6B5E2E-2E3D-4B21-A53F-98C47B6B7C11}_is1';
  WINFSP_MSI_URL = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi';
  WINFSP_MSI_SHA256 = '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19';
  WINFSP_MSI_FILE = 'winfsp-2.2.26323.msi';
  WINFSP_TARGET_MAJ = 2;
  WINFSP_TARGET_MIN = 2;
  WINFSP_TARGET_BLD = 26323;
  WINFSP_TARGET_REV = 0;
  WINFSP_TARGET_VER_STR = '2.2.26323';
  DOKANY_MSI_URL = 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/Dokan_x64.msi';
  DOKANY_MSI_SHA256 = '69ff8cb37bfec3a75921c85ffd1c6370b50a9ec4ecef2cf3a009d488dcbf5465';
  DOKANY_MSI_FILE = 'Dokan_x64.msi';
  DOKANY_TARGET_MAJ = 2;
  DOKANY_TARGET_MIN = 3;
  DOKANY_TARGET_BLD = 1;
  DOKANY_TARGET_REV = 1000;
  DOKANY_TARGET_VER_STR = '2.3.1.1000';
  GPL_RELEASE_BASE_URL = 'https://github.com/plyfs/plyfs/releases/download/v{#MyAppVersion}';
  GPL_TARXZ_PINNED_SHA256 = '{#MyGplTarXzSha256}';
  GPL_ZIP_PINNED_SHA256 = '{#MyGplZipSha256}';
  BUNDLED_GPL_PLUGINS = {#MyBundledGplPlugins} = 1;
  BUNDLED_WINFSP_MSI = {#MyBundledWinFspMsi} = 1;
  BUNDLED_DOKANY_MSI = {#MyBundledDokanyMsi} = 1;
  DEFAULT_MIRRORS_JSON_URL = 'https://plyfs.github.io/mirrors.json';

var
  GUninstallRenamedLocked: Boolean;
  GUpgradeBackupCreated: Boolean;
  GUpgradeBackupDir: string;
  GUninstallKeepMetadata: Boolean;
  GInstallReplacedLockedShell: Boolean;
  GDriverRebootRequired: Boolean;
  GUpgradeImmediateUnmount: Boolean;
  GDownloadPage: TDownloadWizardPage;
  GPreDownloadedGplPath: string;
  GPreDownloadedGplSha: string;
  GPreDownloadedWinFspPath: string;
  GPreDownloadedDokanyPath: string;
  GTaskIdxWinFsp: Integer;
  GTaskIdxDokany: Integer;
  GTaskIdxProjFs: Integer;
  GTaskIdxCowgitShim: Integer;
  GTaskIdxGplPlugins: Integer;
  GTaskShimInitialized: Boolean;

function GetFileAttributesW(lpFileName: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function CreateFileW(lpFileName: string; dwDesiredAccess, dwShareMode,
  lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
  hTemplateFile: Cardinal): Cardinal;
  external 'CreateFileW@kernel32.dll stdcall';

function CloseHandle(hObject: Cardinal): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

function MoveFileExRename(lpExistingFileName, lpNewFileName: string; dwFlags: Cardinal): BOOL;
  external 'MoveFileExW@kernel32.dll stdcall';

function MoveFileExDeleteOnReboot(lpExistingFileName: string; lpNewFileName, dwFlags: Cardinal): BOOL;
  external 'MoveFileExW@kernel32.dll stdcall';

function GetTickCount(): Cardinal;
  external 'GetTickCount@kernel32.dll stdcall';

function MultiByteToWideChar(CodePage: Cardinal; dwFlags: Cardinal;
  lpMultiByteStr: AnsiString; cbMultiByte: Integer;
  lpWideCharStr: string; cchWideChar: Integer): Integer;
  external 'MultiByteToWideChar@kernel32.dll stdcall';

function GetModuleHandleW(lpModuleName: string): Cardinal;
  external 'GetModuleHandleW@kernel32.dll stdcall';

function GetProcAddress(hModule: Cardinal; lpProcName: AnsiString): Cardinal;
  external 'GetProcAddress@kernel32.dll stdcall';

function IsRunningUnderWine(): Boolean;
var
  NtDll: Cardinal;
begin
  Result := False;
  NtDll := GetModuleHandleW('ntdll.dll');
  if NtDll <> 0 then
    Result := (GetProcAddress(NtDll, 'wine_get_version') <> 0);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if IsRunningUnderWine() then begin
    SuppressibleMsgBox(CustomMessage('WineUnsupportedError'), mbCriticalError, MB_OK, IDOK);
    Result := False;
  end;
end;

function IsProjFsReady(): Boolean;
var
  StartVal: Cardinal;
begin
  Result := False;
  if not FileExists(ExpandConstant('{sys}\ProjectedFSLib.dll')) then
    Exit;
  if not FileExists(ExpandConstant('{sys}\drivers\prjflt.sys')) then
    Exit;
  if not RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\prjflt') then
    Exit;
  if RegQueryDWordValue(HKLM, 'SYSTEM\CurrentControlSet\Services\prjflt', 'Start', StartVal) then begin
    if StartVal = 4 then
      Exit;
  end;
  Result := True;
end;

function CompareVer4(A1, A2, A3, A4, B1, B2, B3, B4: Word): Integer;
begin
  if A1 <> B1 then begin if A1 < B1 then Result := -1 else Result := 1; Exit; end;
  if A2 <> B2 then begin if A2 < B2 then Result := -1 else Result := 1; Exit; end;
  if A3 <> B3 then begin if A3 < B3 then Result := -1 else Result := 1; Exit; end;
  if A4 <> B4 then begin if A4 < B4 then Result := -1 else Result := 1; Exit; end;
  Result := 0;
end;

function FindWinFspDllPath(): string;
var
  P: string;
begin
  Result := '';
  P := ExpandConstant('{commonpf64}\WinFsp\bin\winfsp-x64.dll');
  if FileExists(P) then begin Result := P; Exit; end;
  P := ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-x64.dll');
  if FileExists(P) then begin Result := P; Exit; end;
  P := ExpandConstant('{sys}\winfsp-x64.dll');
  if FileExists(P) then begin Result := P; Exit; end;
end;

function GetWinFspInstalledVersion(var VerStr: string; var Maj, Min, Bld, Rev: Word): Boolean;
var
  P: string;
  MS, LS: Cardinal;
begin
  Result := False;
  VerStr := '';
  Maj := 0; Min := 0; Bld := 0; Rev := 0;
  P := FindWinFspDllPath();
  if P = '' then
    Exit;
  if GetVersionNumbers(P, MS, LS) then begin
    Maj := MS shr 16;
    Min := MS and $FFFF;
    Bld := LS shr 16;
    Rev := LS and $FFFF;
    VerStr := Format('%d.%d.%d', [Maj, Min, Bld]);
    Result := True;
  end;
end;

function IsWinFspInstalled(): Boolean;
begin
  Result := FindWinFspDllPath() <> '';
end;

function IsWinFspUpToDate(): Boolean;
var
  VerStr: string;
  Maj, Min, Bld, Rev: Word;
begin
  Result := False;
  if not GetWinFspInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Exit;
  Result := CompareVer4(Maj, Min, Bld, Rev,
    WINFSP_TARGET_MAJ, WINFSP_TARGET_MIN, WINFSP_TARGET_BLD, WINFSP_TARGET_REV) >= 0;
end;

function IsWinFspUpgradable(): Boolean;
begin
  Result := IsWinFspInstalled() and (not IsWinFspUpToDate());
end;

function FindDokanyVersionFilePath(): string;
var
  P: string;
begin
  Result := '';
  P := ExpandConstant('{sys}\drivers\dokan2.sys');
  if FileExists(P) then begin Result := P; Exit; end;
  P := ExpandConstant('{sys}\dokan2.dll');
  if FileExists(P) then begin Result := P; Exit; end;
end;

function GetDokanyInstalledVersion(var VerStr: string; var Maj, Min, Bld, Rev: Word): Boolean;
var
  P: string;
  MS, LS: Cardinal;
begin
  Result := False;
  VerStr := '';
  Maj := 0; Min := 0; Bld := 0; Rev := 0;
  P := FindDokanyVersionFilePath();
  if P = '' then
    Exit;
  if GetVersionNumbers(P, MS, LS) then begin
    Maj := MS shr 16;
    Min := MS and $FFFF;
    Bld := LS shr 16;
    Rev := LS and $FFFF;
    VerStr := Format('%d.%d.%d.%d', [Maj, Min, Bld, Rev]);
    Result := True;
  end;
end;

function IsDokanyInstalled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\dokan2.dll')) or
            FileExists(ExpandConstant('{sys}\drivers\dokan2.sys'));
end;

function IsDokanyUpToDate(): Boolean;
var
  VerStr: string;
  Maj, Min, Bld, Rev: Word;
begin
  Result := False;
  if not GetDokanyInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Exit;
  Result := CompareVer4(Maj, Min, Bld, Rev,
    DOKANY_TARGET_MAJ, DOKANY_TARGET_MIN, DOKANY_TARGET_BLD, DOKANY_TARGET_REV) >= 0;
end;

function IsDokanyUpgradable(): Boolean;
begin
  Result := IsDokanyInstalled() and (not IsDokanyUpToDate());
end;

function ShouldOfferEnableProjFs(): Boolean;
begin
  Result := IsAdminInstallMode and (not IsProjFsReady());
end;

function NeedWinFspDriver(): Boolean;
begin
  Result := (not IsWinFspInstalled()) or IsWinFspUpgradable();
end;

function NeedDokanyDriver(): Boolean;
begin
  Result := (not IsDokanyInstalled()) or IsDokanyUpgradable();
end;

function ShouldOfferRestartExplorer(): Boolean;
begin
  Result := GInstallReplacedLockedShell;
end;

function NormalizeMirrorPrefix(const Raw: string): string;
var
  S: string;
  I: Integer;
  Ch: Char;
begin
  Result := '';
  S := Trim(Raw);
  if (Length(S) < 11) or (Length(S) > 128) then
    Exit;
  if Lowercase(Copy(S, 1, 8)) <> 'https://' then
    Exit;
  for I := 1 to Length(S) do begin
    Ch := S[I];
    if (Ord(Ch) <= 32) or (Ch = '"') or (Ch = '''') or (Ch = '<') or (Ch = '>') then
      Exit;
  end;
  if S[Length(S)] <> '/' then
    S := S + '/';
  Result := S;
end;

function ExtractMirrorLabel(const Prefix: string): string;
var
  S: string;
  SlashPos: Integer;
begin
  if Prefix = '' then begin
    Result := CustomMessage('DownloadDirectLabel');
    Exit;
  end;
  S := Prefix;
  if Lowercase(Copy(S, 1, 8)) = 'https://' then
    S := Copy(S, 9, Length(S) - 8);
  SlashPos := Pos('/', S);
  if SlashPos > 1 then
    S := Copy(S, 1, SlashPos - 1);
  Result := S;
end;

function IsHexSha256(const S: string): Boolean;
var
  I: Integer;
  Ch: Char;
begin
  Result := False;
  if Length(S) <> 64 then
    Exit;
  for I := 1 to 64 do begin
    Ch := S[I];
    if not (((Ch >= '0') and (Ch <= '9')) or
            ((Ch >= 'a') and (Ch <= 'f')) or
            ((Ch >= 'A') and (Ch <= 'F'))) then
      Exit;
  end;
  Result := True;
end;

function ParseFirstSha256Token(const Body: string): string;
var
  S, Tok: string;
  I: Integer;
begin
  Result := '';
  S := Trim(Body);
  if Length(S) < 64 then
    Exit;
  Tok := '';
  for I := 1 to Length(S) do begin
    if Ord(S[I]) <= 32 then
      Break;
    Tok := Tok + S[I];
    if Length(Tok) > 64 then
      Exit;
  end;
  if IsHexSha256(Tok) then
    Result := Lowercase(Tok);
end;

function HttpGetTextShort(const Url: string; TimeoutMs: Integer; var Body: string): Boolean;
var
  Req: Variant;
begin
  Result := False;
  Body := '';
  try
    Req := CreateOleObject('WinHttp.WinHttpRequest.5.1');
    Req.SetTimeouts(TimeoutMs, TimeoutMs, TimeoutMs, TimeoutMs);
    Req.Open('GET', Url, False);
    Req.SetRequestHeader('User-Agent', 'PlyFS-Setup/{#MyAppVersion}');
    Req.Send;
    if Integer(Req.Status) = 200 then begin
      Body := String(Req.ResponseText);
      Result := True;
    end;
  except
    Result := False;
  end;
end;

procedure AddUniquePrefix(List: TStringList; const Prefix: string);
var
  I: Integer;
begin
  for I := 0 to List.Count - 1 do begin
    if CompareText(List.Strings[I], Prefix) = 0 then
      Exit;
  end;
  List.Add(Prefix);
end;

procedure LoadDynamicMirrors(List: TStringList);
var
  ConfigUrl, Body, Sub, Token, Norm: string;
  KeyPos, ArrStart, ArrEnd, P, Q, Added: Integer;
begin
  ConfigUrl := Trim(GetEnv('PLYFS_MIRRORS_URL'));
  if ConfigUrl = '' then
    ConfigUrl := DEFAULT_MIRRORS_JSON_URL;
  if Lowercase(Copy(ConfigUrl, 1, 8)) <> 'https://' then
    Exit;
  if not HttpGetTextShort(ConfigUrl, 2500, Body) then
    Exit;

  KeyPos := Pos('"github_mirrors"', Body);
  if KeyPos = 0 then
    Exit;
  Sub := Copy(Body, KeyPos, Length(Body) - KeyPos + 1);
  ArrStart := Pos('[', Sub);
  ArrEnd := Pos(']', Sub);
  if (ArrStart = 0) or (ArrEnd <= ArrStart) then
    Exit;
  Sub := Copy(Sub, ArrStart + 1, ArrEnd - ArrStart - 1);

  Added := 0;
  P := 1;
  while (P <= Length(Sub)) and (Added < 6) do begin
    if Sub[P] = '"' then begin
      Q := P + 1;
      while (Q <= Length(Sub)) and (Sub[Q] <> '"') do
        Q := Q + 1;
      if Q <= Length(Sub) then begin
        Token := Copy(Sub, P + 1, Q - P - 1);
        Norm := NormalizeMirrorPrefix(Token);
        if Norm <> '' then begin
          AddUniquePrefix(List, Norm);
          Added := Added + 1;
        end;
        P := Q + 1;
      end else
        Break;
    end else
      P := P + 1;
  end;
end;

function GetRequestedMirrorPrefix(): string;
var
  Raw: string;
begin
  Raw := Trim(ExpandConstant('{param:MIRROR|}'));
  if Raw = '' then
    Raw := Trim(GetEnv('PLYFS_MIRROR_PREFIX'));
  Result := NormalizeMirrorPrefix(Raw);
end;

function IsMirrorDisabled(): Boolean;
var
  Flag: string;
begin
  Flag := Trim(ExpandConstant('{param:NOMIRROR|}'));
  if Flag = '' then
    Flag := Trim(GetEnv('PLYFS_NO_MIRROR'));
  Result := (Flag = '1') or (Lowercase(Flag) = 'true');
end;

function BuildPsMirrorArgs(): string;
var
  Mirror: string;
begin
  Result := '';
  if IsMirrorDisabled() then begin
    Result := ' -NoMirror';
    Exit;
  end;
  Mirror := GetRequestedMirrorPrefix();
  if Mirror <> '' then
    Result := ' -MirrorPrefix "' + Mirror + '"';
end;

procedure BuildCandidatePrefixes(List: TStringList);
var
  UserMirror: string;
  PreferMirrorsFirst: Boolean;
begin
  List.Clear;
  if IsMirrorDisabled() then begin
    AddUniquePrefix(List, '');
    Exit;
  end;

  UserMirror := GetRequestedMirrorPrefix();
  if UserMirror <> '' then
    AddUniquePrefix(List, UserMirror);

  PreferMirrorsFirst := (ActiveLanguage = 'chinesesimplified');
  if (not PreferMirrorsFirst) and (UserMirror = '') then
    AddUniquePrefix(List, '');

  LoadDynamicMirrors(List);
  AddUniquePrefix(List, 'https://gh-proxy.org/');
  AddUniquePrefix(List, 'https://gh-proxy.com/');
  AddUniquePrefix(List, 'https://gh.ddlc.top/');
  AddUniquePrefix(List, 'https://hk.gh-proxy.com/');
  AddUniquePrefix(List, 'https://ghfast.top/');
  AddUniquePrefix(List, '');
end;

function OnNativeDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  if (ProgressMax > 0) and (Progress = ProgressMax) then
    Log(Format('Downloaded %s (%d bytes)', [FileName, Progress]));
  Result := True;
end;

function DownloadWithFallback(
  const DisplayName, CanonicalUrl, DestBaseName, ExpectedSha256: string;
  Prefixes: TStringList;
  var OutPath, OutError: string;
  var Aborted: Boolean): Boolean;
var
  I: Integer;
  Prefix, CandidateUrl, SourceLabel, TargetPath, CacheDir, CachePath: string;
begin
  Result := False;
  OutPath := '';
  OutError := '';
  Aborted := False;
  TargetPath := ExpandConstant('{tmp}\') + DestBaseName;
  CacheDir := ExpandConstant('{localappdata}\PlyFS\installer-cache');
  CachePath := CacheDir + '\' + DestBaseName;

  // Reuse verified local cache across retries / reinstalls when SHA-256 matches exactly.
  if IsHexSha256(ExpectedSha256) and FileExists(CachePath) then begin
    if Lowercase(GetSHA256OfFile(CachePath)) = Lowercase(ExpectedSha256) then begin
      GDownloadPage.Description := FmtMessage(CustomMessage('DownloadUsingCache'), [DisplayName]);
      if FileExists(TargetPath) then
        DeleteFile(TargetPath);
      if FileCopy(CachePath, TargetPath, False) then begin
        Log('Reused verified cached download: ' + CachePath);
        OutPath := TargetPath;
        Result := True;
        Exit;
      end;
    end else begin
      DeleteFile(CachePath);
    end;
  end;

  for I := 0 to Prefixes.Count - 1 do begin
    Prefix := Prefixes.Strings[I];
    CandidateUrl := Prefix + CanonicalUrl;
    SourceLabel := ExtractMirrorLabel(Prefix);
    GDownloadPage.Description := FmtMessage(CustomMessage('DownloadAttemptDesc'), [DisplayName, SourceLabel, IntToStr(I + 1), IntToStr(Prefixes.Count)]);

    if FileExists(TargetPath) then
      DeleteFile(TargetPath);

    GDownloadPage.Clear;
    GDownloadPage.Add(CandidateUrl, DestBaseName, ExpectedSha256);
    try
      GDownloadPage.Download;
      if FileExists(TargetPath) then begin
        if IsHexSha256(ExpectedSha256) and ForceDirectories(CacheDir) then
          FileCopy(TargetPath, CachePath, False);
        OutPath := TargetPath;
        Result := True;
        Exit;
      end;
    except
      if GDownloadPage.AbortedByUser then begin
        Aborted := True;
        Exit;
      end;
      OutError := SourceLabel + ': ' + GetExceptionMessage;
      Log('Download source failed: ' + OutError);
      if FileExists(TargetPath) then
        DeleteFile(TargetPath);
    end;
  end;
end;

function IsCowgitShimEnabled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{localappdata}\CowGit\shim\git.exe'));
end;

function HasAnyGplPluginsInstalled(const TargetDir: string): Boolean;
var
  PlugDir: string;
begin
  Result := False;
  if Trim(TargetDir) = '' then
    Exit;
  PlugDir := RemoveBackslashUnlessRoot(TargetDir) + '\bin\plugins';
  Result := FileExists(PlugDir + '\winfsp-frontend.dll') and
            FileExists(PlugDir + '\dwarfs-backend.dll');
end;

function IsGplPluginsInstalledForCurrentVersion(const TargetDir: string): Boolean;
var
  Dir, ManifestPath: string;
  Raw: AnsiString;
  Text: string;
begin
  Result := False;
  if not HasAnyGplPluginsInstalled(TargetDir) then
    Exit;
  Dir := RemoveBackslashUnlessRoot(TargetDir);
  ManifestPath := Dir + '\release-manifest.json';
  if not FileExists(ManifestPath) then
    ManifestPath := Dir + '\RELEASE-MANIFEST.json';
  if not FileExists(ManifestPath) then
    Exit;
  if not LoadStringFromFile(ManifestPath, Raw) then
    Exit;
  Text := Lowercase(string(Raw));
  Result := (Pos(Lowercase('{#MyAppVersion}'), Text) > 0) and
            ((Pos('full-gpl', Text) > 0) or (Pos('winfsp-frontend', Text) > 0));
end;

function ShouldOfferGplDownload(): Boolean;
begin
  Result := not BUNDLED_GPL_PLUGINS;
end;

function ResolveGplExpectedSha256(
  const DisplayName, CanonicalShaUrl, PinnedSha: string;
  Prefixes: TStringList;
  var OutSha, OutError: string): Boolean;
var
  I, MatchCount: Integer;
  Prefix, Body, Hex, FoundHex: string;
begin
  Result := False;
  OutSha := '';
  OutError := '';

  if IsHexSha256(PinnedSha) then begin
    OutSha := Lowercase(PinnedSha);
    Result := True;
    Exit;
  end;

  GDownloadPage.Description := FmtMessage(CustomMessage('DownloadChecksumFetching'), [DisplayName]);

  // Prefer authoritative direct GitHub first for the tiny .sha256 checksum.
  if HttpGetTextShort(CanonicalShaUrl, 4000, Body) then begin
    Hex := ParseFirstSha256Token(Body);
    if Hex <> '' then begin
      OutSha := Hex;
      Result := True;
      Exit;
    end;
  end;

  // Fallback to mirrors, cross-checking across two distinct mirrors when available.
  FoundHex := '';
  MatchCount := 0;
  for I := 0 to Prefixes.Count - 1 do begin
    Prefix := Prefixes.Strings[I];
    if Prefix = '' then
      Continue;
    if HttpGetTextShort(Prefix + CanonicalShaUrl, 5000, Body) then begin
      Hex := ParseFirstSha256Token(Body);
      if Hex <> '' then begin
        if FoundHex = '' then begin
          FoundHex := Hex;
          MatchCount := 1;
        end else if FoundHex = Hex then begin
          MatchCount := MatchCount + 1;
          Break;
        end else begin
          OutError := FmtMessage(CustomMessage('DownloadChecksumMismatch'), [FoundHex, Hex]);
          Exit;
        end;
      end;
    end;
  end;

  if FoundHex <> '' then begin
    OutSha := FoundHex;
    Result := True;
    Exit;
  end;

  OutError := CustomMessage('DownloadChecksumFailed');
end;

function RunOnlineDownloadsBeforeInstall(): Boolean;
var
  WantGpl, WantWinFsp, WantDokany: Boolean;
  Prefixes: TStringList;
  Failures, ErrMsg, ShaHex, DlPath: string;
  Aborted, GplOk: Boolean;
  TarXzName, ZipName, TarXzUrl, ZipUrl: string;
begin
  Result := True;
  GPreDownloadedGplPath := '';
  GPreDownloadedGplSha := '';
  GPreDownloadedWinFspPath := '';
  GPreDownloadedDokanyPath := '';

  if WizardSilent then
    Exit;

  WantGpl := ShouldOfferGplDownload() and
             (not IsGplPluginsInstalledForCurrentVersion(WizardDirValue)) and
             WizardIsTaskSelected('gplplugins');
  WantWinFsp := (not BUNDLED_WINFSP_MSI) and NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp');
  WantDokany := (not BUNDLED_DOKANY_MSI) and NeedDokanyDriver() and WizardIsTaskSelected('installdokany');
  if (not WantGpl) and (not WantWinFsp) and (not WantDokany) then
    Exit;

  Prefixes := TStringList.Create;
  Failures := '';
  Aborted := False;
  try
    GDownloadPage.Caption := CustomMessage('DownloadPageTitle');
    GDownloadPage.Description := CustomMessage('DownloadMirrorListFetching');
    GDownloadPage.Show;
    try
      BuildCandidatePrefixes(Prefixes);

      if WantGpl and (not Aborted) then begin
        GplOk := False;
        TarXzName := 'plyfs-windows-x64-full-gpl-{#MyAppVersion}.tar.xz';
        ZipName := 'plyfs-windows-x64-full-gpl-{#MyAppVersion}.zip';
        TarXzUrl := GPL_RELEASE_BASE_URL + '/' + TarXzName;
        ZipUrl := GPL_RELEASE_BASE_URL + '/' + ZipName;

        if ResolveGplExpectedSha256(CustomMessage('DownloadGplName'), TarXzUrl + '.sha256', GPL_TARXZ_PINNED_SHA256, Prefixes, ShaHex, ErrMsg) then begin
          if DownloadWithFallback(CustomMessage('DownloadGplName'), TarXzUrl, TarXzName, ShaHex, Prefixes, DlPath, ErrMsg, Aborted) then begin
            GPreDownloadedGplPath := DlPath;
            GPreDownloadedGplSha := ShaHex;
            GplOk := True;
          end;
        end;

        if (not GplOk) and (not Aborted) then begin
          if ResolveGplExpectedSha256(CustomMessage('DownloadGplName'), ZipUrl + '.sha256', GPL_ZIP_PINNED_SHA256, Prefixes, ShaHex, ErrMsg) then begin
            if DownloadWithFallback(CustomMessage('DownloadGplName'), ZipUrl, ZipName, ShaHex, Prefixes, DlPath, ErrMsg, Aborted) then begin
              GPreDownloadedGplPath := DlPath;
              GPreDownloadedGplSha := ShaHex;
              GplOk := True;
            end;
          end;
        end;

        if (not GplOk) and (not Aborted) then
          Failures := Failures + '  - ' + CustomMessage('DownloadGplName') + ' (' + ErrMsg + ')' + #13#10;
      end;

      if WantWinFsp and (not Aborted) then begin
        if DownloadWithFallback(CustomMessage('DownloadWinFspName'), WINFSP_MSI_URL, WINFSP_MSI_FILE, WINFSP_MSI_SHA256, Prefixes, DlPath, ErrMsg, Aborted) then
          GPreDownloadedWinFspPath := DlPath
        else if not Aborted then
          Failures := Failures + '  - ' + CustomMessage('DownloadWinFspName') + ' (winget install WinFsp.WinFsp)' + #13#10;
      end;

      if WantDokany and (not Aborted) then begin
        if DownloadWithFallback(CustomMessage('DownloadDokanyName'), DOKANY_MSI_URL, DOKANY_MSI_FILE, DOKANY_MSI_SHA256, Prefixes, DlPath, ErrMsg, Aborted) then
          GPreDownloadedDokanyPath := DlPath
        else if not Aborted then
          Failures := Failures + '  - ' + CustomMessage('DownloadDokanyName') + ' (winget install Dokan-dev.Dokany)' + #13#10;
      end;
    finally
      GDownloadPage.Hide;
    end;
  finally
    Prefixes.Free;
  end;

  if Aborted then begin
    Result := False;
    Exit;
  end;

  if Failures <> '' then begin
    if MsgBox(
      CustomMessage('DownloadPartialFailHeader') + #13#10 + #13#10 +
      Failures + #13#10 +
      CustomMessage('DownloadPartialFailFooter'),
      mbConfirmation, MB_YESNO) <> IDYES then
    begin
      Result := False;
    end;
  end;
end;

function HasReparsePointAncestor(Path: string; var OffendingPath: string): Boolean;
var
  Cur, Prev: string;
  Attr: Cardinal;
begin
  Result := False;
  OffendingPath := '';
  Cur := RemoveBackslashUnlessRoot(Trim(Path));
  while Length(Cur) > 3 do begin
    Attr := GetFileAttributesW(Cur);
    if (Attr <> PLYFS_INVALID_FILE_ATTRIBUTES) and ((Attr and PLYFS_ATTR_REPARSE_POINT) <> 0) then begin
      OffendingPath := Cur;
      Result := True;
      Exit;
    end;
    Prev := Cur;
    Cur := RemoveBackslashUnlessRoot(ExtractFileDir(Cur));
    if Cur = Prev then
      Break;
  end;
end;

function QueryExistingInstall(var Ver, Loc: string): Boolean;
begin
  Ver := '';
  Loc := '';
  Result :=
    RegQueryStringValue(HKLM, APP_UNINSTALL_KEY, 'DisplayVersion', Ver) or
    RegQueryStringValue(HKCU, APP_UNINSTALL_KEY, 'DisplayVersion', Ver);
  if not RegQueryStringValue(HKLM, APP_UNINSTALL_KEY, 'InstallLocation', Loc) then
    RegQueryStringValue(HKCU, APP_UNINSTALL_KEY, 'InstallLocation', Loc);
end;

procedure InitializeWizard();
var
  OldVer, OldLoc, Summary, VerStr: string;
  Maj, Min, Bld, Rev: Word;
begin
  GTaskIdxWinFsp := -1;
  GTaskIdxDokany := -1;
  GTaskIdxProjFs := -1;
  GTaskIdxCowgitShim := -1;
  GTaskIdxGplPlugins := -1;
  GTaskShimInitialized := False;

  Summary := '';
  if QueryExistingInstall(OldVer, OldLoc) then begin
    Summary := Summary + #13#10 + #13#10 +
      CustomMessage('ExistingInstallPrefix') + ' ' + OldVer;
    if OldLoc <> '' then
      Summary := Summary + ' (' + OldLoc + ')';
    Summary := Summary + CustomMessage('ExistingInstallSuffix');
  end;

  Summary := Summary + #13#10 + #13#10 + CustomMessage('DetectedDriversTitle') + #13#10 +
    CustomMessage('DriverWinFsp') + ' ';
  if IsWinFspUpToDate() and GetWinFspInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Summary := Summary + FmtMessage(CustomMessage('StatusLatest'), [VerStr])
  else if IsWinFspUpgradable() and GetWinFspInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Summary := Summary + FmtMessage(CustomMessage('StatusOutdated'), [VerStr, WINFSP_TARGET_VER_STR])
  else if IsWinFspInstalled() then
    Summary := Summary + CustomMessage('StatusInstalled')
  else
    Summary := Summary + CustomMessage('StatusNotInstalled');

  Summary := Summary + #13#10 + CustomMessage('DriverDokany') + ' ';
  if IsDokanyUpToDate() and GetDokanyInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Summary := Summary + FmtMessage(CustomMessage('StatusLatest'), [VerStr])
  else if IsDokanyUpgradable() and GetDokanyInstalledVersion(VerStr, Maj, Min, Bld, Rev) then
    Summary := Summary + FmtMessage(CustomMessage('StatusOutdated'), [VerStr, DOKANY_TARGET_VER_STR])
  else if IsDokanyInstalled() then
    Summary := Summary + CustomMessage('StatusInstalled')
  else
    Summary := Summary + CustomMessage('StatusNotInstalled');

  Summary := Summary + #13#10 + CustomMessage('DriverProjFs') + ' ';
  if IsProjFsReady() then
    Summary := Summary + CustomMessage('StatusReady')
  else if IsAdminInstallMode then
    Summary := Summary + CustomMessage('StatusNotEnabledAuto')
  else
    Summary := Summary + CustomMessage('StatusNotEnabledAdmin');

  WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption + Summary;
  GDownloadPage := CreateDownloadPage(
    CustomMessage('DownloadPageTitle'),
    CustomMessage('DownloadPageDesc'),
    @OnNativeDownloadProgress);
  GDownloadPage.ShowBaseNameInsteadOfUrl := True;
end;

procedure LocateDriverTaskIndices();
var
  I: Integer;
  Cap, WinFspBase, DokanyBase, ProjFsBase, ShimBase, GplBase: string;
begin
  if BUNDLED_WINFSP_MSI then
    WinFspBase := CustomMessage('TaskInstallWinFspBundled')
  else
    WinFspBase := CustomMessage('TaskInstallWinFsp');
  if BUNDLED_DOKANY_MSI then
    DokanyBase := CustomMessage('TaskInstallDokanyBundled')
  else
    DokanyBase := CustomMessage('TaskInstallDokany');
  ProjFsBase := CustomMessage('TaskEnableProjFs');
  ShimBase := CustomMessage('TaskCowgitShim');
  GplBase := CustomMessage('TaskGplPlugins');

  for I := 0 to WizardForm.TasksList.Items.Count - 1 do begin
    Cap := WizardForm.TasksList.ItemCaption[I];
    if (GTaskIdxWinFsp < 0) and (Cap = WinFspBase) then
      GTaskIdxWinFsp := I
    else if (GTaskIdxDokany < 0) and (Cap = DokanyBase) then
      GTaskIdxDokany := I
    else if (GTaskIdxProjFs < 0) and (Cap = ProjFsBase) then
      GTaskIdxProjFs := I
    else if (GTaskIdxCowgitShim < 0) and (Cap = ShimBase) then
      GTaskIdxCowgitShim := I
    else if (GTaskIdxGplPlugins < 0) and (Cap = GplBase) then
      GTaskIdxGplPlugins := I;
  end;
end;

procedure RefreshDriverTaskItems();
var
  VerStr: string;
  Maj, Min, Bld, Rev: Word;
begin
  LocateDriverTaskIndices();

  if (not GTaskShimInitialized) and (GTaskIdxCowgitShim >= 0) and (GTaskIdxCowgitShim < WizardForm.TasksList.Items.Count) then begin
    GTaskShimInitialized := True;
    if IsCowgitShimEnabled() then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxCowgitShim] :=
        CustomMessage('TaskCowgitShimEnabled');
      WizardForm.TasksList.Checked[GTaskIdxCowgitShim] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxCowgitShim] := True;
    end;
  end;

  if (GTaskIdxGplPlugins >= 0) and (GTaskIdxGplPlugins < WizardForm.TasksList.Items.Count) then begin
    if IsGplPluginsInstalledForCurrentVersion(WizardDirValue) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxGplPlugins] :=
        FmtMessage(CustomMessage('TaskGplPluginsInstalled'), ['{#MyAppVersion}']);
      WizardForm.TasksList.Checked[GTaskIdxGplPlugins] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxGplPlugins] := False;
    end else if HasAnyGplPluginsInstalled(WizardDirValue) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxGplPlugins] :=
        FmtMessage(CustomMessage('TaskGplPluginsUpdate'), ['{#MyAppVersion}']);
      WizardForm.TasksList.Checked[GTaskIdxGplPlugins] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxGplPlugins] := True;
    end else begin
      WizardForm.TasksList.ItemCaption[GTaskIdxGplPlugins] :=
        CustomMessage('TaskGplPlugins');
      WizardForm.TasksList.ItemEnabled[GTaskIdxGplPlugins] := True;
    end;
  end;

  if (GTaskIdxWinFsp >= 0) and (GTaskIdxWinFsp < WizardForm.TasksList.Items.Count) then begin
    if IsWinFspUpToDate() and GetWinFspInstalledVersion(VerStr, Maj, Min, Bld, Rev) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxWinFsp] :=
        FmtMessage(CustomMessage('TaskWinFspLatest'), [VerStr]);
      WizardForm.TasksList.Checked[GTaskIdxWinFsp] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxWinFsp] := False;
    end else if IsWinFspUpgradable() and GetWinFspInstalledVersion(VerStr, Maj, Min, Bld, Rev) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxWinFsp] :=
        FmtMessage(CustomMessage('TaskWinFspUpdate'), [VerStr, WINFSP_TARGET_VER_STR]);
      WizardForm.TasksList.ItemEnabled[GTaskIdxWinFsp] := True;
    end;
  end;

  if (GTaskIdxDokany >= 0) and (GTaskIdxDokany < WizardForm.TasksList.Items.Count) then begin
    if IsDokanyUpToDate() and GetDokanyInstalledVersion(VerStr, Maj, Min, Bld, Rev) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxDokany] :=
        FmtMessage(CustomMessage('TaskDokanyLatest'), [VerStr]);
      WizardForm.TasksList.Checked[GTaskIdxDokany] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxDokany] := False;
    end else if IsDokanyUpgradable() and GetDokanyInstalledVersion(VerStr, Maj, Min, Bld, Rev) then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxDokany] :=
        FmtMessage(CustomMessage('TaskDokanyUpdate'), [VerStr, DOKANY_TARGET_VER_STR]);
      WizardForm.TasksList.ItemEnabled[GTaskIdxDokany] := True;
    end;
  end;

  if (GTaskIdxProjFs >= 0) and (GTaskIdxProjFs < WizardForm.TasksList.Items.Count) then begin
    if IsProjFsReady() then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxProjFs] := CustomMessage('TaskProjFsReady');
      WizardForm.TasksList.Checked[GTaskIdxProjFs] := True;
      WizardForm.TasksList.ItemEnabled[GTaskIdxProjFs] := False;
    end else if not IsAdminInstallMode then begin
      WizardForm.TasksList.ItemCaption[GTaskIdxProjFs] := CustomMessage('TaskProjFsNeedAdmin');
      WizardForm.TasksList.Checked[GTaskIdxProjFs] := False;
      WizardForm.TasksList.ItemEnabled[GTaskIdxProjFs] := False;
    end;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectTasks then
    RefreshDriverTaskItems();
end;

function CheckUpgradeMountSafety(): Boolean; forward;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  BadPath: string;
begin
  Result := True;
  if CurPageID = wpSelectDir then begin
    if HasReparsePointAncestor(WizardDirValue, BadPath) then begin
      MsgBox(
        CustomMessage('ReparseDirError1') + #13#10 +
        '  ' + BadPath + #13#10 + #13#10 +
        CustomMessage('ReparseDirError2'),
        mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end else if CurPageID = wpReady then begin
    if not CheckUpgradeMountSafety() then begin
      Result := False;
      Exit;
    end;
    Result := RunOnlineDownloadsBeforeInstall();
  end;
end;

procedure AddOrRemoveEnvPath(BinDir: string; AddDir: Boolean);
var
  RootKey: Integer;
  SubKey: string;
  PathVal, LowerBin, Entry: string;
  NewParts: string;
  P: Integer;
begin
  if IsAdminInstallMode then begin
    RootKey := HKLM;
    SubKey := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  end else begin
    RootKey := HKCU;
    SubKey := 'Environment';
  end;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', PathVal) then
    PathVal := '';

  LowerBin := Lowercase(BinDir);
  NewParts := '';
  while PathVal <> '' do begin
    P := Pos(';', PathVal);
    if P > 0 then begin
      Entry := Trim(Copy(PathVal, 1, P - 1));
      PathVal := Copy(PathVal, P + 1, Length(PathVal) - P);
    end else begin
      Entry := Trim(PathVal);
      PathVal := '';
    end;
    if (Entry <> '') and (Lowercase(Entry) <> LowerBin) then begin
      if NewParts <> '' then NewParts := NewParts + ';';
      NewParts := NewParts + Entry;
    end;
  end;

  if AddDir then begin
    if NewParts <> '' then NewParts := BinDir + ';' + NewParts
    else NewParts := BinDir;
  end;

  if (not AddDir) and (NewParts = '') then
    RegDeleteValue(RootKey, SubKey, 'Path')
  else
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewParts);
end;

function IsUnderProgramFiles(DirPath: string): Boolean;
var
  LowerDir, Pf64, Pf32: string;
begin
  LowerDir := Lowercase(AddBackslash(DirPath));
  Pf64 := Lowercase(AddBackslash(ExpandConstant('{commonpf64}')));
  Pf32 := Lowercase(AddBackslash(ExpandConstant('{commonpf32}')));
  Result :=
    (Copy(LowerDir, 1, Length(Pf64)) = Pf64) or
    (Copy(LowerDir, 1, Length(Pf32)) = Pf32);
end;

function RunCheckedStep(const StepTitle, ExePath, Params: string; ShowCmd: Integer; AllowRebootCode: Boolean): Boolean;
var
  ResultCode: Integer;
  Ok: Boolean;
begin
  Result := False;
  WizardForm.StatusLabel.Caption := StepTitle;
  Ok := Exec(ExePath, Params, '', ShowCmd, ewWaitUntilTerminated, ResultCode);
  if (not Ok) or ((ResultCode <> 0) and ((not AllowRebootCode) or (ResultCode <> 3010))) then begin
    if not WizardSilent then begin
      MsgBox(
        StepTitle + ' ' + CustomMessage('StepFailedSuffix') + ' ' + IntToStr(ResultCode) + ').' + #13#10 + #13#10 +
        CustomMessage('StepFailedCmd') + ' ' + ExePath + ' ' + Params + #13#10 + #13#10 +
        CustomMessage('StepFailedHint'),
        mbError, MB_OK);
    end;
    Exit;
  end;
  if AllowRebootCode and (ResultCode = 3010) then
    GDriverRebootRequired := True;
  Result := True;
end;

function ExtractGuidFromString(const S: string): string;
var
  P1, P2: Integer;
begin
  Result := '';
  P1 := Pos('{', S);
  if P1 <= 0 then
    Exit;
  P2 := Pos('}', Copy(S, P1, Length(S) - P1 + 1));
  if P2 <= 0 then
    Exit;
  if P2 >= 36 then
    Result := Copy(S, P1, P2);
end;

function UninstallLegacyDokanyInRoot(const RootKey: Integer; const SysDir: string; var RebootNeeded: Boolean; var AnyAttempted: Boolean): Boolean;
var
  SubKeys: TArrayOfString;
  I, ResultCode, ShowCmd: Integer;
  BaseKey, FullKey, DispName, DispVer, UninstStr, Guid, UiFlag: string;
  Ok: Boolean;
begin
  Result := True;
  BaseKey := 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';
  if not RegGetSubkeyNames(RootKey, BaseKey, SubKeys) then
    Exit;
  if WizardSilent then begin
    UiFlag := '/qn';
    ShowCmd := SW_HIDE;
  end else begin
    UiFlag := '/passive';
    ShowCmd := SW_SHOWNORMAL;
  end;
  for I := 0 to GetArrayLength(SubKeys) - 1 do begin
    FullKey := BaseKey + '\' + SubKeys[I];
    DispName := '';
    if not RegQueryStringValue(RootKey, FullKey, 'DisplayName', DispName) then
      Continue;
    if Pos('dokan library 2.', Lowercase(DispName)) <> 1 then
      Continue;
    DispVer := '';
    RegQueryStringValue(RootKey, FullKey, 'DisplayVersion', DispVer);
    if Trim(DispVer) = '2.3.1.1000' then
      Continue;
    Guid := ExtractGuidFromString(SubKeys[I]);
    if Guid = '' then begin
      UninstStr := '';
      if RegQueryStringValue(RootKey, FullKey, 'UninstallString', UninstStr) then
        Guid := ExtractGuidFromString(UninstStr);
    end;
    if Guid = '' then
      Continue;
    AnyAttempted := True;
    WizardForm.StatusLabel.Caption := CustomMessage('StepRemoveOldDokany');
    Ok := Exec(SysDir + '\msiexec.exe', '/x ' + Guid + ' ' + UiFlag + ' /norestart', '', ShowCmd, ewWaitUntilTerminated, ResultCode);
    if Ok and (ResultCode = 3010) then begin
      RebootNeeded := True;
      GDriverRebootRequired := True;
      Result := False;
      Exit;
    end;
    if (not Ok) or (ResultCode <> 0) then begin
      Result := False;
      Exit;
    end;
  end;
end;

function IsDokanyPendingReboot(): Boolean;
var
  DelFlag: Cardinal;
begin
  Result := False;
  if RegQueryDWordValue(HKLM, 'SYSTEM\CurrentControlSet\Services\dokan2', 'DeleteFlag', DelFlag) then
    Result := (DelFlag <> 0);
end;

function PrepareLegacyDokanyUpgrade(const SysDir: string; var RebootNeeded: Boolean): Boolean;
var
  AnyAttempted: Boolean;
begin
  RebootNeeded := False;
  AnyAttempted := False;
  if IsDokanyPendingReboot() then begin
    RebootNeeded := True;
    GDriverRebootRequired := True;
    Result := False;
    Exit;
  end;
  Result := UninstallLegacyDokanyInRoot(HKLM64, SysDir, RebootNeeded, AnyAttempted);
  if Result and (not RebootNeeded) then
    Result := UninstallLegacyDokanyInRoot(HKLM32, SysDir, RebootNeeded, AnyAttempted);
  // Dokany 2.x MSI uninstall often returns exit code 0 even when SCM marks
  // Services\dokan2\DeleteFlag=1, which causes Dokan_x64.msi 2.3.1 to abort with 1603.
  if Result and IsDokanyPendingReboot() then begin
    RebootNeeded := True;
    GDriverRebootRequired := True;
    Result := False;
  end;
end;

function InstallDokanyMsiWithUpgrade(const SysDir, MsiPath: string): Boolean;
var
  RebootNeeded, ReadyToInstall, Ok: Boolean;
  ResultCode, ShowCmd: Integer;
  UiFlag, Params: string;
begin
  Result := False;
  RebootNeeded := False;
  ReadyToInstall := True;
  if IsDokanyPendingReboot() then begin
    GDriverRebootRequired := True;
    if not WizardSilent then
      MsgBox(CustomMessage('DokanyOldUninstallRebootHint'), mbInformation, MB_OK);
    Exit;
  end;
  if IsDokanyUpgradable() then begin
    ReadyToInstall := PrepareLegacyDokanyUpgrade(SysDir, RebootNeeded);
    if RebootNeeded then begin
      if not WizardSilent then
        MsgBox(CustomMessage('DokanyOldUninstallRebootHint'), mbInformation, MB_OK);
      Exit;
    end;
  end;
  if not ReadyToInstall then begin
    if not WizardSilent then
      MsgBox(CustomMessage('DokanyUpgradeConflictHint'), mbError, MB_OK);
    Exit;
  end;
  if WizardSilent then begin
    UiFlag := '/qn';
    ShowCmd := SW_HIDE;
  end else begin
    UiFlag := '/passive';
    ShowCmd := SW_SHOWNORMAL;
  end;
  Params := '/i "' + MsiPath + '" ' + UiFlag + ' /norestart';
  WizardForm.StatusLabel.Caption := CustomMessage('StepInstallDokany');
  Ok := Exec(SysDir + '\msiexec.exe', Params, '', ShowCmd, ewWaitUntilTerminated, ResultCode);
  if Ok and ((ResultCode = 0) or (ResultCode = 3010)) then begin
    if ResultCode = 3010 then
      GDriverRebootRequired := True;
    Result := True;
    Exit;
  end;
  if not WizardSilent then begin
    if Ok and (ResultCode = 1603) then begin
      MsgBox(CustomMessage('DokanyUpgradeConflictHint'), mbError, MB_OK);
    end else begin
      MsgBox(
        CustomMessage('StepInstallDokany') + ' ' + CustomMessage('StepFailedSuffix') + ' ' + IntToStr(ResultCode) + ').' + #13#10 + #13#10 +
        CustomMessage('StepFailedCmd') + ' ' + SysDir + '\msiexec.exe ' + Params + #13#10 + #13#10 +
        CustomMessage('StepFailedHint'),
        mbError, MB_OK);
    end;
  end;
end;

function ApplyProtectedAcl(const TargetDir: string): Boolean;
var
  SysDir: string;
  Code1, Code2, Code3: Integer;
  Ok1, Ok2, Ok3: Boolean;
begin
  SysDir := ExpandConstant('{sys}');
  Ok1 := Exec(SysDir + '\icacls.exe',
    '"' + TargetDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"',
    '', SW_HIDE, ewWaitUntilTerminated, Code1);
  Ok2 := Exec(SysDir + '\icacls.exe',
    '"' + TargetDir + '" /reset /T /C /Q',
    '', SW_HIDE, ewWaitUntilTerminated, Code2);
  Ok3 := Exec(SysDir + '\icacls.exe',
    '"' + TargetDir + '" /setowner "*S-1-5-32-544" /T /C /Q',
    '', SW_HIDE, ewWaitUntilTerminated, Code3);
  Result := Ok1 and (Code1 = 0) and Ok2 and (Code2 = 0) and Ok3 and (Code3 = 0);
end;

function MirrorDirectoryForService(const SrcDir, DstDir: string): Boolean;
var
  SysDir: string;
  ResultCode: Integer;
  Ok: Boolean;
begin
  Result := False;
  // Reproducible builds pin all packaged file timestamps to 1970-01-01 (pre-DOS epoch),
  // and Windows robocopy skips existing same-size files with pre-1980 timestamps even
  // when /IS /IT is passed. Wipe DstDir cleanly before mirroring so every file (including
  // plugins.manifest and PE-aligned binaries) is always copied fresh.
  if DirExists(DstDir) then
    DelTree(DstDir, True, True, True);
  if not ForceDirectories(DstDir) then
    Exit;
  SysDir := ExpandConstant('{sys}');
  // Copy only the minimal privileged service closure (service + worker + runtime DLLs + plugins);
  // user-side CLI, Manager, Control SDK, and Explorer shell binaries stay exclusively in {app}\bin.
  Ok := Exec(SysDir + '\robocopy.exe',
    '"' + SrcDir + '" "' + DstDir + '" /MIR /IS /IT /XF plyfs.exe plyfs-sshfs.exe cowgit.exe git-cow.exe plyfs-rescue.exe plyfs-env.exe plyfs-manager.exe plyfs-control-sdk.dll plyfs-shell-command.dll plyfs-shell-open.exe plyfs-shell-register.exe *.plyfs-old.* /R:2 /W:1 /NFL /NDL /NJH /NJS /NP',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // Robocopy returns 0..7 for success, >=8 for errors.
  Result := Ok and (ResultCode >= 0) and (ResultCode <= 7);
end;

procedure StopExistingPlyFsService();
var
  CfSvc, LegacyPfSvc, AppSvc, SysDir: string;
  DummyCode: Integer;
begin
  if not IsAdminInstallMode then
    Exit;
  CfSvc := ExpandConstant('{commoncf64}\PlyFS\service\plyfs-service.exe');
  LegacyPfSvc := ExpandConstant('{commonpf64}\PlyFS\service\plyfs-service.exe');
  AppSvc := ExpandConstant('{app}\bin\plyfs-service.exe');
  if FileExists(CfSvc) then
    Exec(CfSvc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, DummyCode)
  else if FileExists(LegacyPfSvc) then
    Exec(LegacyPfSvc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, DummyCode)
  else if FileExists(AppSvc) then
    Exec(AppSvc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  // Fallback in case the service was registered from another path or its exe was removed.
  SysDir := ExpandConstant('{sys}');
  Exec(SysDir + '\sc.exe', 'stop PlyFS', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  Sleep(300);
end;

procedure UninstallExistingPlyFsService();
var
  CfSvc, LegacyPfSvc, AppSvc, SysDir: string;
  DummyCode: Integer;
begin
  if not IsAdminInstallMode then
    Exit;
  CfSvc := ExpandConstant('{commoncf64}\PlyFS\service\plyfs-service.exe');
  LegacyPfSvc := ExpandConstant('{commonpf64}\PlyFS\service\plyfs-service.exe');
  AppSvc := ExpandConstant('{app}\bin\plyfs-service.exe');
  if FileExists(CfSvc) then
    Exec(CfSvc, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode)
  else if FileExists(LegacyPfSvc) then
    Exec(LegacyPfSvc, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode)
  else if FileExists(AppSvc) then
    Exec(AppSvc, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  SysDir := ExpandConstant('{sys}');
  Exec(SysDir + '\sc.exe', 'stop PlyFS', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  Sleep(300);
  Exec(SysDir + '\sc.exe', 'delete PlyFS', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
end;

procedure StopRunningPlyFsUserProcesses();
var
  SysDir: string;
  DummyCode: Integer;
begin
  SysDir := ExpandConstant('{sys}');
  // Only terminate PlyFS user-session processes; never close or restart explorer.exe.
  Exec(SysDir + '\taskkill.exe',
    '/F /IM plyfs-manager.exe /IM plyfs-shell-open.exe /IM plyfs-worker.exe',
    '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  Sleep(300);
end;

function IsFileLockedForWrite(const FilePath: string): Boolean;
var
  H, Err: Cardinal;
begin
  Result := False;
  if not FileExists(FilePath) then
    Exit;
  H := CreateFileW(FilePath, PLYFS_GENERIC_WRITE, 0, 0,
    PLYFS_OPEN_EXISTING, PLYFS_FILE_ATTRIBUTE_NORMAL, 0);
  if H <> PLYFS_INVALID_HANDLE_VALUE then begin
    CloseHandle(H);
    Exit;
  end;
  Err := DLLGetLastError;
  Result := (Err = PLYFS_ERROR_SHARING_VIOLATION) or
            (Err = PLYFS_ERROR_LOCK_VIOLATION) or
            (Err = PLYFS_ERROR_ACCESS_DENIED);
end;

function SweepAndRenameLockedDir(const DirPath: string): Boolean;
var
  FindRec: TFindRec;
  FullPath, OldPath, BaseSuffix: string;
  Seq: Integer;
begin
  Result := False;
  if not DirExists(DirPath) then
    Exit;

  // Delete unlocked stale *.plyfs-old.* files left from earlier upgrades.
  if FindFirst(DirPath + '\*.plyfs-old.*', FindRec) then begin
    try
      repeat
        if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
          DeleteFile(DirPath + '\' + FindRec.Name);
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;

  // Rename aside any still-locked binaries (e.g. plyfs-shell-command.dll loaded in explorer.exe)
  // so the real path is freed immediately without touching Explorer or forcing a reboot prompt.
  BaseSuffix := '.plyfs-old.' + IntToStr(GetTickCount());
  Seq := 0;
  if FindFirst(DirPath + '\*', FindRec) then begin
    try
      repeat
        if ((FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0) and
           (Pos('.plyfs-old.', Lowercase(FindRec.Name)) = 0) then begin
          FullPath := DirPath + '\' + FindRec.Name;
          if IsFileLockedForWrite(FullPath) then begin
            repeat
              if Seq = 0 then
                OldPath := FullPath + BaseSuffix
              else
                OldPath := FullPath + BaseSuffix + '.' + IntToStr(Seq);
              Seq := Seq + 1;
            until not FileExists(OldPath);
            if MoveFileExRename(FullPath, OldPath, PLYFS_MOVEFILE_REPLACE_EXISTING) then begin
              Result := True;
              if IsAdminInstallMode then
                MoveFileExDeleteOnReboot(OldPath, 0, PLYFS_MOVEFILE_DELAY_UNTIL_REBOOT);
            end;
          end;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  BinDir, PlyfsExe, CowgitExe: string;
  DummyCode: Integer;
begin
  Result := '';
  GInstallReplacedLockedShell := False;
  BinDir := ExpandConstant('{app}\bin');
  PlyfsExe := BinDir + '\plyfs.exe';
  CowgitExe := BinDir + '\cowgit.exe';
  // If a destructive/driver upgrade was explicitly confirmed for immediate unmount,
  // gracefully unmount active CowGit mounts BEFORE touching services or drivers.
  // Abort safely if any mountpoint is still locked by an open handle.
  if GUpgradeImmediateUnmount and FileExists(CowgitExe) then begin
    DummyCode := 0;
    if not ExecAsOriginalUser(CowgitExe, 'unmount --all', '', SW_HIDE, ewWaitUntilTerminated, DummyCode) then
      Exec(CowgitExe, 'unmount --all', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    if DummyCode <> 0 then begin
      Result := CustomMessage('UpgradeUnmountBlockedError');
      Exit;
    end;
  end;
  // During upgrade, only unmount temporary mounts gracefully so pinned persistent mounts
  // remain registered and auto-restore once the upgraded service/manager starts.
  if FileExists(PlyfsExe) then begin
    try
      ExecAsOriginalUser(PlyfsExe, 'unmount --all --temporary-only', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    except
      Exec(PlyfsExe, 'unmount --all --temporary-only', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    end;
  end;
  StopExistingPlyFsService();
  StopRunningPlyFsUserProcesses();
  GInstallReplacedLockedShell := SweepAndRenameLockedDir(BinDir);
  SweepAndRenameLockedDir(BinDir + '\plugins');
end;

function Utf8BytesToString(const Raw: AnsiString): string;
var
  Src: AnsiString;
  Need: Integer;
begin
  Result := '';
  Src := Raw;
  if (Length(Src) >= 3) and (Ord(Src[1]) = $EF) and (Ord(Src[2]) = $BB) and (Ord(Src[3]) = $BF) then
    Delete(Src, 1, 3);
  if Length(Src) = 0 then
    Exit;
  Need := MultiByteToWideChar(65001, 0, Src, Length(Src), '', 0);
  if Need <= 0 then
    Exit;
  SetLength(Result, Need);
  MultiByteToWideChar(65001, 0, Src, Length(Src), Result, Need);
end;

function GetTsvColumn(const Line: string; ColIdx: Integer): string;
var
  Cur, NextTab, Col: Integer;
begin
  Result := '';
  Cur := 1;
  Col := 0;
  while Cur <= Length(Line) do begin
    NextTab := Pos(#9, Copy(Line, Cur, Length(Line) - Cur + 1));
    if NextTab = 0 then begin
      if Col = ColIdx then
        Result := Copy(Line, Cur, Length(Line) - Cur + 1);
      Exit;
    end;
    if Col = ColIdx then begin
      Result := Copy(Line, Cur, NextTab - 1);
      Exit;
    end;
    Cur := Cur + NextTab;
    Col := Col + 1;
  end;
end;

procedure SplitLinesToList(const Text: string; Lines: TStringList);
var
  S, OneLine: string;
  P: Integer;
begin
  Lines.Clear;
  S := Text;
  while S <> '' do begin
    P := Pos(#10, S);
    if P > 0 then begin
      OneLine := Copy(S, 1, P - 1);
      Delete(S, 1, P);
    end else begin
      OneLine := S;
      S := '';
    end;
    if (Length(OneLine) > 0) and (OneLine[Length(OneLine)] = #13) then
      Delete(OneLine, Length(OneLine), 1);
    Lines.Add(OneLine);
  end;
end;

function HasUserPersistentMounts(): Boolean;
var
  StorePath, Text, Line: string;
  Raw: AnsiString;
  Lines: TStringList;
  I: Integer;
begin
  Result := False;
  StorePath := ExpandConstant('{localappdata}\PlyFS\runtime\user-persistent-mounts.v1.tsv');
  if not FileExists(StorePath) then
    Exit;
  if not LoadStringFromFile(StorePath, Raw) then
    Exit;
  Text := Utf8BytesToString(Raw);
  Lines := TStringList.Create;
  try
    SplitLinesToList(Text, Lines);
    for I := 0 to Lines.Count - 1 do begin
      Line := Trim(Lines.Strings[I]);
      if (Line <> '') and (Line[1] <> '#') then begin
        Result := True;
        Exit;
      end;
    end;
  finally
    Lines.Free;
  end;
end;

procedure AddMountDisplayEntry(SeenPaths, DisplayItems: TStringList; const SourcePath, MountPath, TagText: string);
var
  I: Integer;
  NormMount, NormSource, LabelText: string;
begin
  NormMount := Trim(MountPath);
  NormSource := Trim(SourcePath);
  if NormMount = '' then
    Exit;
  for I := 0 to SeenPaths.Count - 1 do begin
    if CompareText(SeenPaths.Strings[I], NormMount) = 0 then
      Exit;
  end;
  SeenPaths.Add(NormMount);
  if (NormSource <> '') and (CompareText(NormSource, NormMount) <> 0) then
    LabelText := NormSource + '  ->  ' + NormMount
  else
    LabelText := NormMount;
  DisplayItems.Add('  • ' + LabelText + '  (' + TagText + ')');
end;

procedure CollectManagedMountsFromTsv(const FilePath: string; IsPersistentFile: Boolean; SeenPaths, DisplayItems: TStringList);
var
  Raw: AnsiString;
  Text, Line, Lifetime, SourcePath, MountPath, TagText: string;
  Lines: TStringList;
  I: Integer;
begin
  if not FileExists(FilePath) then
    Exit;
  if not LoadStringFromFile(FilePath, Raw) then
    Exit;
  Text := Utf8BytesToString(Raw);
  Lines := TStringList.Create;
  try
    SplitLinesToList(Text, Lines);
    for I := 0 to Lines.Count - 1 do begin
      Line := Trim(Lines.Strings[I]);
      if (Line = '') or (Line[1] = '#') then
        Continue;
      SourcePath := GetTsvColumn(Line, 4);
      MountPath := GetTsvColumn(Line, 5);
      if MountPath = '' then
        MountPath := SourcePath;
      if IsPersistentFile then begin
        TagText := CustomMessage('MountTagPersistent');
      end else begin
        Lifetime := Lowercase(Trim(GetTsvColumn(Line, 3)));
        if Lifetime = 'persistent' then
          TagText := CustomMessage('MountTagPersistent')
        else
          TagText := CustomMessage('MountTagTemp');
      end;
      AddMountDisplayEntry(SeenPaths, DisplayItems, SourcePath, MountPath, TagText);
    end;
  finally
    Lines.Free;
  end;
end;

procedure CollectCowgitGlobalItems(const CowgitExe: string; SeenPaths, ActiveMountItems, ManagedRepoItems: TStringList);
var
  TmpOut, CmdParams, Text, Line, Kind, MountedFlag, Frontend, MountPath, BaseRepo, TagText: string;
  Raw: AnsiString;
  Lines: TStringList;
  I, DummyCode: Integer;
begin
  if not FileExists(CowgitExe) then
    Exit;
  TmpOut := ExpandConstant('{tmp}\plyfs-cowgit-global.tsv');
  DeleteFile(TmpOut);
  CmdParams := '/C ""' + CowgitExe + '" list --global --tsv > "' + TmpOut + '" 2>nul"';
  if not ExecAsOriginalUser(ExpandConstant('{cmd}'), CmdParams, '', SW_HIDE, ewWaitUntilTerminated, DummyCode) then
    Exec(ExpandConstant('{cmd}'), CmdParams, '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  if not FileExists(TmpOut) then
    Exit;
  if not LoadStringFromFile(TmpOut, Raw) then begin
    DeleteFile(TmpOut);
    Exit;
  end;
  DeleteFile(TmpOut);
  Text := Utf8BytesToString(Raw);
  Lines := TStringList.Create;
  try
    SplitLinesToList(Text, Lines);
    for I := 0 to Lines.Count - 1 do begin
      Line := Trim(Lines.Strings[I]);
      if (Line = '') or (Line[1] = '#') then
        Continue;
      Kind := Lowercase(Trim(GetTsvColumn(Line, 0)));
      MountedFlag := Trim(GetTsvColumn(Line, 1));
      Frontend := Trim(GetTsvColumn(Line, 2));
      MountPath := Trim(GetTsvColumn(Line, 5));
      BaseRepo := Trim(GetTsvColumn(Line, 6));
      if MountPath = '' then
        Continue;
      if MountedFlag = '1' then begin
        TagText := 'cowgit ' + Kind;
        if Frontend <> '' then
          TagText := TagText + ' / ' + Frontend;
        AddMountDisplayEntry(SeenPaths, ActiveMountItems, BaseRepo, MountPath, TagText);
      end;
      if (Kind = 'repo') and (ManagedRepoItems <> nil) then begin
        ManagedRepoItems.Add('  • ' + MountPath + '  (cowgit repo)');
      end;
    end;
  finally
    Lines.Free;
  end;
end;

function ScheduleStagedUpgradeOnReboot(): Boolean;
var
  StageDir, StagedExe, SrcExe, SubKey: string;
  RootKey: Integer;
begin
  Result := False;
  SrcExe := ExpandConstant('{srcexe}');
  if not FileExists(SrcExe) then
    Exit;
  StageDir := ExpandConstant('{localappdata}\PlyFS\staged-upgrade');
  if not ForceDirectories(StageDir) then
    Exit;
  StagedExe := StageDir + '\plyfs-setup-staged.exe';
  if not FileCopy(SrcExe, StagedExe, False) then
    Exit;
  if IsAdminInstallMode then
    RootKey := HKLM
  else
    RootKey := HKCU;
  SubKey := 'Software\Microsoft\Windows\CurrentVersion\RunOnce';
  Result := RegWriteStringValue(RootKey, SubKey, 'PlyFSStagedUpgrade', '"' + StagedExe + '"');
end;

function CheckUpgradeMountSafety(): Boolean;
var
  BinDir, RuntimeDir, CowgitExe, Listing, MsgText: string;
  SeenPaths, DisruptedItems, UnusedRepos: TStringList;
  WillChangeDriver: Boolean;
  I, MaxShow, Choice: Integer;
begin
  Result := True;
  GUpgradeImmediateUnmount := False;
  if WizardSilent then
    Exit;

  BinDir := ExpandConstant('{app}\bin');
  if (not FileExists(BinDir + '\plyfs.exe')) and (not FileExists(BinDir + '\cowgit.exe')) then
    Exit;

  WillChangeDriver :=
    (NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp')) or
    (NeedDokanyDriver() and WizardIsTaskSelected('installdokany'));

  RuntimeDir := ExpandConstant('{localappdata}\PlyFS\runtime');
  CowgitExe := BinDir + '\cowgit.exe';
  SeenPaths := TStringList.Create;
  DisruptedItems := TStringList.Create;
  UnusedRepos := TStringList.Create;
  try
    // Active PlyFS service mounts are always restarted during upgrade.
    CollectManagedMountsFromTsv(RuntimeDir + '\active-mounts.v1.tsv', False, SeenPaths, DisruptedItems);
    // CowGit workers survive pure user-space upgrades via SweepAndRenameLockedDir,
    // so only flag active CowGit mounts when a kernel driver upgrade is selected.
    if WillChangeDriver then
      CollectCowgitGlobalItems(CowgitExe, SeenPaths, DisruptedItems, UnusedRepos);

    if DisruptedItems.Count = 0 then
      Exit;

    Listing := '';
    MaxShow := DisruptedItems.Count;
    if MaxShow > 12 then
      MaxShow := 12;
    for I := 0 to MaxShow - 1 do
      Listing := Listing + DisruptedItems.Strings[I] + #13#10;
    if DisruptedItems.Count > MaxShow then
      Listing := Listing + FmtMessage(CustomMessage('UninstallActiveMountsMore'), [IntToStr(DisruptedItems.Count - MaxShow)]) + #13#10;

    MsgText :=
      CustomMessage('UpgradeActiveMountsHeader') + #13#10 + #13#10 +
      Listing + #13#10 +
      CustomMessage('UpgradeActiveMountsChoice');

    Choice := MsgBox(MsgText, mbConfirmation, MB_YESNOCANCEL);
    if Choice = IDYES then begin
      if ScheduleStagedUpgradeOnReboot() then begin
        MsgBox(CustomMessage('UpgradeStagedOnRebootDone'), mbInformation, MB_OK);
        WizardForm.Close;
      end;
      Result := False;
      Exit;
    end else if Choice = IDNO then begin
      if MsgBox(CustomMessage('UpgradeUnmountConfirm2'), mbConfirmation, MB_YESNO) = IDYES then begin
        GUpgradeImmediateUnmount := True;
        Result := True;
      end else begin
        Result := False;
      end;
      Exit;
    end else begin
      Result := False;
      Exit;
    end;
  finally
    SeenPaths.Free;
    DisruptedItems.Free;
    UnusedRepos.Free;
  end;
end;

procedure CollectRecentCowLayersFromHistory(const HistFile: string; SeenPaths, CowLayers: TStringList);
var
  Lines: TArrayOfString;
  I, KeyPos, ValStart, ValEnd: Integer;
  Line, RawPath, CleanPath, NormPath: string;
begin
  if not FileExists(HistFile) then
    Exit;
  if not LoadStringsFromFile(HistFile, Lines) then
    Exit;
  for I := GetArrayLength(Lines) - 1 downto 0 do begin
    Line := Lines[I];
    KeyPos := Pos('"cow_path":"', Line);
    if KeyPos <= 0 then
      Continue;
    ValStart := KeyPos + Length('"cow_path":"');
    RawPath := Copy(Line, ValStart, MaxInt);
    ValEnd := Pos('"', RawPath);
    if ValEnd <= 1 then
      Continue;
    CleanPath := Copy(RawPath, 1, ValEnd - 1);
    StringChangeEx(CleanPath, '\\', '\', True);
    if (CleanPath = '') or (not DirExists(CleanPath) and not FileExists(CleanPath)) then
      Continue;
    NormPath := Lowercase(RemoveBackslashUnlessRoot(CleanPath));
    if SeenPaths.IndexOf(NormPath) < 0 then begin
      SeenPaths.Add(NormPath);
      CowLayers.Add('  - ' + CleanPath);
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  RuntimeDir, LocalRoot, CowgitExe, Listing, RepoListing, CowListing, MsgText: string;
  SeenPaths, DisplayItems, ManagedRepos, CowLayers: TStringList;
  I, MaxShow: Integer;
begin
  Result := True;
  GUninstallKeepMetadata := True;
  if UninstallSilent then
    Exit;

  LocalRoot := ExpandConstant('{localappdata}\PlyFS');
  RuntimeDir := LocalRoot + '\runtime';
  CowgitExe := ExpandConstant('{app}\bin\cowgit.exe');
  SeenPaths := TStringList.Create;
  DisplayItems := TStringList.Create;
  ManagedRepos := TStringList.Create;
  CowLayers := TStringList.Create;
  try
    CollectManagedMountsFromTsv(RuntimeDir + '\active-mounts.v1.tsv', False, SeenPaths, DisplayItems);
    CollectManagedMountsFromTsv(RuntimeDir + '\user-persistent-mounts.v1.tsv', True, SeenPaths, DisplayItems);
    CollectCowgitGlobalItems(CowgitExe, SeenPaths, DisplayItems, ManagedRepos);
    CollectRecentCowLayersFromHistory(LocalRoot + '\unmount-history.jsonl', SeenPaths, CowLayers);

    if (DisplayItems.Count = 0) and (ManagedRepos.Count = 0) and (CowLayers.Count = 0) then begin
      GUninstallKeepMetadata := (MsgBox(CustomMessage('UninstallKeepMetadataPrompt'), mbConfirmation, MB_YESNO) = IDYES);
      Exit;
    end;

    MsgText := '';
    if DisplayItems.Count > 0 then begin
      Listing := '';
      MaxShow := DisplayItems.Count;
      if MaxShow > 12 then
        MaxShow := 12;
      for I := 0 to MaxShow - 1 do
        Listing := Listing + DisplayItems.Strings[I] + #13#10;
      if DisplayItems.Count > MaxShow then
        Listing := Listing + FmtMessage(CustomMessage('UninstallActiveMountsMore'), [IntToStr(DisplayItems.Count - MaxShow)]) + #13#10;
      MsgText :=
        CustomMessage('UninstallActiveMountsHeader') + #13#10 + #13#10 +
        Listing + #13#10;
    end;

    if ManagedRepos.Count > 0 then begin
      RepoListing := '';
      MaxShow := ManagedRepos.Count;
      if MaxShow > 8 then
        MaxShow := 8;
      for I := 0 to MaxShow - 1 do
        RepoListing := RepoListing + ManagedRepos.Strings[I] + #13#10;
      MsgText := MsgText +
        CustomMessage('UninstallManagedReposHeader') + #13#10 +
        RepoListing + #13#10 +
        CustomMessage('UninstallManagedReposNote') + #13#10 + #13#10;
    end;

    if CowLayers.Count > 0 then begin
      CowListing := '';
      MaxShow := CowLayers.Count;
      if MaxShow > 8 then
        MaxShow := 8;
      for I := 0 to MaxShow - 1 do
        CowListing := CowListing + CowLayers.Strings[I] + #13#10;
      MsgText := MsgText +
        CustomMessage('UninstallCowLayersHeader') + #13#10 +
        CowListing + #13#10 +
        CustomMessage('UninstallCowLayersNote') + #13#10 + #13#10;
    end;

    MsgText := MsgText + CustomMessage('UninstallActiveMountsFooter');

    if MsgBox(MsgText, mbConfirmation, MB_YESNO) <> IDYES then begin
      Result := False;
      Exit;
    end;
    if MsgBox(CustomMessage('UninstallConfirm2'), mbConfirmation, MB_YESNO) <> IDYES then begin
      Result := False;
      Exit;
    end;
    GUninstallKeepMetadata := (MsgBox(CustomMessage('UninstallKeepMetadataPrompt'), mbConfirmation, MB_YESNO) = IDYES);
  finally
    SeenPaths.Free;
    DisplayItems.Free;
    ManagedRepos.Free;
    CowLayers.Free;
  end;
end;

procedure CleanupLegacyProgramFilesStage(const AppDir: string);
var
  LegacyPfRoot, LegacyPfSvcRoot: string;
begin
  LegacyPfRoot := ExpandConstant('{commonpf64}\PlyFS');
  LegacyPfSvcRoot := LegacyPfRoot + '\service';
  if DirExists(LegacyPfSvcRoot) then begin
    DelTree(LegacyPfSvcRoot, True, True, True);
    if (AppDir = '') or (Lowercase(RemoveBackslashUnlessRoot(AppDir)) <> Lowercase(RemoveBackslashUnlessRoot(LegacyPfRoot))) then
      RemoveDir(LegacyPfRoot);
  end;
end;

function BackupBinariesForUpgrade(const AppDir, BinDir: string): Boolean;
var
  BackupDir, SysDir: string;
  ResultCode: Integer;
  Ok: Boolean;
begin
  Result := False;
  if (not DirExists(BinDir)) or (not FileExists(BinDir + '\plyfs.exe')) then
    Exit;
  BackupDir := AppDir + '\prev-version';
  // Wipe prev-version cleanly so reproducible pre-1980 timestamps never confuse robocopy.
  if DirExists(BackupDir) then
    DelTree(BackupDir, True, True, True);
  if not ForceDirectories(BackupDir) then
    Exit;
  SysDir := ExpandConstant('{sys}');
  Ok := Exec(SysDir + '\robocopy.exe',
    '"' + BinDir + '" "' + BackupDir + '" /MIR /IS /IT /XF *.plyfs-old.* /R:2 /W:1 /NFL /NDL /NJH /NJS /NP',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // Robocopy returns 0..7 for success, >=8 for errors.
  Result := Ok and (ResultCode >= 0) and (ResultCode <= 7);
  if Result then begin
    GUpgradeBackupCreated := True;
    GUpgradeBackupDir := BackupDir;
    Log('Upgrade backup saved to: ' + BackupDir);
  end else begin
    Log('Upgrade backup failed (robocopy exit=' + IntToStr(ResultCode) + ')');
  end;
end;

function RestoreBinariesFromBackup(const BinDir, BackupDir: string): Boolean;
var
  SysDir: string;
  ResultCode: Integer;
  Ok: Boolean;
begin
  Result := False;
  if (BackupDir = '') or (not DirExists(BackupDir)) then
    Exit;
  SysDir := ExpandConstant('{sys}');
  Ok := Exec(SysDir + '\robocopy.exe',
    '"' + BackupDir + '" "' + BinDir + '" /MIR /IS /IT /R:2 /W:1 /NFL /NDL /NJH /NJS /NP',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := Ok and (ResultCode >= 0) and (ResultCode <= 7);
  if Result then
    Log('Upgrade rollback restore succeeded (robocopy exit=' + IntToStr(ResultCode) + ')')
  else
    Log('Upgrade rollback restore failed (robocopy exit=' + IntToStr(ResultCode) + ')');
end;

procedure WriteInstallMetaAndUpdateTasks(const AppDir, BinDir, PlyfsExe: string);
var
  Edition, InstallMode, ElevatedStr, JsonText: string;
  DummyCode: Integer;
begin
  if not FileExists(PlyfsExe) then
    Exit;
  if FileExists(BinDir + '\plugins\dwarfs-backend.dll') then
    Edition := 'full-gpl'
  else
    Edition := 'mit';
  if IsAdminInstallMode then
    InstallMode := 'machine'
  else
    InstallMode := 'user';
  if IsAdminInstallMode and WizardIsTaskSelected('autoupdate') then
    ElevatedStr := 'true'
  else
    ElevatedStr := 'false';

  JsonText :=
    '{' + #13#10 +
    '  "schema_version": 1,' + #13#10 +
    '  "edition": "' + Edition + '",' + #13#10 +
    '  "channel": "stable",' + #13#10 +
    '  "install_mode": "' + InstallMode + '",' + #13#10 +
    '  "elevated_updater_registered": ' + ElevatedStr + #13#10 +
    '}' + #13#10;
  SaveStringToFile(AppDir + '\install-meta.json', JsonText, False);

  if IsAdminInstallMode and WizardIsTaskSelected('autoupdate') then begin
    Exec('schtasks.exe',
         '/Create /F /TN "PlyFS-AutoUpdate" /RU SYSTEM /RL HIGHEST /SC DAILY /ST 03:30 /TR "\"' + PlyfsExe + '\" update --apply-elevated"',
         '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  end else if IsAdminInstallMode then begin
    Exec('schtasks.exe', '/Delete /F /TN "PlyFS-AutoUpdate"', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  end;

  if WizardIsTaskSelected('updatecheck') then begin
    Exec('schtasks.exe',
         '/Create /F /TN "PlyFS-UpdateCheck" /SC DAILY /ST 10:00 /TR "\"' + PlyfsExe + '\" update --check-bg"',
         '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  end else begin
    Exec('schtasks.exe', '/Delete /F /TN "PlyFS-UpdateCheck"', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, BinDir, SvcExe, ActiveSvcExe, ShellExe, PsExe, SysDir: string;
  CfRoot, CfSvcRoot, PlyfsExe: string;
  VerifyCode, DummyCode, SmokeCode: Integer;
  VerifyOk, ServiceOk, SmokeOk, RollbackOk: Boolean;
begin
  AppDir := ExpandConstant('{app}');
  BinDir := AppDir + '\bin';

  if CurStep = ssInstall then begin
    GUpgradeBackupCreated := False;
    GUpgradeBackupDir := '';
    if DirExists(BinDir) and FileExists(BinDir + '\plyfs.exe') then
      BackupBinariesForUpgrade(AppDir, BinDir);
    Exit;
  end;

  if CurStep <> ssPostInstall then
    Exit;
  SvcExe := BinDir + '\plyfs-service.exe';
  ShellExe := BinDir + '\plyfs-shell-register.exe';
  PsExe := 'powershell.exe';
  SysDir := ExpandConstant('{sys}');
  CfRoot := ExpandConstant('{commoncf64}\PlyFS');
  CfSvcRoot := CfRoot + '\service';

  if WizardIsTaskSelected('addpath') then
    AddOrRemoveEnvPath(BinDir, True);

  if WizardIsTaskSelected('cowgitshim') and FileExists(BinDir + '\cowgit.exe') then
    Exec(BinDir + '\cowgit.exe', 'shim enable', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);

  if ShouldOfferEnableProjFs() and WizardIsTaskSelected('enableprojfs') then begin
    RunCheckedStep(
      CustomMessage('StepEnableProjFs'),
      SysDir + '\dism.exe',
      '/Online /Enable-Feature /FeatureName:Client-ProjFS /NoRestart',
      SW_HIDE,
      True);
  end;

  if GPreDownloadedGplPath <> '' then begin
    RunCheckedStep(
      CustomMessage('StepApplyGpl'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\download-gpl-plugins.ps1" -InstallDir "' + AppDir + '" -Version "{#MyAppVersion}" -LocalArchivePath "' + GPreDownloadedGplPath + '" -ExpectedSha256 "' + GPreDownloadedGplSha + '"',
      SW_HIDE,
      False);
  end else if WizardSilent and ShouldOfferGplDownload() and
              (not IsGplPluginsInstalledForCurrentVersion(AppDir)) and
              WizardIsTaskSelected('gplplugins') then begin
    RunCheckedStep(
      CustomMessage('StepDownloadGpl'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\download-gpl-plugins.ps1" -InstallDir "' + AppDir + '" -Version "{#MyAppVersion}"' + BuildPsMirrorArgs(),
      SW_HIDE,
      False);
  end;

  if IsAdminInstallMode and WizardIsTaskSelected('installservice') then begin
    WizardForm.StatusLabel.Caption := CustomMessage('StepVerifySvcRoot');
    ApplyProtectedAcl(AppDir);
    VerifyCode := -1;
    VerifyOk := Exec(SvcExe, '--verify-install-root', '', SW_HIDE, ewWaitUntilTerminated, VerifyCode) and (VerifyCode = 0);
    if VerifyOk then begin
      ActiveSvcExe := SvcExe;
      if DirExists(CfSvcRoot) then begin
        DelTree(CfSvcRoot, True, True, True);
        RemoveDir(CfRoot);
      end;
    end else begin
      // Ancestor directory (e.g. D:\Apps\PlyFS) allows non-admin writes, so the
      // Windows Service cannot safely launch workers directly from {app}\bin.
      // Stage only the minimal service runtime under C:\Program Files\Common Files\PlyFS\service.
      WizardForm.StatusLabel.Caption := CustomMessage('StepStageSvc');
      if MirrorDirectoryForService(BinDir, CfSvcRoot) and ApplyProtectedAcl(CfRoot) then begin
        ActiveSvcExe := CfSvcRoot + '\plyfs-service.exe';
      end else begin
        ActiveSvcExe := SvcExe;
      end;
    end;

    // Remove any existing service registration first so path relocation never hits ERROR_ALREADY_EXISTS.
    Exec(ActiveSvcExe, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    CleanupLegacyProgramFilesStage(AppDir);

    ServiceOk := RunCheckedStep(CustomMessage('StepInstallSvc'), ActiveSvcExe, '--install', SW_HIDE, False);
    if ServiceOk then
      ServiceOk := RunCheckedStep(CustomMessage('StepBootstrapCarrier'), ActiveSvcExe, '--bootstrap-carrier', SW_HIDE, False);
    if ServiceOk then
      RunCheckedStep(CustomMessage('StepStartSvc'), ActiveSvcExe, '--start', SW_HIDE, False);
  end;

  // If the user has pinned persistent mounts, restart plyfs-manager in the user session
  // so they auto-restore immediately after an upgrade without needing a re-login.
  // Under admin install, detach from Inno Setup's RedirectionGuard process tree via
  // restart-explorer.ps1 -LaunchExe so plyfs-manager and user-session workers run with
  // RedirectionTrust=0 (avoiding ERROR_UNTRUSTED_MOUNT_POINT on user-owned mount points).
  if HasUserPersistentMounts() and FileExists(BinDir + '\plyfs-manager.exe') then begin
    if IsAdminInstallMode and FileExists(AppDir + '\scripts\restart-explorer.ps1') then begin
      Exec(PsExe,
        '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + AppDir + '\scripts\restart-explorer.ps1" -LaunchExe "' + BinDir + '\plyfs-manager.exe"',
        '', SW_HIDE, ewNoWait, DummyCode);
    end else begin
      try
        ExecAsOriginalUser(BinDir + '\plyfs-manager.exe', '', '', SW_HIDE, ewNoWait, DummyCode);
      except
        Exec(BinDir + '\plyfs-manager.exe', '', '', SW_HIDE, ewNoWait, DummyCode);
      end;
    end;
  end;

  if IsAdminInstallMode and WizardIsTaskSelected('registershell') then begin
    RunCheckedStep(
      CustomMessage('StepRegisterShell'),
      ShellExe,
      'register --product-dir "' + BinDir + '" --migrate-or-replace',
      SW_HIDE,
      False);
  end;

  if BUNDLED_WINFSP_MSI and NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp') then begin
    ExtractTemporaryFile(WINFSP_MSI_FILE);
    GPreDownloadedWinFspPath := ExpandConstant('{tmp}\' + WINFSP_MSI_FILE);
    if Lowercase(GetSHA256OfFile(GPreDownloadedWinFspPath)) <> Lowercase(WINFSP_MSI_SHA256) then begin
      GPreDownloadedWinFspPath := '';
      if not WizardSilent then
        MsgBox(CustomMessage('BundledWinFspHashMismatch'), mbError, MB_OK);
    end;
  end;

  if GPreDownloadedWinFspPath <> '' then begin
    if WizardSilent then begin
      RunCheckedStep(
        CustomMessage('StepInstallWinFsp'),
        SysDir + '\msiexec.exe',
        '/i "' + GPreDownloadedWinFspPath + '" /qn /norestart',
        SW_HIDE,
        True);
    end else begin
      RunCheckedStep(
        CustomMessage('StepInstallWinFsp'),
        SysDir + '\msiexec.exe',
        '/i "' + GPreDownloadedWinFspPath + '" /passive /norestart',
        SW_SHOWNORMAL,
        True);
    end;
  end else if WizardSilent and (not BUNDLED_WINFSP_MSI) and NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp') then begin
    RunCheckedStep(
      CustomMessage('StepInstallWinFsp'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver winfsp -Silent' + BuildPsMirrorArgs(),
      SW_HIDE,
      True);
  end;

  if BUNDLED_DOKANY_MSI and NeedDokanyDriver() and WizardIsTaskSelected('installdokany') then begin
    ExtractTemporaryFile(DOKANY_MSI_FILE);
    GPreDownloadedDokanyPath := ExpandConstant('{tmp}\' + DOKANY_MSI_FILE);
    if Lowercase(GetSHA256OfFile(GPreDownloadedDokanyPath)) <> Lowercase(DOKANY_MSI_SHA256) then begin
      GPreDownloadedDokanyPath := '';
      if not WizardSilent then
        MsgBox(CustomMessage('BundledDokanyHashMismatch'), mbError, MB_OK);
    end;
  end;

  if GPreDownloadedDokanyPath <> '' then begin
    InstallDokanyMsiWithUpgrade(SysDir, GPreDownloadedDokanyPath);
  end else if WizardSilent and (not BUNDLED_DOKANY_MSI) and NeedDokanyDriver() and WizardIsTaskSelected('installdokany') then begin
    RunCheckedStep(
      CustomMessage('StepInstallDokany'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver dokany -Silent' + BuildPsMirrorArgs(),
      SW_HIDE,
      True);
  end;

  // Post-upgrade startup sanity gate: run `plyfs doctor --smoke` (zero-driver)
  // and automatically roll back to prev-version\ if it exits non-zero.
  PlyfsExe := BinDir + '\plyfs.exe';
  if GUpgradeBackupCreated and FileExists(PlyfsExe) then begin
    WizardForm.StatusLabel.Caption := CustomMessage('StepSmokeCheck');
    SmokeCode := -1;
    SmokeOk := Exec(PlyfsExe, 'doctor --smoke', '', SW_HIDE, ewWaitUntilTerminated, SmokeCode) and (SmokeCode = 0);
    if not SmokeOk then begin
      Log('Post-upgrade smoke check failed (exit=' + IntToStr(SmokeCode) + '); rolling back from ' + GUpgradeBackupDir);
      StopExistingPlyFsService();
      StopRunningPlyFsUserProcesses();
      RollbackOk := RestoreBinariesFromBackup(BinDir, GUpgradeBackupDir);
      if RollbackOk and IsAdminInstallMode and WizardIsTaskSelected('installservice') then begin
        VerifyCode := -1;
        VerifyOk := Exec(SvcExe, '--verify-install-root', '', SW_HIDE, ewWaitUntilTerminated, VerifyCode) and (VerifyCode = 0);
        if VerifyOk then begin
          ActiveSvcExe := SvcExe;
        end else if MirrorDirectoryForService(BinDir, CfSvcRoot) and ApplyProtectedAcl(CfRoot) then begin
          ActiveSvcExe := CfSvcRoot + '\plyfs-service.exe';
        end else begin
          ActiveSvcExe := SvcExe;
        end;
        Exec(ActiveSvcExe, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
        if Exec(ActiveSvcExe, '--install', '', SW_HIDE, ewWaitUntilTerminated, DummyCode) and (DummyCode = 0) then begin
          Exec(ActiveSvcExe, '--bootstrap-carrier', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
          Exec(ActiveSvcExe, '--start', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
        end;
      end;
      if not WizardSilent then begin
        if RollbackOk then
          MsgBox(FmtMessage(CustomMessage('UpgradeRollbackSucceeded'), [IntToStr(SmokeCode)]), mbError, MB_OK)
        else
          MsgBox(FmtMessage(CustomMessage('UpgradeRollbackFailed'), [IntToStr(SmokeCode), GUpgradeBackupDir]), mbError, MB_OK);
      end;
      Exit;
    end;
    Log('Post-upgrade smoke check passed (exit=0).');
  end;

  WriteInstallMetaAndUpdateTasks(ExpandConstant('{app}'), BinDir, PlyfsExe);

  if GDriverRebootRequired and (not WizardSilent) then begin
    MsgBox(CustomMessage('DriverRebootHint'), mbInformation, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, BinDir, PluginsDir, ShellExe, PlyfsExe: string;
  CfRoot, CfSvcRoot, RuntimeDir, LocalRoot, ProgDataRoot: string;
  DummyCode: Integer;
  RenamedBin, RenamedPlugins: Boolean;
begin
  if CurUninstallStep = usUninstall then begin
    // Shared kernel drivers (Dokany 2 / WinFsp) may also be used by third-party apps
    // (rclone, Cryptomator, etc.) and are intentionally NEVER uninstalled by PlyFS.
    GUninstallRenamedLocked := False;
    BinDir := ExpandConstant('{app}\bin');
    PlyfsExe := BinDir + '\plyfs.exe';
    // Gracefully unmount all active temporary & persistent mounts first so ProjFS
    // placeholders, temporary user-mounts dirs, and persistent registrations clean up cleanly.
    if FileExists(PlyfsExe) then begin
      Exec(PlyfsExe, 'unmount --all', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
      Sleep(400);
    end;
    if FileExists(BinDir + '\cowgit.exe') then begin
      Exec(BinDir + '\cowgit.exe', 'unmount --all', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
      Exec(BinDir + '\cowgit.exe', 'shim disable', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    end;
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'PlyFSManager');
    Exec('schtasks.exe', '/Delete /F /TN "PlyFS-UpdateCheck"', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    Exec('schtasks.exe', '/Delete /F /TN "PlyFS-AutoUpdate"', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    ShellExe := BinDir + '\plyfs-shell-register.exe';
    if FileExists(ShellExe) then
      Exec(ShellExe, 'unregister --product-dir "' + BinDir + '"', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    UninstallExistingPlyFsService();
    StopRunningPlyFsUserProcesses();
    RenamedBin := SweepAndRenameLockedDir(BinDir);
    RenamedPlugins := SweepAndRenameLockedDir(BinDir + '\plugins');
    GUninstallRenamedLocked := RenamedBin or RenamedPlugins;
    Exit;
  end;

  if CurUninstallStep = usPostUninstall then begin
    AppDir := ExpandConstant('{app}');
    BinDir := AppDir + '\bin';
    PluginsDir := BinDir + '\plugins';
    AddOrRemoveEnvPath(BinDir, False);

    // Clean up PlyFS runtime state files and empty runtime directories (never delete non-empty unknown user files).
    LocalRoot := ExpandConstant('{localappdata}\PlyFS');
    RuntimeDir := LocalRoot + '\runtime';
    if DirExists(RuntimeDir) then begin
      DeleteFile(RuntimeDir + '\active-mounts.v1.tsv');
      DeleteFile(RuntimeDir + '\active-mounts.v1.tsv.tmp');
      DeleteFile(RuntimeDir + '\mount-meta.v1.tsv');
      DeleteFile(RuntimeDir + '\mount-meta.v1.tsv.tmp');
      DeleteFile(RuntimeDir + '\user-persistent-mounts.v1.tsv');
      DeleteFile(RuntimeDir + '\user-persistent-mounts.v1.tsv.tmp');
      DeleteFile(RuntimeDir + '\manager.json');
      DeleteFile(RuntimeDir + '\manager.lock');
      if DirExists(RuntimeDir + '\caller-mount-outbox') then
        DelTree(RuntimeDir + '\caller-mount-outbox', True, True, True);
      if DirExists(RuntimeDir + '\sessions') then
        DelTree(RuntimeDir + '\sessions', True, True, True);
      RemoveDir(RuntimeDir + '\user-mounts');
      RemoveDir(RuntimeDir);
    end;
    if not GUninstallKeepMetadata then begin
      DeleteFile(LocalRoot + '\unmount-history.jsonl');
      DeleteFile(LocalRoot + '\config.toml');
    end;
    RemoveDir(LocalRoot);

    if IsAdminInstallMode then begin
      CfRoot := ExpandConstant('{commoncf64}\PlyFS');
      CfSvcRoot := CfRoot + '\service';
      if DirExists(CfSvcRoot) then begin
        DelTree(CfSvcRoot, True, True, True);
        RemoveDir(CfRoot);
      end;
      CleanupLegacyProgramFilesStage('');
      ProgDataRoot := ExpandConstant('{commonappdata}\PlyFS');
      if DirExists(ProgDataRoot) then begin
        if DirExists(ProgDataRoot + '\service') then
          DelTree(ProgDataRoot + '\service', True, True, True);
        if DirExists(ProgDataRoot + '\logs') then
          DelTree(ProgDataRoot + '\logs', True, True, True);
        RemoveDir(ProgDataRoot);
      end;
      if GUninstallRenamedLocked then begin
        if DirExists(PluginsDir) then
          MoveFileExDeleteOnReboot(PluginsDir, 0, PLYFS_MOVEFILE_DELAY_UNTIL_REBOOT);
        if DirExists(BinDir) then
          MoveFileExDeleteOnReboot(BinDir, 0, PLYFS_MOVEFILE_DELAY_UNTIL_REBOOT);
        if DirExists(AppDir) then
          MoveFileExDeleteOnReboot(AppDir, 0, PLYFS_MOVEFILE_DELAY_UNTIL_REBOOT);
      end;
    end;
  end;
end;
