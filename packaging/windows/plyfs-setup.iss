#ifndef MyAppVersion
  #define MyAppVersion "0.3.2"
#endif
#ifndef MyPeVersion
  #define MyPeVersion "0.3.2.0"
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
english.TaskEnableProjFs=Enable built-in Windows ProjFS (zero-driver fallback, pure MIT, supports Process Plan)
chinesesimplified.TaskEnableProjFs=启用 Windows 内置 ProjFS（免驱动兜底，纯 MIT，支持受控进程计划）
english.TaskInstallService=Install and start PlyFS Windows Service (enables Explorer context menu & background mounts)
chinesesimplified.TaskInstallService=安装并启动 PlyFS Windows 服务（启用资源管理器右键菜单与后台挂载）
english.TaskRegisterShell=Add Explorer context menu (PlyFS cascading menu & folder unmount; requires PlyFS Windows Service)
chinesesimplified.TaskRegisterShell=添加资源管理器右键菜单（PlyFS 级联菜单与目录卸载，依赖 PlyFS Windows 服务）
english.TaskGplPlugins=Optional: Online download & install GPL/LGPL plugins (Dokany 2 / WinFsp frontends, DwarFS, ntfs-3g, fuse2fs)
chinesesimplified.TaskGplPlugins=可选：在线下载并安装 GPL/LGPL 扩展插件（Dokany 2 / WinFsp 前端、DwarFS、ntfs-3g、fuse2fs）
english.TaskInstallWinFsp=Optional: Online download & install WinFsp driver (GPL fallback; select GPL/LGPL plugins above)
chinesesimplified.TaskInstallWinFsp=可选：在线下载并安装 WinFsp 驱动（GPL 备选前端，需勾选上方 GPL/LGPL 插件）
english.TaskInstallDokany=Recommended (LGPL-3.0): Online download & install Dokany 2 driver (primary zero-disk-write engine; select or bundle GPL/LGPL plugins)
chinesesimplified.TaskInstallDokany=推荐（LGPL-3.0）：在线下载并安装 Dokany 2 驱动（首选零盘写入主引擎，局部读取不落盘；需勾选或已内置 GPL/LGPL 插件）
english.TaskInstallDokanyBundled=Recommended (LGPL-3.0): Install built-in official Dokany 2 driver (offline, primary zero-disk-write engine)
chinesesimplified.TaskInstallDokanyBundled=推荐（LGPL-3.0）：安装内置官方 Dokany 2 驱动（离线免下载，首选零盘写入主引擎，局部读取不落盘）
english.DriverRebootHint=The driver installation succeeded, and Windows requested a reboot (code 3010) to activate the new driver.%nBefore rebooting, PlyFS will automatically use built-in Windows ProjFS seamlessly.
chinesesimplified.DriverRebootHint=驱动已安装成功，Windows 需要重启一次（退出码 3010）以激活新版驱动。%n重启前 PlyFS 将自动无缝使用 Windows 内置 ProjFS，不影响正常使用。
english.BundledDokanyHashMismatch=Built-in Dokan_x64.msi SHA-256 verification failed; skipped driver installation for safety.
chinesesimplified.BundledDokanyHashMismatch=内置 Dokan_x64.msi 的 SHA-256 校验未通过，已出于安全原因跳过驱动安装。
english.RunRestartExplorer=Restart Windows Explorer to activate the updated context menu immediately (closes open folder windows)
chinesesimplified.RunRestartExplorer=重新启动 Windows 资源管理器以立即启用新版右键菜单（将关闭当前打开的文件夹窗口）
english.RunDoctor=Run plyfs doctor to verify environment readiness
chinesesimplified.RunDoctor=运行 plyfs doctor 检查运行环境状态
english.ExistingInstallPrefix=Existing installation detected: PlyFS
chinesesimplified.ExistingInstallPrefix=检测到已安装版本：PlyFS
english.ExistingInstallSuffix=. Continuing will upgrade or repair this installation.
chinesesimplified.ExistingInstallSuffix=。继续安装将直接覆盖升级或修复当前安装。
english.DetectedDriversTitle=Detected mount drivers on this PC:
chinesesimplified.DetectedDriversTitle=当前计算机已检测到的挂载驱动：
english.DriverProjFs=  - Windows ProjFS (built-in, zero-driver fallback):
chinesesimplified.DriverProjFs=  - Windows ProjFS（系统内置，免驱动兜底）：
english.DriverWinFsp=  - WinFsp (optional fallback):
chinesesimplified.DriverWinFsp=  - WinFsp（可选备选）：
english.DriverDokany=  - Dokany 2 (recommended, zero-write primary, LGPL):
chinesesimplified.DriverDokany=  - Dokany 2（推荐，零写入主引擎，LGPL）：
english.StatusReady=Ready
chinesesimplified.StatusReady=已就绪
english.StatusNotEnabledAuto=Not enabled (will offer to enable automatically)
chinesesimplified.StatusNotEnabledAuto=未启用（安装步骤将提供自动启用选项）
english.StatusNotEnabledAdmin=Not enabled (run installer as Admin or `plyfs doctor --fix`)
chinesesimplified.StatusNotEnabledAdmin=未启用（请以管理员运行安装程序，或执行 `plyfs doctor --fix`）
english.StatusInstalled=Installed
chinesesimplified.StatusInstalled=已安装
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
english.StepRegisterShell=Registering Explorer context menu (migrating legacy entries if present)...
chinesesimplified.StepRegisterShell=正在注册资源管理器右键菜单（如有旧版注册将自动迁移）...
english.StepInstallWinFsp=Installing optional WinFsp fallback driver...
chinesesimplified.StepInstallWinFsp=正在安装可选 WinFsp 备选驱动...
english.StepInstallDokany=Installing Dokany 2 driver (primary zero-write engine)...
chinesesimplified.StepInstallDokany=正在安装 Dokany 2 驱动（首选零写入主引擎）...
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
english.UninstallActiveMountsHeader=The following PlyFS mounted directories were detected:
chinesesimplified.UninstallActiveMountsHeader=检测到以下 PlyFS 挂载目录：
english.UninstallActiveMountsMore=  ... and %1 more mounted director(ies)
chinesesimplified.UninstallActiveMountsMore=  ……以及另外 %1 个挂载目录
english.UninstallActiveMountsFooter=Before uninstalling, PlyFS will gracefully unmount all of them, clean up virtual directory placeholders, and remove pinned mount entries.%nPlease save and close any applications currently accessing these folders.%n%nUnmount them and continue uninstalling PlyFS?
chinesesimplified.UninstallActiveMountsFooter=卸载前将自动优雅卸载上述全部挂载、清理虚拟目录占位，并移除固定挂载配置。%n请先保存并关闭正在访问这些目录的程序，以免目录被占用。%n%n是否卸载这些挂载并继续卸载 PlyFS？
english.MountTagTemp=temporary
chinesesimplified.MountTagTemp=临时
english.MountTagPersistent=persistent
chinesesimplified.MountTagPersistent=固定
english.WineUnsupportedError=Wine compatibility layer detected.%n%nPlyFS for Windows relies on Windows kernel filesystem drivers (ProjFS / Dokany 2 / WinFsp) and cannot mount under Wine or Proton.%n%nPlease install the native Linux FUSE3 or macOS Universal build directly on your host OS:%n  curl -fsSL https://plyfs.github.io/install.sh | sh%n%n(On Linux/Steam Deck, mount your image on the host with native PlyFS and point Wine/Proton at the mounted directory.)
chinesesimplified.WineUnsupportedError=检测到当前运行在 Wine 兼容层环境下。%n%nPlyFS Windows 版依赖 Windows 内核级文件系统驱动（ProjFS / Dokany 2 / WinFsp），无法在 Wine 或 Proton 中完成挂载。%n%n请直接在宿主机安装原生 Linux FUSE3 或 macOS Universal 版本：%n  curl -fsSL https://plyfs.github.io/install.sh | sh%n%n（如需在 Linux / Steam Deck 的 Proton 中运行镜像内游戏，请用宿主机原生 PlyFS 挂载后将挂载目录提供给 Wine/Proton。）

[Tasks]
Name: "addpath"; Description: "{cm:TaskAddPath}"
Name: "cowgitshim"; Description: "{cm:TaskCowgitShim}"; Flags: unchecked
Name: "enableprojfs"; Description: "{cm:TaskEnableProjFs}"; Check: ShouldOfferEnableProjFs
Name: "installservice"; Description: "{cm:TaskInstallService}"; Check: IsAdminInstallMode
Name: "registershell"; Description: "{cm:TaskRegisterShell}"; Check: IsAdminInstallMode
Name: "gplplugins"; Description: "{cm:TaskGplPlugins}"; Check: ShouldOfferGplDownload; Flags: unchecked
Name: "installwinfsp"; Description: "{cm:TaskInstallWinFsp}"; Check: NeedWinFspDriver; Flags: unchecked
#if MyBundledDokanyMsi == "1"
Name: "installdokany"; Description: "{cm:TaskInstallDokanyBundled}"; Check: NeedDokanyDriver
#else
Name: "installdokany"; Description: "{cm:TaskInstallDokany}"; Check: NeedDokanyDriver; Flags: unchecked
#endif

[Files]
Source: "{#MyStageDir}\*"; DestDir: "{app}"; Excludes: "prereq\Dokan_x64.msi"; Flags: ignoreversion recursesubdirs createallsubdirs restartreplace uninsrestartdelete
Source: "download-gpl-plugins.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "install-driver-prereq.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "restart-explorer.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
#if MyBundledDokanyMsi == "1"
; Official unmodified WHQL-signed Dokan_x64.msi (LGPL-3.0); extracted on demand only when selected and not yet installed.
Source: "{#MyDokanyMsiPath}"; DestName: "Dokan_x64.msi"; Flags: dontcopy
#endif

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
  DOKANY_MSI_URL = 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/Dokan_x64.msi';
  DOKANY_MSI_SHA256 = '69ff8cb37bfec3a75921c85ffd1c6370b50a9ec4ecef2cf3a009d488dcbf5465';
  DOKANY_MSI_FILE = 'Dokan_x64.msi';
  GPL_RELEASE_BASE_URL = 'https://github.com/plyfs/plyfs/releases/download/v{#MyAppVersion}';
  GPL_TARXZ_PINNED_SHA256 = '{#MyGplTarXzSha256}';
  GPL_ZIP_PINNED_SHA256 = '{#MyGplZipSha256}';
  BUNDLED_GPL_PLUGINS = {#MyBundledGplPlugins} = 1;
  BUNDLED_DOKANY_MSI = {#MyBundledDokanyMsi} = 1;
  DEFAULT_MIRRORS_JSON_URL = 'https://plyfs.github.io/mirrors.json';

var
  GUninstallRenamedLocked: Boolean;
  GInstallReplacedLockedShell: Boolean;
  GDriverRebootRequired: Boolean;
  GDownloadPage: TDownloadWizardPage;
  GPreDownloadedGplPath: string;
  GPreDownloadedGplSha: string;
  GPreDownloadedWinFspPath: string;
  GPreDownloadedDokanyPath: string;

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

function IsWinFspInstalled(): Boolean;
begin
  Result :=
    FileExists(ExpandConstant('{commonpf64}\WinFsp\bin\winfsp-x64.dll')) or
    FileExists(ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-x64.dll')) or
    FileExists(ExpandConstant('{sys}\winfsp-x64.dll'));
end;

function IsDokanyInstalled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\dokan2.dll'));
end;

function ShouldOfferEnableProjFs(): Boolean;
begin
  Result := IsAdminInstallMode and (not IsProjFsReady());
end;

function NeedWinFspDriver(): Boolean;
begin
  Result := not IsWinFspInstalled();
end;

function NeedDokanyDriver(): Boolean;
begin
  Result := not IsDokanyInstalled();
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
  Prefix, CandidateUrl, SourceLabel, TargetPath: string;
begin
  Result := False;
  OutPath := '';
  OutError := '';
  Aborted := False;
  TargetPath := ExpandConstant('{tmp}\') + DestBaseName;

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

  WantGpl := ShouldOfferGplDownload() and WizardIsTaskSelected('gplplugins');
  WantWinFsp := NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp');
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
  OldVer, OldLoc, Summary: string;
begin
  Summary := '';
  if QueryExistingInstall(OldVer, OldLoc) then begin
    Summary := Summary + #13#10 + #13#10 +
      CustomMessage('ExistingInstallPrefix') + ' ' + OldVer;
    if OldLoc <> '' then
      Summary := Summary + ' (' + OldLoc + ')';
    Summary := Summary + CustomMessage('ExistingInstallSuffix');
  end;

  Summary := Summary + #13#10 + #13#10 + CustomMessage('DetectedDriversTitle') + #13#10 +
    CustomMessage('DriverProjFs') + ' ';
  if IsProjFsReady() then
    Summary := Summary + CustomMessage('StatusReady')
  else if IsAdminInstallMode then
    Summary := Summary + CustomMessage('StatusNotEnabledAuto')
  else
    Summary := Summary + CustomMessage('StatusNotEnabledAdmin');

  Summary := Summary + #13#10 + CustomMessage('DriverWinFsp') + ' ';
  if IsWinFspInstalled() then
    Summary := Summary + CustomMessage('StatusInstalled')
  else
    Summary := Summary + CustomMessage('StatusNotInstalled');

  Summary := Summary + #13#10 + CustomMessage('DriverDokany') + ' ';
  if IsDokanyInstalled() then
    Summary := Summary + CustomMessage('StatusInstalled')
  else
    Summary := Summary + CustomMessage('StatusNotInstalled');

  WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption + Summary;
  GDownloadPage := CreateDownloadPage(
    CustomMessage('DownloadPageTitle'),
    CustomMessage('DownloadPageDesc'),
    @OnNativeDownloadProgress);
  GDownloadPage.ShowBaseNameInsteadOfUrl := True;
end;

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
    '"' + SrcDir + '" "' + DstDir + '" /MIR /IS /IT /XF plyfs.exe plyfs-sshfs.exe cowgit.exe git-cow.exe plyfs-manager.exe plyfs-control-sdk.dll plyfs-shell-command.dll plyfs-shell-open.exe plyfs-shell-register.exe *.plyfs-old.* /R:2 /W:1 /NFL /NDL /NJH /NJS /NP',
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
  BinDir, PlyfsExe: string;
  DummyCode: Integer;
begin
  Result := '';
  GInstallReplacedLockedShell := False;
  BinDir := ExpandConstant('{app}\bin');
  PlyfsExe := BinDir + '\plyfs.exe';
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

function InitializeUninstall(): Boolean;
var
  RuntimeDir, Listing, MsgText: string;
  SeenPaths, DisplayItems: TStringList;
  I, MaxShow: Integer;
begin
  Result := True;
  if UninstallSilent then
    Exit;

  RuntimeDir := ExpandConstant('{localappdata}\PlyFS\runtime');
  SeenPaths := TStringList.Create;
  DisplayItems := TStringList.Create;
  try
    CollectManagedMountsFromTsv(RuntimeDir + '\active-mounts.v1.tsv', False, SeenPaths, DisplayItems);
    CollectManagedMountsFromTsv(RuntimeDir + '\user-persistent-mounts.v1.tsv', True, SeenPaths, DisplayItems);

    if DisplayItems.Count = 0 then
      Exit;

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
      Listing + #13#10 +
      CustomMessage('UninstallActiveMountsFooter');

    if MsgBox(MsgText, mbConfirmation, MB_YESNO) <> IDYES then
      Result := False;
  finally
    SeenPaths.Free;
    DisplayItems.Free;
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

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, BinDir, SvcExe, ActiveSvcExe, ShellExe, PsExe, SysDir: string;
  CfRoot, CfSvcRoot: string;
  VerifyCode, DummyCode: Integer;
  VerifyOk, ServiceOk: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;

  AppDir := ExpandConstant('{app}');
  BinDir := AppDir + '\bin';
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
  end else if WizardSilent and ShouldOfferGplDownload() and WizardIsTaskSelected('gplplugins') then begin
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

  if GPreDownloadedWinFspPath <> '' then begin
    RunCheckedStep(
      CustomMessage('StepInstallWinFsp'),
      SysDir + '\msiexec.exe',
      '/i "' + GPreDownloadedWinFspPath + '" /passive /norestart',
      SW_SHOWNORMAL,
      True);
  end else if WizardSilent and NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp') then begin
    RunCheckedStep(
      CustomMessage('StepInstallWinFsp'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver winfsp' + BuildPsMirrorArgs(),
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
    if WizardSilent then begin
      RunCheckedStep(
        CustomMessage('StepInstallDokany'),
        SysDir + '\msiexec.exe',
        '/i "' + GPreDownloadedDokanyPath + '" /qn /norestart',
        SW_HIDE,
        True);
    end else begin
      RunCheckedStep(
        CustomMessage('StepInstallDokany'),
        SysDir + '\msiexec.exe',
        '/i "' + GPreDownloadedDokanyPath + '" /passive /norestart',
        SW_SHOWNORMAL,
        True);
    end;
  end else if WizardSilent and (not BUNDLED_DOKANY_MSI) and NeedDokanyDriver() and WizardIsTaskSelected('installdokany') then begin
    RunCheckedStep(
      CustomMessage('StepInstallDokany'),
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver dokany -Silent' + BuildPsMirrorArgs(),
      SW_HIDE,
      True);
  end;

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
    if FileExists(BinDir + '\cowgit.exe') then
      Exec(BinDir + '\cowgit.exe', 'shim disable', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'PlyFSManager');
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
