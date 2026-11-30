#ifndef MyAppVersion
  #define MyAppVersion "0.1.2"
#endif
#ifndef MyPeVersion
  #define MyPeVersion "0.1.2.0"
#endif
#ifndef MyStageDir
  #define MyStageDir "stage-mit"
#endif
#ifndef MyOutDir
  #define MyOutDir "dist"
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

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addpath"; Description: "Add plyfs CLI (bin\) to PATH"
Name: "enableprojfs"; Description: "Enable built-in Windows ProjFS (recommended, pure MIT, no third-party driver)"; Check: ShouldOfferEnableProjFs
Name: "installservice"; Description: "Install and start PlyFS Windows Service (enables Explorer context menu & background mounts)"; Check: IsAdminInstallMode
Name: "registershell"; Description: "Add Explorer context menu (Open as Folder with PlyFS; requires PlyFS Windows Service)"; Check: IsAdminInstallMode
Name: "gplplugins"; Description: "Optional: Download GPL/LGPL plugins (WinFsp/Dokany 2 frontends, DwarFS, ntfs-3g, fuse2fs) from GitHub Releases"; Flags: unchecked
Name: "installwinfsp"; Description: "Optional: Download & install WinFsp driver (fallback if Windows ProjFS is unavailable; select GPL/LGPL plugins above)"; Check: NeedWinFspDriver; Flags: unchecked
Name: "installdokany"; Description: "Optional: Download & install Dokany 2 driver (LGPL fallback if Windows ProjFS is unavailable; select GPL/LGPL plugins above)"; Check: NeedDokanyDriver; Flags: unchecked

[Files]
Source: "{#MyStageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "download-gpl-plugins.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "install-driver-prereq.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion

[Run]
Filename: "cmd.exe"; Parameters: "/c ""chcp 65001 >nul && ""{app}\bin\plyfs.exe"" doctor && echo. && pause"""; Description: "Run plyfs doctor to verify environment readiness"; Flags: postinstall unchecked nowait skipifsilent

[UninstallRun]
Filename: "{app}\bin\plyfs-shell-register.exe"; Parameters: "unregister --product-dir ""{app}\bin"""; RunOnceId: "PlyFSUnregShell"; Flags: runhidden waituntilterminated
Filename: "{app}\bin\plyfs-service.exe"; Parameters: "--uninstall"; Check: IsAdminInstallMode; RunOnceId: "PlyFSUninstallSvc"; Flags: runhidden waituntilterminated

[UninstallDelete]
Type: filesandordirs; Name: "{app}\bin\plugins"
Type: filesandordirs; Name: "{app}\licenses"
Type: files; Name: "{app}\THIRD_PARTY_NOTICES.txt"
Type: files; Name: "{app}\release-manifest.json"
Type: files; Name: "{app}\release-manifest.json.sha256"

[Code]
const
  PLYFS_ATTR_REPARSE_POINT = $00000400;
  PLYFS_INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
  APP_UNINSTALL_KEY = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8D6B5E2E-2E3D-4B21-A53F-98C47B6B7C11}_is1';

function GetFileAttributesW(lpFileName: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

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
      'Existing installation detected: PlyFS ' + OldVer;
    if OldLoc <> '' then
      Summary := Summary + ' (' + OldLoc + ')';
    Summary := Summary + '. Continuing will upgrade or repair this installation.';
  end;

  Summary := Summary + #13#10 + #13#10 + 'Detected mount drivers on this PC:' + #13#10 +
    '  - Windows ProjFS (built-in, recommended): ';
  if IsProjFsReady() then
    Summary := Summary + 'Ready'
  else if IsAdminInstallMode then
    Summary := Summary + 'Not enabled (will offer to enable automatically)'
  else
    Summary := Summary + 'Not enabled (run installer as Admin or `plyfs doctor --fix`)';

  Summary := Summary + #13#10 + '  - WinFsp (optional fallback): ';
  if IsWinFspInstalled() then
    Summary := Summary + 'Installed'
  else
    Summary := Summary + 'Not installed';

  Summary := Summary + #13#10 + '  - Dokany 2 (optional fallback): ';
  if IsDokanyInstalled() then
    Summary := Summary + 'Installed'
  else
    Summary := Summary + 'Not installed';

  WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption + Summary;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  BadPath: string;
begin
  Result := True;
  if CurPageID = wpSelectDir then begin
    if HasReparsePointAncestor(WizardDirValue, BadPath) then begin
      MsgBox(
        'The selected installation path passes through a symbolic link or directory junction:' + #13#10 +
        '  ' + BadPath + #13#10 + #13#10 +
        'For security reasons, PlyFS Windows Service refuses to launch workers from symbolic link or junction paths.' + #13#10 +
        'Please select the real physical drive path directly (for example, C:\Program Files\PlyFS or D:\PlyFS).',
        mbError, MB_OK);
      Result := False;
      Exit;
    end;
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
        StepTitle + ' failed (exit code: ' + IntToStr(ResultCode) + ').' + #13#10 + #13#10 +
        'Command: ' + ExePath + ' ' + Params + #13#10 + #13#10 +
        'Core CLI files remain installed. Run `plyfs doctor` in a terminal to diagnose.',
        mbError, MB_OK);
    end;
    Exit;
  end;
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
  if not ForceDirectories(DstDir) then
    Exit;
  SysDir := ExpandConstant('{sys}');
  // Copy only the minimal privileged service closure (service + worker + runtime DLLs + plugins);
  // user-side CLI, Manager, Control SDK, and Explorer shell binaries stay exclusively in {app}\bin.
  Ok := Exec(SysDir + '\robocopy.exe',
    '"' + SrcDir + '" "' + DstDir + '" /MIR /XF plyfs.exe plyfs-manager.exe plyfs-control-sdk.dll plyfs-shell-command.dll plyfs-shell-open.exe plyfs-shell-register.exe /R:2 /W:1 /NFL /NDL /NJH /NJS /NP',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // Robocopy returns 0..7 for success, >=8 for errors.
  Result := Ok and (ResultCode >= 0) and (ResultCode <= 7);
end;

procedure StopExistingPlyFsService();
var
  CfSvc, LegacyPfSvc, AppSvc: string;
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
  if CurStep = ssInstall then begin
    StopExistingPlyFsService();
    Exit;
  end;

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

  if ShouldOfferEnableProjFs() and WizardIsTaskSelected('enableprojfs') then begin
    RunCheckedStep(
      'Enabling built-in Windows ProjFS (Client-ProjFS)...',
      SysDir + '\dism.exe',
      '/Online /Enable-Feature /FeatureName:Client-ProjFS /NoRestart',
      SW_HIDE,
      True);
  end;

  if WizardIsTaskSelected('gplplugins') then begin
    RunCheckedStep(
      'Downloading optional GPL/LGPL plugins...',
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\download-gpl-plugins.ps1" -InstallDir "' + AppDir + '" -Version "{#MyAppVersion}"',
      SW_SHOWNORMAL,
      False);
  end;

  if IsAdminInstallMode and WizardIsTaskSelected('installservice') then begin
    WizardForm.StatusLabel.Caption := 'Verifying PlyFS Windows Service security root...';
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
      WizardForm.StatusLabel.Caption := 'Staging minimal PlyFS Windows Service runtime under Common Files...';
      if MirrorDirectoryForService(BinDir, CfSvcRoot) and ApplyProtectedAcl(CfRoot) then begin
        ActiveSvcExe := CfSvcRoot + '\plyfs-service.exe';
      end else begin
        ActiveSvcExe := SvcExe;
      end;
    end;

    // Remove any existing service registration first so path relocation never hits ERROR_ALREADY_EXISTS.
    Exec(ActiveSvcExe, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
    CleanupLegacyProgramFilesStage(AppDir);

    ServiceOk := RunCheckedStep('Installing PlyFS Windows Service...', ActiveSvcExe, '--install', SW_HIDE, False);
    if ServiceOk then
      ServiceOk := RunCheckedStep('Initializing PlyFS mount carrier...', ActiveSvcExe, '--bootstrap-carrier', SW_HIDE, False);
    if ServiceOk then
      RunCheckedStep('Starting PlyFS Windows Service...', ActiveSvcExe, '--start', SW_HIDE, False);
  end;

  if IsAdminInstallMode and WizardIsTaskSelected('registershell') then begin
    RunCheckedStep(
      'Registering Explorer context menu (migrating legacy entries if present)...',
      ShellExe,
      'register --product-dir "' + BinDir + '" --migrate-or-replace',
      SW_HIDE,
      False);
  end;

  if NeedWinFspDriver() and WizardIsTaskSelected('installwinfsp') then begin
    RunCheckedStep(
      'Installing optional WinFsp fallback driver...',
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver winfsp',
      SW_SHOWNORMAL,
      True);
  end;

  if NeedDokanyDriver() and WizardIsTaskSelected('installdokany') then begin
    RunCheckedStep(
      'Installing optional Dokany 2 fallback driver...',
      PsExe,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-driver-prereq.ps1" -Driver dokany',
      SW_SHOWNORMAL,
      True);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  CfRoot, CfSvcRoot: string;
begin
  if CurUninstallStep = usPostUninstall then begin
    AddOrRemoveEnvPath(ExpandConstant('{app}\bin'), False);
    if IsAdminInstallMode then begin
      CfRoot := ExpandConstant('{commoncf64}\PlyFS');
      CfSvcRoot := CfRoot + '\service';
      if DirExists(CfSvcRoot) then begin
        DelTree(CfSvcRoot, True, True, True);
        RemoveDir(CfRoot);
      end;
      CleanupLegacyProgramFilesStage('');
    end;
  end;
end;
