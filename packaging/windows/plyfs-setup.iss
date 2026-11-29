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
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addpath"; Description: "Add plyfs CLI (bin\) to PATH"; Flags: checkedonce
Name: "registershell"; Description: "Add Explorer context menu (Open as Folder with PlyFS; requires PlyFS Windows Service)"; Flags: checkedonce
Name: "installservice"; Description: "Install and start PlyFS Windows Service (enables Explorer context menu)"; Check: IsAdminInstallMode; Flags: checkedonce
Name: "gplplugins"; Description: "Optional: Download GPL/LGPL plugins (WinFsp, Dokany 2, DwarFS, ntfs-3g, fuse2fs) from GitHub Releases"; Flags: unchecked
Name: "installwinfsp"; Description: "Optional: Download & install official WinFsp driver (for M:\ drive-letter mounts; check GPL/LGPL plugins above; triggers UAC)"; Flags: unchecked
Name: "installdokany"; Description: "Optional: Download & install official Dokany 2 driver (LGPL drive-letter alternative; check GPL/LGPL plugins above; triggers UAC)"; Flags: unchecked

[Files]
Source: "{#MyStageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "download-gpl-plugins.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "install-driver-prereq.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\download-gpl-plugins.ps1"" -InstallDir ""{app}"" -Version ""{#MyAppVersion}"""; Tasks: gplplugins; Flags: waituntilterminated
Filename: "{app}\bin\plyfs-service.exe"; Parameters: "--install"; Tasks: installservice; Check: IsAdminInstallMode; Flags: runhidden waituntilterminated
Filename: "{app}\bin\plyfs-service.exe"; Parameters: "--bootstrap-carrier"; Tasks: installservice; Check: IsAdminInstallMode; Flags: runhidden waituntilterminated
Filename: "{app}\bin\plyfs-service.exe"; Parameters: "--start"; Tasks: installservice; Check: IsAdminInstallMode; Flags: runhidden waituntilterminated
Filename: "{app}\bin\plyfs-shell-register.exe"; Parameters: "register --product-dir ""{app}\bin"""; Tasks: registershell; Flags: runhidden waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install-driver-prereq.ps1"" -Driver winfsp"; Tasks: installwinfsp; Flags: waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install-driver-prereq.ps1"" -Driver dokany"; Tasks: installdokany; Flags: waituntilterminated
Filename: "cmd.exe"; Parameters: "/k """"{app}\bin\plyfs.exe"" doctor"""; Description: "Run plyfs doctor to verify Windows ProjFS readiness"; Flags: postinstall nowait skipifsilent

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
procedure AddOrRemoveEnvPath(BinDir: string; AddDir: Boolean);
var
  RootKey: Integer;
  SubKey: string;
  PathVal, LowerPath, LowerBin, Entry: string;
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

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addpath') then
    AddOrRemoveEnvPath(ExpandConstant('{app}\bin'), True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    AddOrRemoveEnvPath(ExpandConstant('{app}\bin'), False);
end;
