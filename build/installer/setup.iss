#ifndef AppVersion
  #error "AppVersion must be defined via /DAppVersion=..."
#endif
#ifndef WinNumericVersion
  #define WinNumericVersion AppVersion
#endif
#ifndef SourceDir
  #error "SourceDir must be defined via /DSourceDir=..."
#endif
#ifndef OutputDir
  #error "OutputDir must be defined via /DOutputDir=..."
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "ProxyRegionGuard-Setup-v" + AppVersion + "-win32-x64"
#endif
#ifndef IconFile
  #define IconFile "..\icon.ico"
#endif

[Setup]
AppId={{B4F7E6A2-8C31-4E5D-9A1B-6D2F0E8A4C73}
AppName=AI 专线
AppVerName=AI 专线 v{#AppVersion}
AppVersion={#AppVersion}
AppPublisher=AI Lane
AppPublisherURL=https://github.com/liudg/proxy-region-guard
AppSupportURL=https://github.com/liudg/proxy-region-guard/issues
AppUpdatesURL=https://github.com/liudg/proxy-region-guard/releases
DefaultDirName={autopf}\ProxyRegionGuard
DefaultGroupName=AI 专线
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\AI 专线.exe
UninstallDisplayName=AI 专线
VersionInfoVersion={#WinNumericVersion}
VersionInfoProductName=AI 专线
VersionInfoDescription=AI 专线安装程序
VersionInfoCompany=AI Lane
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=no
CloseApplications=no
RestartApplications=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务:"

[Files]
Source: "guard-installer-ops.ps1"; Flags: dontcopy
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\AI 专线"; Filename: "{app}\AI 专线.exe"; WorkingDir: "{app}"; IconFilename: "{app}\AI 专线.exe"
Name: "{autodesktop}\AI 专线"; Filename: "{app}\AI 专线.exe"; WorkingDir: "{app}"; IconFilename: "{app}\AI 专线.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AI 专线.exe"; Description: "立即启动 AI 专线"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\resources"
Type: files; Name: "{app}\*.bak"
Type: dirifempty; Name: "{app}"

[Code]
var
  UninstallOpsTempPath: string;
  UninstallShouldPurgeData: Boolean;

function SetEnvironmentVariableW(lpName, lpValue: string): BOOL;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function GetPowerShellExe(): string;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if not FileExists(Result) then
    Result := 'powershell.exe';
end;

function HasCmdLineSwitch(const SwitchName: string): Boolean;
var
  I: Integer;
  Arg: string;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    Arg := UpperCase(Trim(ParamStr(I)));
    if (Arg = UpperCase(SwitchName)) or (Arg = UpperCase(SwitchName) + '=1') then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function RunInstallerOps(const ScriptPath, ActionName, AppDir, UserDataDir: string; PurgeData: Boolean; var ResultCode: Integer): Boolean;
var
  Params: string;
begin
  SetEnvironmentVariableW('GUARD_INST_ACTION', ActionName);
  SetEnvironmentVariableW('GUARD_INST_APP_DIR', AppDir);
  SetEnvironmentVariableW('GUARD_INST_USER_DATA_DIR', UserDataDir);
  if PurgeData then
    SetEnvironmentVariableW('GUARD_INST_PURGE_DATA', '1')
  else
    SetEnvironmentVariableW('GUARD_INST_PURGE_DATA', '0');

  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '"';
  Result := Exec(GetPowerShellExe(), Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  TargetDir, UserDataDir, ScriptPath: string;
  ResultCode: Integer;
begin
  Result := '';
  TargetDir := ExpandConstant('{app}');
  UserDataDir := ExpandConstant('{userappdata}\proxy-region-guard');
  if not DirExists(TargetDir) then
    Exit;

  ExtractTemporaryFile('guard-installer-ops.ps1');
  ScriptPath := ExpandConstant('{tmp}\guard-installer-ops.ps1');
  if (not RunInstallerOps(ScriptPath, 'stop-processes', TargetDir, UserDataDir, False, ResultCode)) or (ResultCode <> 0) then
  begin
    Result := '无法停止目标安装目录中正在运行的「AI 专线」或私有代理内核，请先在系统托盘退出后重试安装。';
  end;
end;

procedure RunFallbackUninstallCleanup();
var
  ResultCode: Integer;
  SchtasksExe: string;
begin
  SchtasksExe := ExpandConstant('{sys}\schtasks.exe');
  if not FileExists(SchtasksExe) then
    SchtasksExe := 'schtasks.exe';
  Exec(SchtasksExe, '/Delete /TN ProxyRegionGuard /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'ProxyRegionGuard');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, UserDataDir, InstalledOpsScript: string;
  ResultCode: Integer;
  PromptText: string;
begin
  AppDir := ExpandConstant('{app}');
  UserDataDir := ExpandConstant('{userappdata}\proxy-region-guard');

  if CurUninstallStep = usUninstall then
  begin
    UninstallShouldPurgeData := HasCmdLineSwitch('/PURGEDATA');
    if (not UninstallSilent) and (not UninstallShouldPurgeData) and DirExists(UserDataDir) then
    begin
      PromptText :=
        '是否同时彻底清除「AI 专线」的个人配置、专属线路快照和本地数据？' + #13#10 + #13#10 +
        '数据目录：' + UserDataDir + #13#10 + #13#10 +
        '• 选择「是」：彻底删除全部数据（零残留）' + #13#10 +
        '• 选择「否」：仅保留个人配置以便日后重装，但仍会清除开机自启与终端 PATH 垫片';
      UninstallShouldPurgeData := MsgBox(PromptText, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    end;

    UninstallOpsTempPath := '';
    InstalledOpsScript := AddBackslash(AppDir) + 'resources\guard-installer-ops.ps1';
    if FileExists(InstalledOpsScript) then
    begin
      UninstallOpsTempPath := ExpandConstant('{tmp}\guard-uninstall-ops.ps1');
      if CopyFile(InstalledOpsScript, UninstallOpsTempPath, False) then
      begin
        if (not RunInstallerOps(UninstallOpsTempPath, 'stop-processes', AppDir, UserDataDir, False, ResultCode)) or (ResultCode <> 0) then
        begin
          if not UninstallSilent then
            MsgBox('部分运行中的「AI 专线」进程未能自动关闭，若出现文件占用请先在托盘退出后重试。', mbError, MB_OK);
        end;
      end
      else
      begin
        UninstallOpsTempPath := '';
      end;
    end;
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if (UninstallOpsTempPath <> '') and FileExists(UninstallOpsTempPath) then
    begin
      if (not RunInstallerOps(UninstallOpsTempPath, 'cleanup-uninstall', AppDir, UserDataDir, UninstallShouldPurgeData, ResultCode)) or (ResultCode <> 0) then
        RunFallbackUninstallCleanup();
      DeleteFile(UninstallOpsTempPath);
    end
    else
    begin
      RunFallbackUninstallCleanup();
    end;
  end;
end;
