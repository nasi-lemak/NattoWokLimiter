; Windows installer for NattoWok Limiter (Inno Setup 6).
; Built by CI: iscc /DAppVersion=x.y.z packaging\windows\nattowok-limiter.iss
; With /DDriverZip=PATH (WinDivert-2.2.2-A.zip as its author released it), the
; packet driver for download limits is offered, unticked. nwld puts it in place
; and removes it, here as from the app's settings (crates/nwld/src/driver.rs).
; Installs nwld (as the "NattoWokLimiter" service, started now and with
; Windows), the nwl CLI and the nattowok-limiter desktop app, with Start menu entries.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F0B0D1E-7C2B-4E58-9A4C-4E5741544F4B}
AppName=NattoWok Limiter
AppVersion={#AppVersion}
AppPublisher=The NattoWokLimiter contributors
AppPublisherURL=https://github.com/nasi-lemak/NattoWokLimiter
DefaultDirName={autopf}\NattoWok Limiter
DefaultGroupName=NattoWok Limiter
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\target\installer
OutputBaseFilename=nattowok-limiter-setup-x86_64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\nattowok-limiter.exe
; The service holds nwld.exe open; it is stopped before files are replaced.
CloseApplications=yes
; What was ticked last time isn't ticked again: the packet driver may have been
; removed in the app since. (What is there stays, ticked or not.)
UsePreviousTasks=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "autostart"; Description: "Start the app with Windows, in the tray"; Flags: unchecked
#ifdef DriverZip
Name: "driver"; Description: "Install the packet driver (WinDivert): for download limits, and one limit shared by several apps"; \
  GroupDescription: "Optional. Everything else works without it, and it can be added later in Settings. Some antivirus and anti-cheat programs object to it:"; \
  Flags: unchecked; Check: not HasDriver
#endif

[Files]
Source: "..\..\target\release\nwld.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nwl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nattowok-limiter.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
#ifdef DriverZip
Source: "{#DriverZip}"; DestName: "windivert.zip"; Flags: dontcopy
#endif

[InstallDelete]
; The desktop app was called nattowok.exe before the rename (avoids clashing with NattoWokScanner).
Type: files; Name: "{app}\nattowok.exe"

[Icons]
Name: "{group}\NattoWok Limiter"; Filename: "{app}\nattowok-limiter.exe"
Name: "{group}\Uninstall NattoWok Limiter"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NattoWok Limiter"; Filename: "{app}\nattowok-limiter.exe"; Tasks: desktopicon

[Registry]
; Same entry the app's own "start when I log in" setting writes.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "NattoWok Limiter"; ValueData: """{app}\nattowok-limiter.exe"" --hidden"; \
  Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\nwld.exe"; Parameters: "--install-service"; Flags: runhidden waituntilterminated; \
  StatusMsg: "Starting the NattoWok Limiter service..."
Filename: "{app}\nattowok-limiter.exe"; Description: "Open NattoWok Limiter"; \
  Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{app}\nwld.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; \
  RunOnceId: "RemoveService"
; Only our files: a driver other programs use stays loaded for them.
Filename: "{app}\nwld.exe"; Parameters: "--remove-driver"; Flags: runhidden waituntilterminated; \
  RunOnceId: "RemoveDriver"

[Code]
// Upgrades: stop and remove the running service before files are replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  if FileExists(ExpandConstant('{app}\nwld.exe')) then
    Exec(ExpandConstant('{app}\nwld.exe'), '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

// The packet driver is there already, from this installer or the settings.
function HasDriver: Boolean;
begin
  Result := FileExists(AddBackslash(WizardDirValue) + 'WinDivert.dll');
end;

#ifdef DriverZip
procedure CurStepChanged(CurStep: TSetupStep);
var
  Zip, Why: String;
  ResultCode: Integer;
begin
  if (CurStep <> ssPostInstall) or not (WizardIsTaskSelected('driver') or HasDriver) then
    exit;
  // Also when it is there: this may bring a newer one.
  ExtractTemporaryFile('windivert.zip');
  Zip := ExpandConstant('{tmp}\windivert.zip');
  if not Exec(ExpandConstant('{app}\nwld.exe'), '--install-driver "' + Zip + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := 1;
  if ResultCode = 0 then
    exit;
  // The codes of nwl_core::driver::DriverError.
  case ResultCode of
    11: Why := 'it is only loaded from Program Files, and the app was installed somewhere else';
    15: Why := 'Windows does not accept its signature';
    16: Why := 'Windows or security software refuses to load it';
    18: Why := 'another program has loaded an older version of it';
  else
    Why := 'error ' + IntToStr(ResultCode);
  end;
  Log('The packet driver was not installed: ' + Why);
  SuppressibleMsgBox('NattoWok Limiter is installed and working, but the optional packet driver is not: ' + Why +
    '.' + #13#10#13#10 + 'You can try again in the app, under Settings.', mbInformation, MB_OK, IDOK);
end;
#endif
