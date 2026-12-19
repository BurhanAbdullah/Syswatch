; SYSWATCH Windows x64 installer (Inno Setup 6).
; Build: set SYSWATCH_VERSION (x.y.z) and run ISCC from the repository root.
#define AppVersion GetEnv("SYSWATCH_VERSION")
#if AppVersion == ""
  #error SYSWATCH_VERSION must be set (x.y.z)
#endif

#define DashboardWindowArgs "--app=http://127.0.0.1:8080 --window-size=1280,860"

[Setup]
AppId={{7C0F5A1E-5B7B-4E8E-9C6B-3B1F2A7D9E41}
AppName=SYSWATCH
AppVersion={#AppVersion}
AppVerName=SYSWATCH {#AppVersion}
AppPublisher=SYSWATCH project
AppPublisherURL=https://github.com/BurhanAbdullah/Syswatch
DefaultDirName={autopf}\SYSWATCH
DisableProgramGroupPage=yes
AllowNoIcons=yes
DisableDirPage=yes
OutputDir=..\..\dist\installer
OutputBaseFilename=SYSWATCH-Setup-x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0.17763
Compression=lzma2/max
SolidCompression=yes
SetupLogging=yes
SetupIconFile=syswatch.ico
UninstallDisplayIcon={app}\syswatch.ico
UninstallDisplayName=SYSWATCH {#AppVersion}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}
CloseApplications=no
LicenseFile=..\..\LICENSE

[Files]
Source: "..\..\dist\syswatch\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "syswatch.ico"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut to the SYSWATCH dashboard"; Flags: unchecked

[INI]
; An internet shortcut that opens the local dashboard in the default browser.
Filename: "{app}\SYSWATCH Dashboard.url"; Section: "InternetShortcut"; Key: "URL"; String: "http://127.0.0.1:8080"
Filename: "{app}\SYSWATCH Dashboard.url"; Section: "InternetShortcut"; Key: "IconFile"; String: "{app}\syswatch.ico"
Filename: "{app}\SYSWATCH Dashboard.url"; Section: "InternetShortcut"; Key: "IconIndex"; String: "0"

[Icons]
Name: "{autoprograms}\SYSWATCH Dashboard"; Filename: "{code:AppBrowserPath}"; Parameters: "{#DashboardWindowArgs}"; IconFilename: "{app}\syswatch.ico"; IconIndex: 0; Comment: "Open the SYSWATCH security dashboard in its own window"; Check: HasAppBrowser
Name: "{autoprograms}\SYSWATCH Dashboard"; Filename: "{app}\SYSWATCH Dashboard.url"; IconFilename: "{app}\syswatch.ico"; IconIndex: 0; Comment: "Open the SYSWATCH security dashboard"; Check: not HasAppBrowser
Name: "{autoprograms}\Uninstall SYSWATCH"; Filename: "{uninstallexe}"; IconFilename: "{app}\syswatch.ico"; IconIndex: 0
Name: "{autodesktop}\SYSWATCH Dashboard"; Filename: "{code:AppBrowserPath}"; Parameters: "{#DashboardWindowArgs}"; IconFilename: "{app}\syswatch.ico"; IconIndex: 0; Tasks: desktopicon; Check: HasAppBrowser
Name: "{autodesktop}\SYSWATCH Dashboard"; Filename: "{app}\SYSWATCH Dashboard.url"; IconFilename: "{app}\syswatch.ico"; IconIndex: 0; Tasks: desktopicon; Check: not HasAppBrowser

[UninstallDelete]
Type: files; Name: "{app}\SYSWATCH Dashboard.url"

[Run]
; Open the dashboard right after a successful (interactive) install, so it behaves like an app.
Filename: "{code:AppBrowserPath}"; Parameters: "{#DashboardWindowArgs}"; Description: "Open the SYSWATCH dashboard window now"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: HasAppBrowser
Filename: "{app}\SYSWATCH Dashboard.url"; Description: "Open the SYSWATCH dashboard now"; Flags: postinstall shellexec nowait skipifsilent; Check: not HasAppBrowser

[Code]
var
  ServiceInstallFailed: Boolean;

{ Path of Microsoft Edge (preferred) or Google Chrome, used to open the dashboard
  as its own app window with no address bar. Empty when neither is installed. }
function AppBrowserPath(Param: String): String;
var
  P: String;
begin
  Result := '';
  if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe', '', P) then
    Result := P
  else if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe', '', P) then
    Result := P;
end;

function HasAppBrowser(): Boolean;
begin
  Result := AppBrowserPath('') <> '';
end;

function ServicePs(Action: String): Integer;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\scripts\service.ps1') +
       '" -Action ' + Action + ' -AppDir "' + ExpandConstant('{app}') + '"',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := ResultCode;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  { Upgrade: stop the running service so its files can be replaced. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop SYSWATCH', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(3000);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    Code := ServicePs('Install');
    if Code <> 0 then
    begin
      ServiceInstallFailed := True;
      Log('SYSWATCH service registration or health check failed, exit ' + IntToStr(Code) +
          '. See %ProgramData%\SYSWATCH\logs\install.log');
      if not WizardSilent then
        MsgBox('SYSWATCH was copied, but its service could not be started. See ' +
               ExpandConstant('{commonappdata}') + '\SYSWATCH\logs\install.log', mbError, MB_OK);
    end;
  end;
end;

{ Non-zero exit code so unattended installs (and CI) detect a failed service start. }
function GetCustomSetupExitCode: Integer;
begin
  if ServiceInstallFailed then
    Result := 10
  else
    Result := 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    ServicePs('Uninstall');
end;
