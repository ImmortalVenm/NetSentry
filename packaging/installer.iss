; Inno Setup script for NetSentry (https://jrsoftware.org/isinfo.php). Built by build_exe.bat.
; build_exe.bat passes the real version with /DMyAppVersion=...; the default below is used when you compile in the Inno Setup app.
#ifndef MyAppVersion
  #define MyAppVersion "3.1.4"
#endif
#define MyAppName "NetSentry"

[Setup]
AppId={{6F1C3E52-7A0B-4C4E-9B7E-4E6A1D2C9A31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=NetSentry (open source, MIT)
DefaultDirName={autopf}\NetSentry
DefaultGroupName=NetSentry
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=NetSentry-Setup-{#MyAppVersion}
SetupIconFile=netsentry.ico
UninstallDisplayIcon={app}\NetSentry.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force
LicenseFile=..\LICENSE

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startup"; Description: "Start NetSentry in the tray when I sign in"; GroupDescription: "Background monitoring:"

[Files]
Source: "..\dist\NetSentry\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\NetSentry"; Filename: "{app}\NetSentry.exe"
Name: "{group}\NetSentry - remove all firewall rules"; Filename: "{app}\NetSentryCLI.exe"; Parameters: "--remove-rules --pause"
Name: "{group}\Uninstall NetSentry"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetSentry"; Filename: "{app}\NetSentry.exe"; Tasks: desktopicon

[Run]
; NetSentry.exe asks for Administrator (packet capture, firewall). Post-install entries run as the normal user,
; where CreateProcess fails with error 740, so it is started through the shell (shellexec), which shows the UAC prompt.
Filename: "{app}\NetSentryCLI.exe"; Parameters: "--startup on"; Flags: runhidden; Tasks: startup; StatusMsg: "Setting up start with Windows..."
Filename: "{app}\NetSentry.exe"; Description: "Start NetSentry now"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM NetSentry.exe /F"; Flags: runhidden; RunOnceId: "KillApp"
Filename: "{app}\NetSentryCLI.exe"; Parameters: "--remove-rules"; Flags: runhidden; RunOnceId: "RemoveRules"
Filename: "{app}\NetSentryCLI.exe"; Parameters: "--startup off"; Flags: runhidden; RunOnceId: "RemoveStartup"

[Code]
function NpcapInstalled(): Boolean;
begin
  Result := DirExists(ExpandConstant('{sys}\Npcap'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM NetSentry.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var Code: Integer;
begin
  if (CurStep = ssPostInstall) and (not NpcapInstalled()) and (not WizardSilent()) then
    if MsgBox('NetSentry needs the free Npcap driver for packet capture (per-app traffic, DNS, QUIC names).' + #13#10#13#10 +
              'Npcap''s license does not allow bundling it, so please install it yourself, keeping the default options.' + #13#10#13#10 +
              'Open the Npcap download page now?', mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOWNORMAL, ewNoWait, Code);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Also delete your NetSentry data (history, settings, device names) from ' +
              ExpandConstant('{localappdata}\NetSentry') + '?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{localappdata}\NetSentry'), True, True, True);
end;
