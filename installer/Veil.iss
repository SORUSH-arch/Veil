; Inno Setup 6 installer script for Veil v2 (Dual-Binary Service + Unprivileged Tray)
; Build with: ISCC.exe installer\Veil.iss (after running scripts\build_release.py)

#define MyAppName "Veil"
#define MyAppVersion "2.0.0"
#define MyAppPublisher "Veil Project"
#define MyAppTrayExe "VeilTray.exe"
#define MyAppServiceExe "VeilService.exe"
#define MyServiceName "VeilService"

[Setup]
AppId={{7E8B3D2C-4F1A-4D6E-9B2A-1C3E5F7A9B02}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist\installer
OutputBaseFilename=Veil-Setup-{#MyAppVersion}
SetupIconFile=..\assets\veil.ico
UninstallDisplayIcon={app}\veil_v2.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start Veil Tray automatically at Windows logon (unprivileged)"; GroupDescription: "Startup:"

[Files]
Source: "..\dist\Veil\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\assets\veil.ico"; DestDir: "{app}"; DestName: "veil_v2.ico"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppTrayExe}"; IconFilename: "{app}\veil_v2.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppTrayExe}"; IconFilename: "{app}\veil_v2.ico"; Tasks: desktopicon

[Registry]
; Unprivileged per-user startup entry (never /RL HIGHEST scheduled task)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Veil"; ValueData: """{app}\{#MyAppTrayExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Remove legacy v1 elevated scheduled task if present
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Veil"" /F"; Flags: runhidden waituntilterminated; StatusMsg: "Cleaning up legacy v1 task..."
; Stop any prior VeilService instance cleanly before updating service definition
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated
; Register VeilService with strictly quoted binPath (prevents unquoted service path vulnerability)
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""\""{app}\{#MyAppServiceExe}\"""" start= auto DisplayName= ""Veil Privacy Service"""; Flags: runhidden waituntilterminated; StatusMsg: "Installing Veil Privacy Service..."
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""Veil v2 privileged privacy control service (WFP Kill Switch, Timezone, Hosts, Browser Policies)"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/15000//0"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; Flags: runhidden waituntilterminated; StatusMsg: "Starting Veil Privacy Service..."
; Force Windows Explorer icon cache refresh so updated 100% full-bleed icon appears immediately
Filename: "{sys}\ie4uinit.exe"; Parameters: "-show"; Flags: runhidden nowait
; Launch unprivileged Tray UI post-install
Filename: "{app}\{#MyAppTrayExe}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; 1. Stop running VeilTray instances
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#MyAppTrayExe} /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopVeilTray"
; 2. Stop VeilService so it releases dynamic WFP session cleanly
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopVeilService"
; 3. Run offline transactional emergency restore (timezone, hosts, policies, location, SMHNR, firewall)
Filename: "{app}\{#MyAppServiceExe}"; Parameters: "--emergency-restore"; Flags: runhidden waituntilterminated; RunOnceId: "EmergencyRestoreVeil"
; 4. Delete VeilService from SCM
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteVeilService"
; 5. Remove legacy scheduled task if any remained
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Veil"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteLegacyTask"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\Veil"
