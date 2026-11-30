#define MyAppName "TRAWIQ Sensor Agent"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "TRAWIQ Security"
#define MyAppExeName "TRAWIQ-Sensor-Agent.exe"

[Setup]
AppId={{B5B4D9E4-7F39-4D47-AE17-7F0A1C8D9A31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\TRAWIQ Sensor Agent
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=TRAWIQ-Sensor-Agent-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\TRAWIQ-Sensor-Agent\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\TRAWIQ Sensor Agent"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\TRAWIQ Sensor Agent"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch TRAWIQ Sensor Agent"; Flags: postinstall nowait skipifsilent
