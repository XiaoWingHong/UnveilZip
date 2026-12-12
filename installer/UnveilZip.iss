#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif

[Setup]
AppId={{7D8E2D7A-9F53-4B18-8E65-2E5C64B9110A}
AppName=UnveilZip
AppVersion={#AppVersion}
AppVerName=UnveilZip {#AppVersion}
AppPublisher=UnveilZip Contributors
AppPublisherURL=https://github.com/your-username/unveilzip
AppSupportURL=https://github.com/your-username/unveilzip/issues
AppUpdatesURL=https://github.com/your-username/unveilzip/releases
DefaultDirName={autopf}\UnveilZip
DefaultGroupName=UnveilZip
LicenseFile=..\LICENSE
SetupIconFile=..\assets\unveilzip.ico
UninstallDisplayIcon={app}\UnveilZip.exe
OutputDir=..\dist\installer
OutputBaseFilename=UnveilZipSetup-{#AppVersion}-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseTraditional.isl")
Name: "chinesetraditional"; MessagesFile: "compiler:Languages\ChineseTraditional.isl"
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "contextmenu"; Description: "Add 'Unveil with UnveilZip' to Windows Explorer right-click menu"; Flags: checkedonce

[Files]
Source: "..\dist\portable\UnveilZip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\UnveilZip"; Filename: "{app}\UnveilZip.exe"
Name: "{group}\{cm:UninstallProgram,UnveilZip}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\UnveilZip"; Filename: "{app}\UnveilZip.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\*\shell\UnveilZip"; ValueType: string; ValueData: "Unveil with UnveilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\UnveilZip"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\UnveilZip.exe"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\UnveilZip\command"; ValueType: string; ValueData: """{app}\UnveilZip.exe"" ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\UnveilZip"; ValueType: string; ValueData: "Unveil with UnveilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\UnveilZip"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\UnveilZip.exe"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\UnveilZip\command"; ValueType: string; ValueData: """{app}\UnveilZip.exe"" ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\UnveilZip.exe"; Description: "{cm:LaunchProgram,UnveilZip}"; Flags: nowait postinstall skipifsilent
