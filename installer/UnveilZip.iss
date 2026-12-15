#ifndef AppVersion
  #define AppVersion "0.1.3"
#endif

[Setup]
AppId={{7D8E2D7A-9F53-4B18-8E65-2E5C64B9110A}
AppName=UnveilZip
AppVersion={#AppVersion}
AppVerName=UnveilZip {#AppVersion}
AppPublisher=UnveilZip Contributors
AppPublisherURL=https://github.com/XiaoWingHong/unveilzip
AppSupportURL=https://github.com/XiaoWingHong/unveilzip/issues
AppUpdatesURL=https://github.com/XiaoWingHong/unveilzip/releases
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
Name: "contextmenu"; Description: "Add the UnveilZip extract submenu to the Explorer right-click menu"; Flags: checkedonce

[Files]
Source: "..\dist\portable\UnveilZip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\UnveilZip"; Filename: "{app}\UnveilZip.exe"
Name: "{group}\{cm:UninstallProgram,UnveilZip}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\UnveilZip"; Filename: "{app}\UnveilZip.exe"; Tasks: desktopicon

[Registry]
; Uninstall removes both cascade roots. Install does not write static English verbs,
; so an upgrade cannot wipe pinned slots. The exe registers the live menu.
Root: HKCU; Subkey: "Software\Classes\*\shell\UnveilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\UnveilZip"; Flags: uninsdeletekey; Tasks: contextmenu

[Run]
Filename: "{app}\UnveilZip.exe"; Parameters: "--register-context-menu"; Flags: runhidden waituntilterminated; Tasks: contextmenu
Filename: "{app}\UnveilZip.exe"; Description: "{cm:LaunchProgram,UnveilZip}"; Flags: nowait postinstall skipifsilent
