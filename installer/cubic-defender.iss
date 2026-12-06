; Installateur Windows de CUBIC DEFENDER (Inno Setup 6).
; Compilé par la CI : ISCC /DAppVersion=x.y.z /DSrcDir=<dossier des exe> installer\cubic-defender.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SrcDir
  #define SrcDir "..\target\release"
#endif

[Setup]
AppId={{6F1D2C1E-3B7A-4C9E-9A57-0C0BDE5A1F01}
AppName=CUBIC DEFENDER
AppVersion={#AppVersion}
AppVerName=CUBIC DEFENDER {#AppVersion}
AppPublisher=CUBIC DEFENDER
DefaultDirName={autopf}\CUBIC DEFENDER
DefaultGroupName=CUBIC DEFENDER
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=CubicDefender-Setup-{#AppVersion}
SetupIconFile=..\crates\cubic-ui\icons\icon.ico
UninstallDisplayIcon={app}\cubic-defender-ui.exe
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SrcDir}\cubic-defender-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcDir}\cubic-defender-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcDir}\cubic-defender.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\crates\cubic-osint\data\SOURCES.txt"; DestDir: "{app}\licences"; DestName: "Sources-OSINT.txt"; Flags: ignoreversion
Source: "..\rules\third_party\reversinglabs\LICENSE"; DestDir: "{app}\licences"; DestName: "ReversingLabs-YARA-rules-MIT.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\CUBIC DEFENDER"; Filename: "{app}\cubic-defender-ui.exe"
Name: "{group}\{cm:UninstallProgram,CUBIC DEFENDER}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CUBIC DEFENDER"; Filename: "{app}\cubic-defender-ui.exe"; Tasks: desktopicon

[Run]
; Installe et démarre la protection en temps réel.
Filename: "{app}\cubic-defender-service.exe"; Parameters: "enable"; Flags: runhidden waituntilterminated; StatusMsg: "Activation de la protection en temps réel..."
Filename: "{app}\cubic-defender-ui.exe"; Description: "{cm:LaunchProgram,CUBIC DEFENDER}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\cubic-defender-service.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[Code]
// Avant une mise à jour : arrêter le service pour pouvoir remplacer les fichiers.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Svc: String;
begin
  Svc := ExpandConstant('{app}\cubic-defender-service.exe');
  if FileExists(Svc) then
    Exec(Svc, 'disable', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;
