; Installateur Windows de NGUBA (Inno Setup 6).
; Compilé par la CI : ISCC /DAppVersion=x.y.z /DSrcDir=<dossier des exe> installer\nguba.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SrcDir
  #define SrcDir "..\target\release"
#endif

[Setup]
AppId={{6F1D2C1E-3B7A-4C9E-9A57-0C0BDE5A1F01}
AppName=NGUBA
AppVersion={#AppVersion}
AppVerName=NGUBA {#AppVersion}
AppPublisher=NGUBA
DefaultDirName={autopf}\NGUBA
DefaultGroupName=NGUBA
DisableProgramGroupPage=yes
; Même AppId que CUBIC DEFENDER (ancien nom) : NGUBA remplace l'ancienne version, mais
; dans son propre dossier (l'ancien dossier est désinstallé avant la copie).
UsePreviousAppDir=no
UsePreviousGroup=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Nguba-Setup-{#AppVersion}
SetupIconFile=..\crates\nguba-ui\icons\icon.ico
UninstallDisplayIcon={app}\nguba-ui.exe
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
Source: "{#SrcDir}\nguba-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcDir}\nguba-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcDir}\nguba.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\crates\nguba-osint\data\SOURCES.txt"; DestDir: "{app}\licences"; DestName: "Sources-OSINT.txt"; Flags: ignoreversion
Source: "..\rules\third_party\reversinglabs\LICENSE"; DestDir: "{app}\licences"; DestName: "ReversingLabs-YARA-rules-MIT.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\NGUBA"; Filename: "{app}\nguba-ui.exe"
Name: "{group}\{cm:UninstallProgram,NGUBA}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NGUBA"; Filename: "{app}\nguba-ui.exe"; Tasks: desktopicon

[Run]
; Installe et démarre la protection en temps réel.
Filename: "{app}\nguba-service.exe"; Parameters: "enable"; Flags: runhidden waituntilterminated; StatusMsg: "Activation de la protection en temps réel..."
Filename: "{app}\nguba-ui.exe"; Description: "{cm:LaunchProgram,NGUBA}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\nguba-service.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[Code]
// Avant une mise à jour : arrêter le service pour pouvoir remplacer les fichiers.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Svc: String;
  Old: String;
begin
  Svc := ExpandConstant('{app}\nguba-service.exe');
  if FileExists(Svc) then
    Exec(Svc, 'disable', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // Ancienne version (CUBIC DEFENDER, jusqu'à la 0.16) : désinstallation silencieuse
  // (retire l'ancien service et ses programmes ; les données sont reprises par NGUBA).
  Old := ExpandConstant('{autopf}\CUBIC DEFENDER\unins000.exe');
  if FileExists(Old) then
    Exec(Old, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;
