#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{8F3A6B52-4C1E-4D7A-9B0E-5A2D7C1E9F44}
AppName=Pulse
AppVersion={#AppVersion}
AppPublisher=Pulse
DefaultDirName={autopf}\Pulse
DefaultGroupName=Pulse
OutputDir=..\Output
OutputBaseFilename=Pulse-Setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\Pulse.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
DisableProgramGroupPage=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Raccourcis :"

[Files]
Source: "..\dist\Pulse.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Pulse"; Filename: "{app}\Pulse.exe"
Name: "{group}\Désinstaller Pulse"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Pulse"; Filename: "{app}\Pulse.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Pulse.exe"; Description: "Lancer Pulse"; Flags: nowait postinstall skipifsilent

[Code]
function NpcapInstalle: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\Npcap') or FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  code: Integer;
begin
  if (CurStep = ssPostInstall) and (not NpcapInstalle) then
    if MsgBox('Pulse a besoin de Npcap pour compter les données de chaque appareil, et il n''est pas installé sur ce PC.' + #13#10 + #13#10 +
              'Ouvrir la page de téléchargement de Npcap maintenant ?', mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOWNORMAL, ewNoWait, code);
end;
