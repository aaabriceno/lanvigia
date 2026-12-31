; Instalador de Windows (Inno Setup 6). Ejecuta antes packaging/build.py y luego:
;   iscc packaging\windows-installer.iss
; Se instala solo para el usuario actual, así que no pide permisos de administrador.
; Los datos (%LOCALAPPDATA%\LanMonitor) se conservan al desinstalar.
#define AppExe "lanmon-desktop.exe"
#define AppVersion GetStringFileInfo("..\dist\" + AppExe, "ProductVersion")
#if AppVersion == ""
  #error dist\lanmon-desktop.exe no tiene version: vuelve a compilarlo
#endif

[Setup]
; No cambiar AppId: identifica la aplicación al actualizar.
AppId={{B0D3B7A4-6C5E-4B7C-9A55-1F0E6E2C7D31}
AppName=LAN Monitor
AppVersion={#AppVersion}
AppPublisher=LanVigia
AppPublisherURL=https://github.com/aaabriceno/lanvigia
AppSupportURL=https://github.com/aaabriceno/lanvigia/issues
VersionInfoVersion={#AppVersion}
LicenseFile=..\LICENSE
DefaultDirName={localappdata}\Programs\LanVigia
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=lanvigia.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName=LAN Monitor
WizardStyle=modern
; Los ejecutables ya van comprimidos.
Compression=zip/1
OutputDir=..\dist
OutputBaseFilename=LanVigia-windows-setup

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "..\dist\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\lanmon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\dist\LICENCIAS.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\LAN Monitor"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\LAN Monitor"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,LAN Monitor}"; Flags: nowait postinstall skipifsilent
