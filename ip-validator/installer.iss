[Setup]
AppName=Validador IP
AppVersion=1.0.0
DefaultDirName={autopf}\ValidadorIP
DefaultGroupName=Validador IP
OutputDir=dist
OutputBaseFilename=ValidadorIP_Setup
Compression=lzma
SolidCompression=yes
SetupIconFile=C:\Users\bamba\AppData\Local\Programs\Inno Setup 6\SetupClassicIcon.ico

[Tasks]
Name: "desktopicon"; Description: "Crear icono en el escritorio"; GroupDescription: "Accesos directos"

[Files]
Source: "..\dist\ValidadorIP.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Validador IP"; Filename: "{app}\ValidadorIP.exe"
Name: "{commondesktop}\Validador IP"; Filename: "{app}\ValidadorIP.exe"; Tasks: desktopicon
