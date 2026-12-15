#ifndef AppVersion
  #error AppVersion must be defined by build_zip.ps1
#endif
#ifndef SourceDir
  #error SourceDir must point to the staged release files
#endif
#ifndef IconFile
  #error IconFile must point to the generated Hypha.ico
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
AppId={{59D7BD9B-7CAE-436B-92AF-235C90172034}
AppName=Hypha
AppVersion={#AppVersion}
AppPublisher=Hypha Project
AppPublisherURL=https://github.com/laoxu780/hypha
DefaultDirName={autopf}\Hypha
DefaultGroupName=Hypha
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.18362
UninstallDisplayIcon={app}\Hypha.exe
SetupIconFile={#IconFile}
OutputDir={#OutputDir}
OutputBaseFilename=hypha-windows-x64-setup
Compression=lzma2
SolidCompression=yes
ChangesEnvironment=yes
WizardStyle=modern
CloseApplications=yes
CloseApplicationsFilter=Hypha.exe,hyphactl.exe,hyphad.exe
RestartApplications=no
#ifdef SignCommand
SignTool=hypha
SignedUninstaller=yes
#endif

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts"

[Files]
Source: "{#SourceDir}\Hypha.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\hyphactl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\hyphad.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\hypha-ca.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\Wintun-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\Hypha"; Filename: "{app}\Hypha.exe"; Parameters: "--open"
Name: "{commondesktop}\Hypha"; Filename: "{app}\Hypha.exe"; Parameters: "--open"; Tasks: desktopicon

[Run]
Filename: "{app}\Hypha.exe"; Parameters: "--open"; Description: "Open Hypha"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
const
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  InstallKey = 'Software\Hypha\Installer';

function NormalizedPath(Value: string): string;
begin
  Value := Trim(Value);
  if (Length(Value) >= 2) and (Value[1] = '"') and (Value[Length(Value)] = '"') then
    Value := Copy(Value, 2, Length(Value) - 2);
  Result := Lowercase(RemoveBackslashUnlessRoot(Value));
end;

function PathEntries(Value: string): TArrayOfString;
var
  Start, Index, Count: Integer;
begin
  SetArrayLength(Result, 0);
  Start := 1;
  for Index := 1 to Length(Value) do begin
    if Value[Index] = ';' then begin
      Count := GetArrayLength(Result);
      SetArrayLength(Result, Count + 1);
      Result[Count] := Copy(Value, Start, Index - Start);
      Start := Index + 1;
    end;
  end;
  Count := GetArrayLength(Result);
  SetArrayLength(Result, Count + 1);
  Result[Count] := Copy(Value, Start, Length(Value) - Start + 1);
end;

function PathContains(PathValue, AppPath: string): Boolean;
var
  Entries: TArrayOfString;
  Index: Integer;
begin
  Result := False;
  Entries := PathEntries(PathValue);
  for Index := 0 to GetArrayLength(Entries) - 1 do
    if NormalizedPath(Entries[Index]) = NormalizedPath(AppPath) then begin
      Result := True;
      Exit;
    end;
end;

procedure AddToPath();
var
  Current, AppPath: string;
begin
  AppPath := ExpandConstant('{app}');
  Current := '';
  RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Current);
  if PathContains(Current, AppPath) then Exit;
  if (Current <> '') and (Current[Length(Current)] <> ';') then Current := Current + ';';
  if RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', Current + AppPath) then
    RegWriteStringValue(HKLM, InstallKey, 'PathEntry', AppPath);
end;

procedure RemoveFromPath();
var
  Current, OwnedPath, Updated: string;
  Entries: TArrayOfString;
  Index: Integer;
  Removed, HasEntry: Boolean;
begin
  if not RegQueryStringValue(HKLM, InstallKey, 'PathEntry', OwnedPath) then Exit;
  if NormalizedPath(OwnedPath) <> NormalizedPath(ExpandConstant('{app}')) then Exit;
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Current) then Exit;
  Entries := PathEntries(Current);
  Updated := '';
  Removed := False;
  HasEntry := False;
  for Index := 0 to GetArrayLength(Entries) - 1 do begin
    if (not Removed) and (NormalizedPath(Entries[Index]) = NormalizedPath(OwnedPath)) then
      Removed := True
    else begin
      if HasEntry then Updated := Updated + ';';
      Updated := Updated + Entries[Index];
      HasEntry := True;
    end;
  end;
  if Removed then RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', Updated);
  RegDeleteValue(HKLM, InstallKey, 'PathEntry');
  RegDeleteKeyIfEmpty(HKLM, InstallKey);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  Code: Integer;
  Cli: string;
begin
  Result := '';
  Cli := ExpandConstant('{app}\hyphactl.exe');
  if FileExists(Cli) then begin
    if not Exec(Cli, 'service stop --if-installed', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      Result := 'The existing Hypha background service could not be paused. Close Hypha and stop its service before retrying.';
  end;
end;

procedure CurStepChanged(Step: TSetupStep);
var
  Code: Integer;
begin
  if Step = ssPostInstall then begin
    AddToPath();
    Exec(ExpandConstant('{app}\hyphactl.exe'), 'service start --if-installed', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

function InitializeUninstall(): Boolean;
var
  Code: Integer;
  Cli: string;
begin
  Result := True;
  Cli := ExpandConstant('{app}\hyphactl.exe');
  if FileExists(Cli) then begin
    Result := Exec(Cli, 'service uninstall --force', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
    if not Result then
      SuppressibleMsgBox('Hypha could not unregister the background service. Check service status from an Administrator terminal before removing the application.', mbError, MB_OK, IDOK);
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usPostUninstall then RemoveFromPath();
end;
