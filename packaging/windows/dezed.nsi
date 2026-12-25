; NSIS Unicode installer for dezed (Windows x86-64)
Unicode True

!ifndef DEZED_VERSION
  !define DEZED_VERSION "1.1.0"
!endif
!ifndef DEZED_EXE
  !define DEZED_EXE "..\..\build\win-daemon\dezed.exe"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\..\dist\dezed-${DEZED_VERSION}-setup-x64.exe"
!endif
!ifndef DEZED_DAEMON_EXE
  !define DEZED_DAEMON_EXE "..\..\build\win-daemon\dezed-daemon.exe"
!endif

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"

Name "dezed ${DEZED_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\dezed"
InstallDirRegKey HKCU "Software\dezed" "InstallDir"
RequestExecutionLevel user

VIProductVersion "${DEZED_VERSION}.0"
VIAddVersionKey "ProductName" "dezed"
VIAddVersionKey "CompanyName" "Stefano Pradella"
VIAddVersionKey "FileDescription" "dezed Installer"
VIAddVersionKey "FileVersion" "${DEZED_VERSION}"
VIAddVersionKey "ProductVersion" "${DEZED_VERSION}"
VIAddVersionKey "LegalCopyright" "Stefano Pradella"

!define MUI_ABORTWARNING
!define MUI_ICON "dezed.ico"
!define MUI_UNICON "dezed.ico"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!define DEZED_EXPLORER_CLSID_X "{7D4E8C10-5A3B-4E21-9F61-000000000058}"
!define DEZED_EXPLORER_CLSID_Y "{7D4E8C10-5A3B-4E21-9F61-000000000059}"
!define DEZED_EXPLORER_CLSID_Z "{7D4E8C10-5A3B-4E21-9F61-00000000005A}"
!define DEZED_EXPLORER_LEGACY_CLSID_X "{7D4E8C10-5A3B-4E21-9F60-000000000058}"
!define DEZED_EXPLORER_LEGACY_CLSID_Y "{7D4E8C10-5A3B-4E21-9F60-000000000059}"
!define DEZED_EXPLORER_LEGACY_CLSID_Z "{7D4E8C10-5A3B-4E21-9F60-00000000005A}"

!macro CleanExplorerDriveEntry CLSID
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\${CLSID}"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" "${CLSID}"
  SetRegView 64
  DeleteRegKey HKCU "Software\Classes\CLSID\${CLSID}"
  SetRegView 32
  DeleteRegKey HKCU "Software\Classes\CLSID\${CLSID}"
!macroend

!macro CleanAllExplorerDriveEntries
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_CLSID_X}"
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_CLSID_Y}"
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_CLSID_Z}"
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_LEGACY_CLSID_X}"
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_LEGACY_CLSID_Y}"
  !insertmacro CleanExplorerDriveEntry "${DEZED_EXPLORER_LEGACY_CLSID_Z}"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro CheckDezedRunning OutVar
  StrCpy ${OutVar} "0"
  nsExec::ExecToStack 'cmd.exe /C tasklist /NH /FO CSV /FI "IMAGENAME eq dezed.exe" | findstr /I /B "\"dezed.exe\""'
  Pop $0
  Pop $1
  ${If} $0 == "0"
    StrCpy ${OutVar} "1"
  ${Else}
    nsExec::ExecToStack 'cmd.exe /C tasklist /NH /FO CSV /FI "IMAGENAME eq dezed-daemon.exe" | findstr /I /B "\"dezed-daemon.exe\""'
    Pop $0
    Pop $1
    ${If} $0 == "0"
      StrCpy ${OutVar} "1"
    ${EndIf}
  ${EndIf}
!macroend

!macro PromptCloseDezed ActionWord
  !insertmacro CheckDezedRunning $2
  ${If} $2 == "1"
    MessageBox MB_YESNO|MB_ICONQUESTION \
      "One or more instances of dezed are currently running and must be closed before ${ActionWord}.$\r$\n$\r$\nDo you want to close all running instances of dezed now?" \
      IDYES +3 IDNO 0
    MessageBox MB_ICONEXCLAMATION|MB_OK \
      "Cancelled because running instances of dezed were not closed."
    Abort "Running instances of dezed were not closed."

    ${If} ${FileExists} "$INSTDIR\dezed.exe"
      nsExec::ExecToStack '"$INSTDIR\dezed.exe" --lock'
      Pop $0
      Pop $1
    ${EndIf}
    nsExec::ExecToStack 'taskkill /F /IM dezed-daemon.exe /IM dezed.exe'
    Pop $0
    Pop $1
    Sleep 600

    !insertmacro CheckDezedRunning $2
    ${If} $2 == "1"
      MessageBox MB_ICONSTOP|MB_OK \
        "Could not close all running instances of dezed. Please close them manually and try again."
      Abort "Could not close all running instances of dezed."
    ${EndIf}
  ${EndIf}
!macroend

Function .onInit
  ; Explicit WinFsp runtime check (CLI installs and runs without WinFsp).
  ReadRegStr $0 HKLM "SOFTWARE\WinFsp" "InstallDir"
  ${If} $0 == ""
    ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\WinFsp" "InstallDir"
  ${EndIf}
  ${If} $0 == ""
    MessageBox MB_ICONINFORMATION|MB_OK \
      "WinFsp is not currently installed.$\r$\n$\r$\nThe dezed CLI works immediately. To enable automatic USB drive mounting in Windows Explorer, install WinFsp from https://winfsp.dev/."
  ${EndIf}
FunctionEnd

Section "dezed" SecMain
  SectionIn RO
  !insertmacro PromptCloseDezed "copying the new files"
  !insertmacro CleanAllExplorerDriveEntries

  SetOutPath "$INSTDIR"
  File "${DEZED_EXE}"
  File "${DEZED_DAEMON_EXE}"
  File "..\..\LICENSE"
  File "..\..\README.md"
  File "..\..\THIRD_PARTY_NOTICES.txt"
  File "THIRD_PARTY_TOOLCHAIN.txt"

  WriteRegStr HKCU "Software\dezed" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\dezed" "Version" "${DEZED_VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "DisplayName" "dezed"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "DisplayVersion" "${DEZED_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "Publisher" "Stefano Pradella"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "DisplayIcon" '"$INSTDIR\dezed.exe",0'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "UninstallString" '"$INSTDIR\Uninstall.exe"'

  ClearErrors
  ExecWait '"$INSTDIR\dezed-daemon.exe" --add-to-path "$INSTDIR"' $0
  IfErrors 0 +2
    StrCpy $0 "1"
  ${If} $0 != "0"
    MessageBox MB_ICONEXCLAMATION|MB_OK "Could not add dezed to your user PATH."
  ${EndIf}

  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed"
SectionEnd

Section "Start dezed daemon automatically with Windows" SecStartup
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed" '"$INSTDIR\dezed-daemon.exe"'
SectionEnd

Section -StartDaemon
  Exec '"$INSTDIR\dezed-daemon.exe"'
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Install the dezed CLI and Windows USB auto-mount daemon (required)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartup} "Automatically launch dezed-daemon.exe when you sign in to Windows."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  !insertmacro PromptCloseDezed "uninstalling dezed"

  ClearErrors
  ExecWait '"$INSTDIR\dezed-daemon.exe" --remove-from-path "$INSTDIR"' $0
  IfErrors 0 +2
    StrCpy $0 "1"
  ${If} $0 != "0"
    MessageBox MB_ICONSTOP|MB_OK "Could not remove dezed from your user PATH. Uninstall cancelled; please retry."
    Abort
  ${EndIf}

  ; Remove startup entry, Explorer sidebar entries, and uninstall metadata; preserve user config & shared WinFsp drivers.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed"
  DeleteRegKey HKCU "Software\dezed"
  !insertmacro CleanAllExplorerDriveEntries

  ; Stop running agent gracefully if still present.
  ${If} ${FileExists} "$INSTDIR\dezed.exe"
    nsExec::ExecToStack '"$INSTDIR\dezed.exe" --lock'
    Pop $0
    Pop $1
  ${EndIf}

  Delete "$INSTDIR\dezed.exe"
  Delete "$INSTDIR\dezed-daemon.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.txt"
  Delete "$INSTDIR\THIRD_PARTY_TOOLCHAIN.txt"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  ; Note: %USERPROFILE%\.config\dezed\config.json and WinFsp are intentionally preserved.
SectionEnd
