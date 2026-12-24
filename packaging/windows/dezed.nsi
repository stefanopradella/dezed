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

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; Read user PATH without disturbing unrelated entries.
Function AddToUserPath
  ReadRegStr $0 HKCU "Environment" "Path"
  ${If} $0 == ""
    StrCpy $1 "$INSTDIR"
  ${Else}
    StrCpy $1 "$0;$INSTDIR"
  ${EndIf}
  ; Avoid duplicating an existing entry.
  Push "$0"
  Push "$INSTDIR"
  Call CheckPathContains
  Pop $2
  ${If} $2 == "0"
    WriteRegExpandStr HKCU "Environment" "Path" "$1"
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${EndIf}
FunctionEnd

Function CheckPathContains
  Exch $R0 ; needle
  Exch
  Exch $R1 ; haystack
  Push $R2
  StrCpy $R2 0
  StrCpy $R1 ";$R1;"
  StrCpy $R0 ";$R0;"
  Push "$R1"
  Push "$R0"
  Call StrStr
  Pop $R2
  ${If} $R2 != ""
    StrCpy $R0 "1"
  ${Else}
    StrCpy $R0 "0"
  ${EndIf}
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

Function StrStr
  Exch $R1 ; st=haystack,old$R1, $R1=needle
  Exch
  Exch $R2 ; st=old$R2,old$R1, $R2=haystack
  Push $R3
  Push $R4
  Push $R5
  StrLen $R3 $R1
  StrCpy $R4 0
  loop:
    StrCpy $R5 $R2 $R3 $R4
    StrCmp $R5 $R1 done
    StrCmp $R5 "" done
    IntOp $R4 $R4 + 1
    Goto loop
  done:
  StrCpy $R1 $R2 "" $R4
  Pop $R5
  Pop $R4
  Pop $R3
  Pop $R2
  Exch $R1
FunctionEnd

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
  SetOutPath "$INSTDIR"
  File "${DEZED_EXE}"
  File "${DEZED_DAEMON_EXE}"
  File "..\..\LICENSE"
  File "..\..\README.md"

  WriteRegStr HKCU "Software\dezed" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\dezed" "Version" "${DEZED_VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "DisplayName" "dezed"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "DisplayVersion" "${DEZED_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed" "UninstallString" '"$INSTDIR\Uninstall.exe"'

  Call AddToUserPath

  ; Opt-in start-at-sign-in dialog.
  MessageBox MB_YESNO|MB_ICONQUESTION \
    "Start the dezed USB auto-mount daemon automatically when you sign in to Windows?" \
    IDYES enable_startup IDNO disable_startup
  enable_startup:
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed" '"$INSTDIR\dezed-daemon.exe"'
    Goto done_startup
  disable_startup:
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed"
  done_startup:
SectionEnd

Section "Uninstall"
  ; Remove startup entry and uninstall metadata; preserve user config & shared WinFsp drivers.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "dezed"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\dezed"
  DeleteRegKey HKCU "Software\dezed"

  ; Stop running daemon/agent gracefully if present.
  nsExec::ExecToStack '"$INSTDIR\dezed.exe" --lock'

  Delete "$INSTDIR\dezed.exe"
  Delete "$INSTDIR\dezed-daemon.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  ; Note: %USERPROFILE%\.config\dezed\config.json and WinFsp are intentionally preserved.
SectionEnd
