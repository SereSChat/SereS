; Installer for the native SereS app (no admin rights, current user only).
; Built in CI:  makensis /DVERSION=2.0.0 desktop/native/installer/seres.nsi
;
; It replaces the old web-view app (desktop/src-tauri): that app's required
; update downloads this installer and starts it with "/P /UPDATE /R". The old
; app is uninstalled silently; its data folder
; (%LOCALAPPDATA%\com.seres-chat.desktop) stays, so the new app can take over
; its login on the first start (src/legacy.rs).

Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!define APPNAME "SereS"
!define EXE "seres-native.exe"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SereSNative"
; The old web-view app (Tauri, productName "SereS", per-user install).
!define OLDKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SereS"
!define OLDEXE "SereS.exe"

Name "${APPNAME}"
OutFile "..\target\release\SereS-Native-Setup-${VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\SereS Native"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "SereS ${VERSION}"

!define MUI_ICON "..\assets\seres.ico"
!define MUI_UNICON "..\assets\seres.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"

!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "German"
!insertmacro MUI_LANGUAGE "French"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "SereS"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "SereS installer"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "MIT License"

Var OldDesktopLink

Function .onInit
  ; Started by the old app's required update ("/P /UPDATE /R"): no questions.
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/UPDATE" $R1
  ${IfNot} ${Errors}
    SetSilent silent
  ${EndIf}
  ${IfNot} ${Silent}
    !insertmacro MUI_LANGDLL_DISPLAY
  ${EndIf}
FunctionEnd

; Removes the old web-view app, if it is installed.
Function RemoveOldApp
  ReadRegStr $R0 HKCU "${OLDKEY}" "UninstallString"
  StrCmp $R0 "" done
  ReadRegStr $R1 HKCU "${OLDKEY}" "InstallLocation"
  ${If} $R1 == ""
    StrCpy $R1 "$LOCALAPPDATA\SereS"
  ${EndIf}
  ; Quotes around the path are allowed in InstallLocation.
  StrCpy $R2 $R1 1
  ${If} $R2 == '"'
    StrCpy $R1 $R1 "" 1
    StrCpy $R1 $R1 -1
  ${EndIf}
  ; Never the folder of this app.
  StrCmp $R1 $INSTDIR done
  ${If} ${FileExists} "$DESKTOP\SereS.lnk"
    StrCpy $OldDesktopLink "1"
  ${EndIf}
  nsExec::Exec 'taskkill /IM ${OLDEXE} /F'
  nsExec::Exec 'taskkill /IM seres-desktop.exe /F'
  Sleep 500
  ${If} ${FileExists} "$R1\uninstall.exe"
    ; _? runs the uninstaller in place, so ExecWait really waits for it.
    ExecWait '"$R1\uninstall.exe" /S _?=$R1'
    Delete "$R1\uninstall.exe"
    RMDir "$R1"
  ${EndIf}
  ; Whatever the old uninstaller left behind.
  DeleteRegKey HKCU "${OLDKEY}"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SereS"
  Delete "$SMPROGRAMS\SereS.lnk"
  Delete "$DESKTOP\SereS.lnk"
  done:
FunctionEnd

Section "SereS"
  ; A running copy (also the one in the tray) is closed first.
  nsExec::Exec 'taskkill /IM ${EXE} /F'
  Sleep 500
  Call RemoveOldApp
  SetOutPath "$INSTDIR"
  File "..\target\release\${EXE}"
  File "..\assets\seres.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ; Earlier versions of this app were called "SereS Native".
  Delete "$SMPROGRAMS\SereS Native.lnk"
  CreateShortcut "$SMPROGRAMS\${APPNAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\seres.ico"
  ${If} $OldDesktopLink == "1"
    CreateShortcut "$DESKTOP\${APPNAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\seres.ico"
  ${EndIf}
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "SereS"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\seres.ico"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ; Started by a required update (this app's or the old one's): open it right away.
  IfSilent 0 +2
    Exec '"$INSTDIR\${EXE}"'
SectionEnd

Section "Uninstall"
  nsExec::Exec 'taskkill /IM ${EXE} /F'
  Sleep 500
  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\seres.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${APPNAME}.lnk"
  Delete "$DESKTOP\${APPNAME}.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SereS Native"
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\com.seres-chat.native"
  DeleteRegKey HKCU "${UNINSTKEY}"
  ; The login and settings (%LOCALAPPDATA%\seres-chat\SereS Native\data) stay,
  ; so a reinstall stays logged in. Logging out in the app removes them.
SectionEnd
