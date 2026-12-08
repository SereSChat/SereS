; Installer for the native SereS app (no admin rights, current user only).
; Built in CI:  makensis /DVERSION=2.0.0 desktop/native/installer/seres.nsi
; While the old web-view app (desktop/src-tauri) still ships, this one
; installs next to it as "SereS Native" and never touches its files.

Unicode true
!include "MUI2.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!define APPNAME "SereS Native"
!define EXE "seres-native.exe"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SereSNative"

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

Function .onInit
  !insertmacro MUI_LANGDLL_DISPLAY
FunctionEnd

Section "SereS"
  ; A running copy (also the one in the tray) is closed first.
  nsExec::Exec 'taskkill /IM ${EXE} /F'
  Sleep 500
  SetOutPath "$INSTDIR"
  File "..\target\release\${EXE}"
  File "..\assets\seres.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${APPNAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\seres.ico"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "SereS"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\seres.ico"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ; Started by the required update: open the new version right away.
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
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SereS Native"
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\com.seres-chat.native"
  DeleteRegKey HKCU "${UNINSTKEY}"
  ; The login and settings (%LOCALAPPDATA%\seres-chat\SereS Native\data) stay,
  ; so a reinstall stays logged in. Logging out in the app removes them.
SectionEnd
