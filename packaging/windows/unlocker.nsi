; Unlocker Windows Installer (NSIS v3.10+ Unicode / MUI2)
; Copyright (c) 2010-2026 Orca Zhang

Unicode True

!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "1.0.0"
!endif
!ifndef ARCH
  !define ARCH "x64"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "..\..\build\Release"
!endif
!ifndef REPO_DIR
  !define REPO_DIR "..\.."
!endif
!ifndef EULA_PATH
  !define EULA_PATH "EULA.txt"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "unlocker-v${VERSION}-windows-${ARCH}-installer.exe"
!endif

Name "Unlocker ${VERSION}"
OutFile "${OUT_FILE}"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUnInstDetails show

!if "${ARCH}" == "x86"
  InstallDir "$PROGRAMFILES32\Unlocker"
!else
  InstallDir "$PROGRAMFILES64\Unlocker"
!endif
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "InstallLocation"

!define MUI_ABORTWARNING
!define MUI_ICON "${REPO_DIR}\src\gui\unlocker.ico"
!define MUI_UNICON "${REPO_DIR}\src\gui\unlocker.ico"

; Pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${EULA_PATH}"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\unlocker-gui.exe"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; 7 Languages matching Unlocker Desktop UI
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "TradChinese"
!insertmacro MUI_LANGUAGE "Japanese"
!insertmacro MUI_LANGUAGE "Korean"
!insertmacro MUI_LANGUAGE "Spanish"
!insertmacro MUI_LANGUAGE "German"

Function .onInit
  !insertmacro MUI_LANGDLL_DISPLAY
FunctionEnd

Section "Unlocker Core (GUI + CLI)" SecCore
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${BIN_DIR}\unlocker-gui.exe"
  File "${BIN_DIR}\unlocker.exe"
  File "${BIN_DIR}\unlocker_shell_ext.dll"
  File "${REPO_DIR}\SKILL.md"
  File "${REPO_DIR}\LICENSE"
  File "${EULA_PATH}"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\Unlocker"
  CreateShortcut "$SMPROGRAMS\Unlocker\Unlocker.lnk" "$INSTDIR\unlocker-gui.exe"
  CreateShortcut "$SMPROGRAMS\Unlocker\Uninstall Unlocker.lnk" "$INSTDIR\Uninstall.exe"

  ; Add/Remove Programs registry
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "DisplayName" "Unlocker ${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "Publisher" "Orca Zhang"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "URLInfoAbout" "http://ez8.co"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "DisplayIcon" "$INSTDIR\unlocker-gui.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker" "NoRepair" 1
SectionEnd

Section "Windows Explorer Context Menu" SecShellExt
  ExecWait '"$INSTDIR\unlocker.exe" shell-ext install --machine'
SectionEnd

Section /o "Desktop Shortcut" SecDesktop
  CreateShortcut "$DESKTOP\Unlocker.lnk" "$INSTDIR\unlocker-gui.exe"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "Unlocker Desktop GUI, CLI, and core Ring3 unlocking engine."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecShellExt} "Register 'Unlocker' in Windows Explorer right-click menu."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Create an Unlocker shortcut on your Desktop."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  ExecWait '"$INSTDIR\unlocker.exe" shell-ext uninstall --machine'
  ExecWait '"$INSTDIR\unlocker.exe" shell-ext uninstall'

  Delete "$DESKTOP\Unlocker.lnk"
  Delete "$SMPROGRAMS\Unlocker\Unlocker.lnk"
  Delete "$SMPROGRAMS\Unlocker\Uninstall Unlocker.lnk"
  RMDir "$SMPROGRAMS\Unlocker"

  Delete "$INSTDIR\unlocker-gui.exe"
  Delete "$INSTDIR\unlocker.exe"
  Delete "$INSTDIR\unlocker_shell_ext.dll"
  Delete "$INSTDIR\SKILL.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\EULA.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker"
SectionEnd
