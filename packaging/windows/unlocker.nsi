Unicode true
SetCompressor /SOLID lzma
ManifestDPIAware true
ManifestSupportedOS Win10
RequestExecutionLevel user

!include "MUI2.nsh"
!include "WinVer.nsh"
!include "x64.nsh"

!ifndef VERSION
    !define VERSION "2.0.0"
!endif
!ifndef FILE_VERSION
    !define FILE_VERSION "2.0.0.0"
!endif
!ifndef SETUP_EXE
    !define SETUP_EXE "..\..\dist\Unlocker-${VERSION}-windows-amd64-setup.exe"
!endif
!ifndef BIN_DIR
    !define BIN_DIR "..\..\build\Release"
!endif

!define PUBLISHER "orca-zhang"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Unlocker"

Name "Unlocker"
OutFile "${SETUP_EXE}"
InstallDir "$LOCALAPPDATA\Programs\Unlocker"

Var ExistingInstall

!define MUI_ICON "..\..\src\gui\unlocker.ico"
!define MUI_UNICON "${MUI_ICON}"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "wizard.bmp"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\unlocker-gui.exe"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "EULA.txt"
!define MUI_PAGE_CUSTOMFUNCTION_PRE KeepInstallDirectory
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

LangString UnsupportedWindows ${LANG_ENGLISH} "Unlocker requires Windows 10 or later (x64)."
LangString UnsupportedWindows ${LANG_SIMPCHINESE} "Unlocker 需要 Windows 10 或更高版本（64位）。"
LangString SetupWriteFailed ${LANG_ENGLISH} "Setup could not write all required files. Close Unlocker and try again."
LangString SetupWriteFailed ${LANG_SIMPCHINESE} "无法写入全部安装文件，请先关闭 Unlocker 后重试。"
LangString UninstallFailed ${LANG_ENGLISH} "Unlocker could not be fully removed. Close Unlocker and try again."
LangString UninstallFailed ${LANG_SIMPCHINESE} "无法完整卸载 Unlocker，请先关闭 Unlocker 后重试。"

VIProductVersion "${FILE_VERSION}"
VIAddVersionKey "ProductName" "Unlocker"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "Unlocker Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 orca-zhang"

Function .onInit
    ${IfNot} ${AtLeastWin10}
    ${OrIfNot} ${RunningX64}
        MessageBox MB_OK|MB_ICONSTOP "$(UnsupportedWindows)" /SD IDOK
        Abort
    ${EndIf}
    ReadRegStr $ExistingInstall HKCU "${UNINSTALL_KEY}" "InstallLocation"
    ${If} $ExistingInstall != ""
        StrCpy $INSTDIR $ExistingInstall
    ${EndIf}
FunctionEnd

Function KeepInstallDirectory
    ${If} $ExistingInstall != ""
        Abort
    ${EndIf}
FunctionEnd

Section "Unlocker"
    ClearErrors
    SetOutPath "$INSTDIR"
    File "${BIN_DIR}\unlocker.exe"
    IfErrors setup_failed
    File "${BIN_DIR}\unlocker-gui.exe"
    IfErrors setup_failed
    File "${BIN_DIR}\unlocker_shell_ext.dll"
    File /oname=LICENSE.txt "..\..\LICENSE"
    File "EULA.txt"
    WriteUninstaller "$INSTDIR\Uninstall-Unlocker.exe"
    IfErrors setup_failed

    ; Register Explorer context menu + COM shell extension (HKCU)
    nsExec::ExecToLog '"$INSTDIR\unlocker.exe" shell-ext install'

    CreateShortCut "$SMPROGRAMS\Unlocker.lnk" "$INSTDIR\unlocker-gui.exe"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Unlocker"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\unlocker-gui.exe"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall-Unlocker.exe"'
    WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall-Unlocker.exe" /S'
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
    IfErrors 0 setup_done
setup_failed:
    MessageBox MB_OK|MB_ICONSTOP "$(SetupWriteFailed)" /SD IDOK
    SetErrorLevel 1
    Abort
setup_done:
SectionEnd

Section "Uninstall"
    ClearErrors
    nsExec::ExecToLog '"$INSTDIR\unlocker.exe" shell-ext uninstall'
    Delete "$INSTDIR\unlocker.exe"
    IfErrors uninstall_failed
    Delete "$INSTDIR\unlocker-gui.exe"
    IfErrors uninstall_failed
    Delete "$INSTDIR\unlocker_shell_ext.dll"
    Delete "$INSTDIR\LICENSE.txt"
    Delete "$INSTDIR\EULA.txt"
    Delete "$SMPROGRAMS\Unlocker.lnk"
    IfErrors uninstall_failed
    DeleteRegKey HKCU "${UNINSTALL_KEY}"
    IfErrors uninstall_failed
    Delete "$INSTDIR\Uninstall-Unlocker.exe"
    RMDir "$INSTDIR"
    Goto uninstall_done
uninstall_failed:
    MessageBox MB_OK|MB_ICONSTOP "$(UninstallFailed)" /SD IDOK
    SetErrorLevel 1
uninstall_done:
SectionEnd
