; Unlocker Windows Custom-Skin Setup Script (NSIS v3.10 + nsNiuniuSkin)
; Copyright (c) 2010-2026 Orca Zhang

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION               "1.0.0.0"
!endif
!ifndef VERSION_SHORT
  !define VERSION_SHORT                 "1.0.0"
!endif
!ifndef ARCH
  !define ARCH                          "x64"
!endif
!ifndef INSTALL_7Z_PATH
  !define INSTALL_7Z_PATH               "app.7z"
!endif
!ifndef INSTALL_RES_PATH
  !define INSTALL_RES_PATH              "skin.zip"
!endif
!ifndef APP_NSH_PATH
  !define APP_NSH_PATH                  "..\app.nsh"
!endif
!ifndef OUT_FILE
  !define OUT_FILE                      "unlocker-v${VERSION_SHORT}-windows-${ARCH}-installer.exe"
!endif

!define PRODUCT_NAME                    "Unlocker"
!define PRODUCT_PATHNAME                "Unlocker"
!define INSTALL_APPEND_PATH             "Unlocker"
!define INSTALL_DEFALT_SETUPPATH        ""
!define EXE_NAME                        "unlocker-gui.exe"
!define PRODUCT_PUBLISHER               "Orca Zhang"
!define PRODUCT_LEGAL                   "Copyright (c) 2010-2026 Orca Zhang"
!define INSTALL_OUTPUT_NAME             "unlocker-v${VERSION_SHORT}-windows-${ARCH}-installer.exe"

!define INSTALL_7Z_NAME                 "app.7z"
!define INSTALL_LICENCE_FILENAME        "license.txt"
!define INSTALL_ICO                     "logo.ico"

; ==================== NSIS 3.x Modern Features ====================
SetCompressor /SOLID /FINAL lzma
SetCompressorDictSize 96
SetDatablockOptimize on

!include "ui_unlocker_setup.nsh"

ManifestDPIAware true
ManifestSupportedOS Win10
ManifestLongPathAware true

RequestExecutionLevel admin
Name "${PRODUCT_NAME}"
OutFile "${OUT_FILE}"
!if "${ARCH}" == "x86"
  InstallDir "$PROGRAMFILES32\${INSTALL_APPEND_PATH}"
!else
  InstallDir "$PROGRAMFILES64\${INSTALL_APPEND_PATH}"
!endif
Icon "${INSTALL_ICO}"
UninstallIcon "${INSTALL_ICO}"

Section "None"
SectionEnd
