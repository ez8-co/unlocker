<#
  Unlocker Windows Packager
  Produces 3 distribution packages for a target architecture (x64 / arm64 / x86):
    1. Installer (.exe via Inno Setup / NSIS if installed, or self-extracting installer bundle + install.cmd)
    2. CLI-only (.zip: unlocker.exe + SKILL.md + LICENSE)
    3. Portable / Green Edition (.zip: unlocker-gui.exe + unlocker.exe + unlocker_shell_ext.dll + register/unregister helpers + SKILL.md)
#>
param(
    [string]$BuildDir    = "build\Release",
    [string]$OutDir      = "dist",
    [string]$Arch        = "x64",
    [string]$Version     = "v1.0.0",
    [switch]$CompressUpx = $true
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$cliExe   = Join-Path $BuildDir "unlocker.exe"
$guiExe   = Join-Path $BuildDir "unlocker-gui.exe"
$shellDll = Join-Path $BuildDir "unlocker_shell_ext.dll"

foreach ($f in @($cliExe, $guiExe, $shellDll)) {
    if (-not (Test-Path $f)) { throw "Missing build artifact: $f" }
}

$tmpRoot = Join-Path $env:TEMP ("unlocker_pkg_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

# Copy binaries to a staging dir before strip / upx -1 so build dir stays clean
$binStage = Join-Path $tmpRoot "bin"
New-Item -ItemType Directory -Force -Path $binStage | Out-Null
Copy-Item $cliExe, $guiExe, $shellDll $binStage
$cliExe   = Join-Path $binStage "unlocker.exe"
$guiExe   = Join-Path $binStage "unlocker-gui.exe"
$shellDll = Join-Path $binStage "unlocker_shell_ext.dll"

$stripCmd = Get-Command strip -ErrorAction SilentlyContinue
if ($stripCmd) {
    foreach ($b in @($cliExe, $guiExe, $shellDll)) {
        & $stripCmd.Source --strip-all $b 2>$null
    }
}

if ($CompressUpx) {
    $upxCmd = Get-Command upx -ErrorAction SilentlyContinue
    if ($upxCmd) {
        foreach ($b in @($cliExe, $guiExe, $shellDll)) {
            Write-Host "Compressing $(Split-Path -Leaf $b) with upx -1 ..."
            & $upxCmd.Source -1 --force $b
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "upx -1 skipped or unsupported for $(Split-Path -Leaf $b) ($Arch); keeping uncompressed binary."
            }
        }
    } else {
        Write-Warning "upx not found on PATH; skipping upx -1 compression."
    }
}

try {
    # 1. CLI-only ZIP
    $cliStage = Join-Path $tmpRoot "cli"
    New-Item -ItemType Directory -Force -Path $cliStage | Out-Null
    Copy-Item $cliExe, "SKILL.md", "LICENSE", "README.md" $cliStage
    $cliZip = Join-Path $OutDir "unlocker-$Version-windows-$Arch-cli.zip"
    if (Test-Path $cliZip) { Remove-Item $cliZip -Force }
    Compress-Archive -Path "$cliStage\*" -DestinationPath $cliZip

    # 2. Portable / Green Edition ZIP
    $portStage = Join-Path $tmpRoot "portable"
    New-Item -ItemType Directory -Force -Path $portStage | Out-Null
    Copy-Item $guiExe, $cliExe, $shellDll, "SKILL.md", "LICENSE", "README.md" $portStage
    @"
@echo off
"%~dp0unlocker.exe" shell-ext install
echo Done! Right-click any file or folder in Explorer to see Unlocker.
pause
"@ | Set-Content -Path (Join-Path $portStage "install-context-menu.cmd") -Encoding ASCII
    @"
@echo off
"%~dp0unlocker.exe" shell-ext uninstall
echo Context menu removed cleanly.
pause
"@ | Set-Content -Path (Join-Path $portStage "uninstall-context-menu.cmd") -Encoding ASCII
    $portZip = Join-Path $OutDir "unlocker-$Version-windows-$Arch-portable.zip"
    if (Test-Path $portZip) { Remove-Item $portZip -Force }
    Compress-Archive -Path "$portStage\*" -DestinationPath $portZip

    # 3. Installer (.exe via Inno Setup iscc.exe if available, otherwise PowerShell/IExpress installer script + bundle)
    $isccCmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    $isccExe = $null
    if ($isccCmd) {
        $isccExe = $isccCmd.Source
    } elseif (Test-Path "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") {
        $isccExe = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    }
    $installerExe = Join-Path $OutDir "unlocker-$Version-windows-$Arch-installer.exe"
    if ($isccExe) {
        $issPath = Join-Path $tmpRoot "unlocker.iss"
        $absBuild = (Resolve-Path $binStage).Path
        $absOut   = (Resolve-Path $OutDir).Path
        $absRepo  = (Get-Location).Path
        $verNum   = $Version.TrimStart("v")
        @"
[Setup]
AppName=Unlocker
AppVersion=$verNum
AppPublisher=ez8-co
DefaultDirName={autopf}\Unlocker
DefaultGroupName=Unlocker
OutputDir=$absOut
OutputBaseFilename=unlocker-$Version-windows-$Arch-installer
Compression=lzma2
SolidCompression=yes
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesInstallIn64BitMode=$(if ($Arch -eq 'x86') { '' } else { 'x64compatible' })

[Files]
Source: "$absBuild\unlocker-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "$absBuild\unlocker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "$absBuild\unlocker_shell_ext.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "$absRepo\SKILL.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "$absRepo\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Unlocker"; Filename: "{app}\unlocker-gui.exe"
Name: "{autodesktop}\Unlocker"; Filename: "{app}\unlocker-gui.exe"; Tasks: desktopicon

[Tasks]
Name: "shellext"; Description: "Register Windows Explorer right-click menu (Shell Extension)"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\unlocker.exe"; Parameters: "shell-ext install"; Tasks: shellext; Flags: runhidden
Filename: "{app}\unlocker-gui.exe"; Description: "Launch Unlocker"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\unlocker.exe"; Parameters: "shell-ext uninstall"; Flags: runhidden
"@ | Set-Content -Path $issPath -Encoding UTF8
        & $isccExe $issPath
        if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }
    } else {
        # Fallback: produce an installer package ZIP with one-click setup.ps1 (installs to LocalAppData\Programs\Unlocker + PATH + Start Menu + Shell Ext)
        $setupStage = Join-Path $tmpRoot "installer"
        New-Item -ItemType Directory -Force -Path $setupStage | Out-Null
        Copy-Item $guiExe, $cliExe, $shellDll, "SKILL.md", "LICENSE", "README.md" $setupStage
        @"
`$ErrorActionPreference = 'Stop'
`$dest = Join-Path `$env:LOCALAPPDATA 'Programs\Unlocker'
New-Item -ItemType Directory -Force -Path `$dest | Out-Null
Copy-Item -Force "`$PSScriptRoot\unlocker-gui.exe","`$PSScriptRoot\unlocker.exe","`$PSScriptRoot\unlocker_shell_ext.dll","`$PSScriptRoot\SKILL.md","`$PSScriptRoot\LICENSE" `$dest
& (Join-Path `$dest 'unlocker.exe') shell-ext install
`$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (`$userPath -notlike "*`$dest*") { [Environment]::SetEnvironmentVariable('Path', "`$userPath;`$dest", 'User') }
Write-Host "Unlocker installed to `$dest (PATH + Explorer Shell Extension registered)." -ForegroundColor Green
"@ | Set-Content -Path (Join-Path $setupStage "Install-Unlocker.ps1") -Encoding UTF8
        $installerZip = Join-Path $OutDir "unlocker-$Version-windows-$Arch-setup.zip"
        if (Test-Path $installerZip) { Remove-Item $installerZip -Force }
        Compress-Archive -Path "$setupStage\*" -DestinationPath $installerZip
    }

    Write-Host "Packaged Windows $Arch artifacts in $OutDir"
} finally {
    Remove-Item -Recurse -Force $tmpRoot -ErrorAction SilentlyContinue
}
