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

# Copy binaries to rawStage (un-UPXed for NSIS solid LZMA deduplication) and binStage (UPXed for CLI/Portable)
$rawStage = Join-Path $tmpRoot "raw"
$binStage = Join-Path $tmpRoot "bin"
New-Item -ItemType Directory -Force -Path $rawStage, $binStage | Out-Null
Copy-Item $cliExe, $guiExe, $shellDll $rawStage
$rawCliExe   = Join-Path $rawStage "unlocker.exe"
$rawGuiExe   = Join-Path $rawStage "unlocker-gui.exe"
$rawShellDll = Join-Path $rawStage "unlocker_shell_ext.dll"

$stripCmd = Get-Command strip -ErrorAction SilentlyContinue
if ($stripCmd) {
    foreach ($b in @($rawCliExe, $rawGuiExe, $rawShellDll)) {
        & $stripCmd.Source --strip-all $b 2>$null
    }
}

Copy-Item $rawCliExe, $rawGuiExe, $rawShellDll $binStage
$cliExe   = Join-Path $binStage "unlocker.exe"
$guiExe   = Join-Path $binStage "unlocker-gui.exe"
$shellDll = Join-Path $binStage "unlocker_shell_ext.dll"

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

    # 3. Installer (.exe via NSIS v3.10 + nsNiuniuSkin custom skin, otherwise setup.zip fallback)
    $makensisCmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
    $makensisExe = $null
    if ($makensisCmd) {
        $makensisExe = $makensisCmd.Source
    } elseif (Test-Path "C:\nsis-v3.10\makensis.exe") {
        $makensisExe = "C:\nsis-v3.10\makensis.exe"
    } elseif (Test-Path "${env:ProgramFiles(x86)}\NSIS\makensis.exe") {
        $makensisExe = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    }
    $sevenZipCmd = Get-Command 7z.exe -ErrorAction SilentlyContinue
    $sevenZipExe = if ($sevenZipCmd) { $sevenZipCmd.Source } elseif (Test-Path "C:\Program Files\7-Zip\7z.exe") { "C:\Program Files\7-Zip\7z.exe" } else { $null }

    $installerExe = Join-Path $OutDir "unlocker-$Version-windows-$Arch-installer.exe"
    if ($makensisExe -and $sevenZipExe) {
        $absBuild = (Resolve-Path $binStage).Path
        $absOut   = (Resolve-Path $OutDir).Path
        $absRepo  = (Get-Location).Path
        $skinRoot = Join-Path $absRepo "packaging\windows\nsis-skin"
        $absNsi   = Join-Path $skinRoot "unlocker_skin.nsi"
        $absOutExe = Join-Path $absOut "unlocker-$Version-windows-$Arch-installer.exe"
        $verNum   = $Version.TrimStart("v")

        $appStage = Join-Path $tmpRoot "app_stage"
        New-Item -ItemType Directory -Force -Path $appStage | Out-Null
        Copy-Item $rawGuiExe, $rawCliExe, $rawShellDll, (Join-Path $absRepo "SKILL.md"), (Join-Path $absRepo "LICENSE"), (Join-Path $absRepo "packaging\windows\EULA.txt") $appStage

        $appFiles = Get-ChildItem $appStage -File
        $total = $appFiles.Count
        $appNsh = Join-Path $tmpRoot "app.nsh"
        $nshLines = @()
        $idx = 0
        foreach ($af in $appFiles) {
            $idx++
            $nshLines += "Push $total"
            $nshLines += "Push $idx"
            $nshLines += "Call ExtractCallback"
            $nshLines += "File `"$($af.FullName)`""
        }
        $nshLines | Set-Content -Path $appNsh -Encoding UTF8

        $skinZip = Join-Path $tmpRoot "skin.zip"
        $skinDir = Join-Path $skinRoot "skin"
        & $sevenZipExe a -tzip "$skinZip" "$skinDir\*" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "7z failed packing skin.zip" }

        if (Test-Path $absOutExe) { Remove-Item $absOutExe -Force }
        & $makensisExe /INPUTCHARSET UTF8 /DINSTALL_WITH_NO_NSIS7Z /DAPP_NSH_PATH="$appNsh" /DVERSION_SHORT=$verNum /DPRODUCT_VERSION="$verNum.0" /DARCH=$Arch /DINSTALL_RES_PATH="$skinZip" /DOUT_FILE="$absOutExe" "$absNsi"
        if ($LASTEXITCODE -ne 0) { throw "makensis failed with exit code $LASTEXITCODE" }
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
