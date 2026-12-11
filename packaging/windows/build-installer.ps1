param(
    [string]$Version = '2.0.0',
    [string]$MakeNsis = 'makensis.exe'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$binDir = Join-Path $root 'build\Release'
$distDir = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null

# 1. Generate NSIS MUI2 wizard.bmp (164x314) & header.bmp (150x57) matching AI gradient theme
$icoPath = Join-Path $root 'src\gui\unlocker.ico'
$icon = New-Object System.Drawing.Icon($icoPath, 48, 48)

$wiz = New-Object System.Drawing.Bitmap(164, 314, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
$gw = [System.Drawing.Graphics]::FromImage($wiz)
$gw.SmoothingMode = 'AntiAlias'
$rectW = New-Object System.Drawing.Rectangle(0, 0, 164, 314)
$gradW = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rectW, [System.Drawing.Color]::FromArgb(59,91,255), [System.Drawing.Color]::FromArgb(6,182,212), 45.0)
$cb = New-Object System.Drawing.Drawing2D.ColorBlend(3)
$cb.Colors = @([System.Drawing.Color]::FromArgb(59,91,255), [System.Drawing.Color]::FromArgb(124,58,237), [System.Drawing.Color]::FromArgb(6,182,212))
$cb.Positions = @(0.0, 0.52, 1.0)
$gradW.InterpolationColors = $cb
$gw.FillRectangle($gradW, $rectW)
$gw.DrawIcon($icon, (New-Object System.Drawing.Rectangle(58, 120, 48, 48)))
$gw.Dispose(); $gradW.Dispose()
$wiz.Save((Join-Path $PSScriptRoot 'wizard.bmp'), [System.Drawing.Imaging.ImageFormat]::Bmp)
$wiz.Dispose()

$hdr = New-Object System.Drawing.Bitmap(150, 57, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
$gh = [System.Drawing.Graphics]::FromImage($hdr)
$gh.Clear([System.Drawing.Color]::White)
$gh.DrawIcon($icon, (New-Object System.Drawing.Rectangle(96, 8, 40, 40)))
$gh.Dispose()
$hdr.Save((Join-Path $PSScriptRoot 'header.bmp'), [System.Drawing.Imaging.ImageFormat]::Bmp)
$hdr.Dispose()
$icon.Dispose()

# 2. Build NSIS setup exe if makensis is installed
$nsisCmd = Get-Command $MakeNsis -ErrorAction SilentlyContinue
if (-not $nsisCmd) {
    Write-Warning "makensis.exe not found on PATH. Generated wizard.bmp and header.bmp; install NSIS to compile unlocker.nsi."
    exit 0
}

$outExe = Join-Path $distDir "Unlocker-$Version-windows-amd64-setup.exe"
& $nsisCmd.Source "/DVERSION=$Version" "/DFILE_VERSION=$Version.0" "/DBIN_DIR=$binDir" "/DSETUP_EXE=$outExe" (Join-Path $PSScriptRoot 'unlocker.nsi')
if ($LASTEXITCODE -ne 0) { throw "makensis failed with exit code $LASTEXITCODE" }
Write-Host "Built installer: $outExe"
