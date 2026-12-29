param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [Parameter(Mandatory = $true)][string]$DejaVuDirectory
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
$fontSource = (Resolve-Path -LiteralPath $DejaVuDirectory).Path
if (Test-Path -LiteralPath $outputPath) {
    throw 'Choose a new output directory.'
}
$previousFonts = $env:LIZARD_WINDOWS_FONT_DIR
$previousCc = $env:CC
$previousCxx = $env:CXX
$env:LIZARD_WINDOWS_FONT_DIR = Join-Path $fontSource 'ttf'
if (-not $env:CC) { $env:CC = 'clang-cl' }
if (-not $env:CXX) { $env:CXX = 'clang-cl' }

Push-Location $repo
try {
    cargo build --locked --release -p lizard-mail-gui -p lizard-mail-backend --features lizard-mail-gui/windows-renderer --bin lizard-mail-gui --bin lizard-mail-windows-render-worker --bin lizard-mail-sync-worker --bin lizard-mail-caldav-worker
    if ($LASTEXITCODE -ne 0) { throw 'Windows GUI build failed.' }

    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $build = Join-Path $target 'release'
    New-Item -ItemType Directory -Path $outputPath | Out-Null
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-gui.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-windows-render-worker.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-sync-worker.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-caldav-worker.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $fontSource 'LICENSE') -Destination (Join-Path $outputPath 'DejaVu-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $repo 'crates/mail-gui/assets/NotoSans-OFL.txt') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $repo 'crates/mail-gui/assets/AtkinsonHyperlegibleMono-OFL.txt') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $repo 'vendor/ruzstd/LICENSE') -Destination (Join-Path $outputPath 'ruzstd-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'initialize-windows-renderer.ps1') -Destination $outputPath
    & (Join-Path $outputPath 'initialize-windows-renderer.ps1')
} finally {
    $env:LIZARD_WINDOWS_FONT_DIR = $previousFonts
    $env:CC = $previousCc
    $env:CXX = $previousCxx
    Pop-Location
}
