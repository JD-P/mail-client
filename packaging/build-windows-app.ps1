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
    cargo build --locked --release -p lizard-mail-gui --features windows-renderer --bin lizard-mail-gui --bin lizard-mail-windows-render-worker
    if ($LASTEXITCODE -ne 0) { throw 'Windows GUI build failed.' }

    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $build = Join-Path $target 'release'
    New-Item -ItemType Directory -Path $outputPath | Out-Null
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-gui.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $build 'lizard-mail-windows-render-worker.exe') -Destination $outputPath
    Copy-Item -LiteralPath (Join-Path $fontSource 'LICENSE') -Destination (Join-Path $outputPath 'DejaVu-LICENSE.txt')

    $gui = Join-Path $outputPath 'lizard-mail-gui.exe'
    $worker = Join-Path $outputPath 'lizard-mail-windows-render-worker.exe'
    $sid = & $gui --renderer-package-sid
    if ($LASTEXITCODE -ne 0 -or $sid -notmatch '^S-1-15-2-(?:\d+-){6}\d+$') {
        throw 'Could not determine the renderer AppContainer SID.'
    }
    icacls.exe $worker '/grant:r' "*$($sid):(RX)"
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant the renderer read/execute access to its executable.' }
} finally {
    $env:LIZARD_WINDOWS_FONT_DIR = $previousFonts
    $env:CC = $previousCc
    $env:CXX = $previousCxx
    Pop-Location
}
