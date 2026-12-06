$ErrorActionPreference = 'Stop'

$gui = Join-Path $PSScriptRoot 'lizard-mail-gui.exe'
$worker = Join-Path $PSScriptRoot 'lizard-mail-windows-render-worker.exe'
$sid = & $gui --renderer-package-sid
if ($LASTEXITCODE -ne 0 -or $sid -notmatch '^S-1-15-2-(?:\d+-){6}\d+$') {
    throw 'Could not determine the renderer AppContainer SID.'
}
icacls.exe $worker '/grant:r' "*$($sid):(RX)"
if ($LASTEXITCODE -ne 0) {
    throw 'Could not grant the renderer read/execute access to its executable.'
}
