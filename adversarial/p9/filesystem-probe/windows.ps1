$ErrorActionPreference = 'Stop'

$root = Join-Path $env:RUNNER_TEMP 'lizard-attachment-filesystem-probe'
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $root | Out-Null

Write-Output 'Windows filesystem materialization'
$names = @(
    'program.exe.',
    'program.exe ',
    'program.exe::$DATA',
    'document.txt:payload.exe',
    'CON.txt',
    'NUL.exe',
    'Admin.txt',
    'admin.txt',
    "caf$([char]0x00e9).txt",
    "cafe$([char]0x0301).txt"
)
foreach ($name in $names) {
    $path = Join-Path $root $name
    try {
        [System.IO.File]::WriteAllText($path, "probe:$name")
        Write-Output "CREATE ok logical=<$name> exists=$([System.IO.File]::Exists($path))"
    } catch {
        Write-Output "CREATE error logical=<$name> type=$($_.Exception.GetType().Name) message=$($_.Exception.Message)"
    }
}
Get-ChildItem -LiteralPath $root -Force | ForEach-Object {
    Write-Output "ENTRY name=<$($_.Name)> length=$($_.Length)"
}
cmd /c "dir /r /a `"$root`""

Write-Output 'Windows launch classification'
Write-Output "PATHEXT=$env:PATHEXT"
$extensions = @(
    '.exe', '.com', '.scr', '.msi', '.msp', '.bat', '.cmd', '.ps1', '.vbs',
    '.vbe', '.js', '.jse', '.wsf', '.wsh', '.lnk', '.url', '.hta', '.chm',
    '.cpl', '.msc', '.reg', '.inf', '.pif', '.scf', '.application', '.appref-ms',
    '.xbap', '.settingscontent-ms', '.gadget', '.jnlp', '.ws', '.wsc', '.shb',
    '.shs', '.job', '.mst', '.xnk', '.jar', '.xll', '.iqy', '.slk', '.zip',
    '.pdf', '.txt'
)
foreach ($extension in $extensions) {
    $assoc = cmd /d /c "assoc $extension" 2>$null
    if ($LASTEXITCODE -ne 0) { $assoc = '<none>' }
    Write-Output "ASSOC extension=$extension value=$assoc"
}

Write-Output 'Windows Mark-of-the-Web control'
$motw = Join-Path $root 'download.zip'
[System.IO.File]::WriteAllBytes($motw, [byte[]](0x50,0x4b,0x05,0x06,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))
Write-Output "MOTW before=$([System.IO.File]::Exists($motw + ':Zone.Identifier'))"
[System.IO.File]::WriteAllText($motw + ':Zone.Identifier', "[ZoneTransfer]`r`nZoneId=3`r`n")
Write-Output "MOTW after=$([System.IO.File]::Exists($motw + ':Zone.Identifier')) value=<$([System.IO.File]::ReadAllText($motw + ':Zone.Identifier').Trim())>"


