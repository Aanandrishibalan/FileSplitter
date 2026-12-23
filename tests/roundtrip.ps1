# Splits and joins random files with the built exe and compares hashes.
$ErrorActionPreference = 'Stop'
$exe = Resolve-Path "$PSScriptRoot\..\dist\FileSplitter.exe"
$work = Join-Path $env:TEMP ([guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null

function Run($arguments) {
    (Start-Process $exe -ArgumentList $arguments -Wait -PassThru).ExitCode
}

foreach ($size in 0, 17, 5000003) {
    $file = "$work\f$size.bin"
    $bytes = New-Object byte[] $size
    (New-Object Random 1).NextBytes($bytes)
    [IO.File]::WriteAllBytes($file, $bytes)
    $n = if ($size -lt 4) { 1 } else { 4 }
    if ((Run "split `"$file`" `"$work\p$size`" $n secret") -ne 0) { throw "split failed: $size" }
    $part = "$work\p$size\f$size.part0001.fsp"
    if ((Run "join `"$part`" `"$work\bad$size`" wrong") -eq 0) { throw "wrong password accepted: $size" }
    if ((Run "join `"$part`" `"$work\o$size`" secret") -ne 0) { throw "join failed: $size" }
    if ((Get-FileHash $file).Hash -ne (Get-FileHash "$work\o$size\f$size.bin").Hash) { throw "mismatch: $size" }
    Write-Host "PASS $size bytes"
}
Remove-Item -Recurse -Force $work
