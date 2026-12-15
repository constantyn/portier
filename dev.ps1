# Starts the fake hub and Portier locally. Ctrl+C stops both.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')

New-Item -ItemType Directory -Force bin, dev/secrets, dev/fakehub | Out-Null
if (-not (Test-Path dev/secrets/hue-fake)) {
    [guid]::NewGuid().ToString('N') | Set-Content -NoNewline dev/secrets/hue-fake
}
go build -o bin/fakehub.exe ./dev/fakehub
go build -o bin/portier.exe ./internal/app

$hub = Start-Process bin/fakehub.exe -NoNewWindow -PassThru
try {
    # Wait for the fake hub to write its pin before Portier reads it.
    foreach ($i in 1..50) { if (Test-Path dev/fakehub/pin.txt) { break }; Start-Sleep -Milliseconds 100 }
    Write-Host ""
    Write-Host "UI:    http://127.0.0.1:8444/"
    Write-Host "Try:   curl.exe -H 'X-Dev-Caller: tag:fly' http://127.0.0.1:8443/d/hue-fake/clip/v2/resource/light"
    Write-Host ""
    & bin/portier.exe -config dev/config.yaml
} finally {
    if (-not $hub.HasExited) { Stop-Process -Id $hub.Id }
}
