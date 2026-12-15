# Starts the fake hub and Portier locally. Ctrl+C stops both.
#   ./dev.ps1            run natively (fake hub + Portier)
#   ./dev.ps1 -Docker    also start the tag:fly Tailscale sidecar (needs dev/secrets/ts-authkey)
#   ./dev.ps1 -Test      run vet + tests on Linux in Docker, then exit
#   ./dev.ps1 -Arm64     cross-build the Pi binary into bin/linux-arm64 via Docker, then exit
param([switch]$Docker, [switch]$Test, [switch]$Arm64)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')

$dockerfile = 'dev/docker/Dockerfile'
if ($Test) {
    docker build --target test -f $dockerfile .
    exit $LASTEXITCODE
}
if ($Arm64) {
    docker build --target artifact --platform linux/arm64 -o bin/linux-arm64 -f $dockerfile .
    if ($LASTEXITCODE -eq 0) { Write-Host "Built bin/linux-arm64/portier" }
    exit $LASTEXITCODE
}

New-Item -ItemType Directory -Force bin, dev/secrets, dev/fakehub | Out-Null
if ($Docker) {
    if (-not (Test-Path dev/secrets/ts-authkey)) { throw 'dev/secrets/ts-authkey is missing: create a tagged (tag:fly) reusable auth key in the Tailscale admin console' }
    $env:TS_AUTHKEY = (Get-Content dev/secrets/ts-authkey -Raw).Trim()
    docker compose -f dev/docker/compose.yaml up -d
    if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed' }
    Write-Host "Sidecar running. Stop it with: docker compose -f dev/docker/compose.yaml down"
}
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
