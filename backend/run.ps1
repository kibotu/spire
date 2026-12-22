# Local mirror of production: Apache + PHP 8.5 + MariaDB on http://localhost:18081.
#   .\run.ps1          start (or refresh), migrated
#   .\run.ps1 down     stop
param([string]$Command)

Set-Location $PSScriptRoot

if ($Command -eq 'down') { docker compose down; exit 0 }

# No composer on the laptop: a throwaway container builds vendor/ (the same recipe deploy.ps1 uses).
if (-not (Test-Path vendor)) {
    Write-Host '  installing dependencies (composer container)...'
    docker run --rm -v "$($PWD.Path):/app" -w /app composer:2 install --no-interaction | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host '  composer install failed' -ForegroundColor Red; exit 1 }
}
docker compose up -d --build --wait --quiet-pull | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host '  docker compose up failed' -ForegroundColor Red; exit 1 }
docker compose exec -T web php bin/migrate.php
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host ''
Write-Host '  Portal   http://localhost:18081/  (sign-in: production.admin_email + admin_password_hash;'
Write-Host '         locally /dev-login.php signs in without one)'
Write-Host '  API      http://localhost:18081/api/v1/health'
Write-Host '  Devices  provision with POST /api/v1/admin/devices (service key), then report with X-Device-Token'