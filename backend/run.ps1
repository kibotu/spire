# Local mirror of production: Apache + PHP 8.5 + MariaDB on http://localhost:18081.
#   .\run.ps1          start (or refresh), migrated
#   .\run.ps1 down     stop
param([string]$Command)

Set-Location $PSScriptRoot

if ($Command -eq 'down') { docker compose down; exit 0 }

# Docker is all this needs: PHP and Composer run in a throwaway container.
if (-not (Test-Path secrets.yml)) {
    docker run --rm -v "$($PWD.Path):/app" -w /app composer:2 php bin/new-secrets.php
    if ($LASTEXITCODE -ne 0) { exit 1 }
}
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
Write-Host '  Devices  add one on http://localhost:18081/devices.php, or fill in a demo: docker compose exec web php bin/seed-demo.php'
