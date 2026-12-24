#!/usr/bin/env bash
# Local mirror of production: Apache + PHP 8.5 + MariaDB, migrated and ready.
#   ./run.sh         start (or refresh) on http://localhost:18081
#   ./run.sh down    stop
set -euo pipefail
cd "$(dirname "$0")"

if [[ "${1:-}" == "down" ]]; then docker compose down; exit 0; fi

# Docker is all this needs: PHP and Composer run in a throwaway container.
setup() { docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/app" -w /app composer:2 "$@"; }
[[ -f secrets.yml ]] || setup php bin/new-secrets.php
[[ -d vendor ]] || setup composer install --no-interaction --quiet
docker compose up -d --build --wait --quiet-pull
docker compose exec -T web php bin/migrate.php

echo
echo "  Portal   http://localhost:18081/   (sign-in: production.admin_email + admin_password_hash in secrets.yml;"
echo "         locally /dev-login.php signs in without one)"
echo "  API      http://localhost:18081/api/v1/health"
echo "  Devices  add one on http://localhost:18081/devices.php, or fill in a demo: docker compose exec web php bin/seed-demo.php"
