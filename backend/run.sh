#!/usr/bin/env bash
# Local mirror of production: Apache + PHP 8.5 + MariaDB, migrated and ready.
#   ./run.sh         start (or refresh) on http://localhost:18081
#   ./run.sh down    stop
set -euo pipefail
cd "$(dirname "$0")"

if [[ "${1:-}" == "down" ]]; then docker compose down; exit 0; fi

[[ -d vendor ]] || composer install --no-interaction --quiet
docker compose up -d --build --wait --quiet-pull
docker compose exec -T web php bin/migrate.php

echo
echo "  Portal   http://localhost:18081/   (sign-in: production.admin_email + admin_password_hash in secrets.yml;"
echo "         locally /dev-login.php signs in without one)"
echo "  API      http://localhost:18081/api/v1/health"
echo "  Devices  provision with POST /api/v1/admin/devices (service key), then report with X-Device-Token"