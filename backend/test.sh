#!/usr/bin/env bash
# PHPUnit inside the container production is mirrored by, then a smoke test through Apache + .htaccess.
set -euo pipefail
cd "$(dirname "$0")"

./run.sh >/dev/null
docker compose exec -T web vendor/bin/phpunit "$@"

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
check() { [[ "$1" == "$2" ]] && echo "  ok   $3" || { echo "  FAIL $3 (got $1, want $2)"; exit 1; }; }
echo "smoke (http://localhost:18081)"
check "$(code -X POST localhost:18081/api/v1/heartbeat)" 401 "heartbeat without a device token"
check "$(code localhost:18081/secrets.yml)" 403 "secrets.yml is denied"
check "$(code localhost:18081/)" 302 "portal gated when signed out"
check "$(code localhost:18081/login.php)" 200 "login page answers"
check "$(curl -s localhost:18081/login.php | grep -c 'app.js')" 0 "the login page loads no portal JS"
check "$(curl -s 'localhost:18081/login.php?next=/updates.php' | grep -c 'name="next"')" 1 "the login form keeps where you were going"
check "$(curl -s 'localhost:18081/login.php?error=disabled' | grep -c 'Password-less sign-in is off')" 1 "a disabled dev-login says so"

API_KEY=$(docker compose exec -T web php bin/secret.php production.api_key)
SERVICE_KEY=$(docker compose exec -T web php bin/secret.php production.service_key)
check "$(code localhost:18081/api/v1/health)" 401 "health refuses anonymous callers"
check "$(code -H "X-API-Key: $API_KEY" localhost:18081/api/v1/health)" 200 "health answers with the api key"
check "$(code -X POST -H "X-API-Key: $API_KEY" localhost:18081/api/v1/admin/devices)" 403 "the read-only api key cannot provision devices"
JAR=$(mktemp); trap 'rm -f "$JAR"' EXIT
# The local mirror signs in without a password (dev-login refuses in production).
curl -s -o /dev/null -c "$JAR" localhost:18081/dev-login.php
check "$(code -b "$JAR" localhost:18081/)" 200 "portal after dev sign-in"
check "$(curl -s -b "$JAR" localhost:18081/ | grep -c 'Spire v')" 1 "the footer carries the version"
check "$(curl -s -b "$JAR" localhost:18081/ | grep -c 'app.js')" 1 "signed-in pages load the portal JS"
for page in activity updates schedules devices; do check "$(code -b "$JAR" localhost:18081/$page.php)" 200 "the $page page answers"; done
check "$(code -b "$JAR" localhost:18081/assets/d3.min.js)" 200 "the vendored d3 is served"
check "$(curl -s localhost:18081/assets/d3.min.js | grep -c 'v7.9.2')" 1 "the vendored d3 carries its pinned version"
check "$(code -b "$JAR" -X POST -H 'Content-Type: application/json' -d '{"name":"smoke"}' localhost:18081/api/v1/admin/devices)" 403 "session write without CSRF refused"
CSRF=$(awk '$6=="spire_csrf"{print $7}' "$JAR")
check "$(code -b "$JAR" -X POST -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' -d '{"name":"smoke"}' localhost:18081/api/v1/admin/devices)" 201 "session write with CSRF accepted"
check "$(code -b "$JAR" -X POST -H "X-CSRF-Token: $CSRF" localhost:18081/api/v1/admin/migrate)" 403 "a session cannot migrate (service key only)"

# A full device round trip: provision with the service key, report, then revoke.

# Leave no smoke devices behind.
purge() { curl -s -o /dev/null -X DELETE -H "X-API-Key: $SERVICE_KEY" "localhost:18081/api/v1/admin/devices/$1"; curl -s -o /dev/null -X DELETE -H "X-API-Key: $SERVICE_KEY" "localhost:18081/api/v1/admin/devices/$1/purge"; }
PROV=$(curl -s -X POST -H "X-API-Key: $SERVICE_KEY" -H 'Content-Type: application/json' -d '{"name":"smoke-pi"}' localhost:18081/api/v1/admin/devices)
field() { grep -oE "\"$1\":\"[^\"]*\"" <<< "$PROV" | cut -d'"' -f4; }
DEV_KEY=$(field device_key) DEV_TOKEN=$(field token)
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
HB="{\"schema_version\":1,\"device_id\":\"$DEV_KEY\",\"observed_at\":\"$TS\",\"host\":{\"model\":\"Raspberry Pi 4 Model B Rev 1.4\"}}"
check "$(code -X POST -H "X-Device-Token: $DEV_TOKEN" -H 'Content-Type: application/json' -d "$HB" localhost:18081/api/v1/heartbeat)" 200 "device reports with its token"
SCHED="{\"schema_version\":1,\"device_id\":\"$DEV_KEY\",\"observed_at\":\"$TS\",\"timezone\":\"Etc/UTC\",\"schedules\":[{\"key\":\"cron:/smoke:1\",\"kind\":\"cron\",\"source\":\"/etc/cron.d/smoke\",\"schedule\":\"0 3 * * *\",\"command\":\"/bin/true\",\"run_as\":\"root\"}]}"
check "$(code -X POST -H "X-Device-Token: $DEV_TOKEN" -H 'Content-Type: application/json' -d "$SCHED" localhost:18081/api/v1/schedules)" 200 "the device reports its schedules"
SCHEDPAGE=$(curl -s -b "$JAR" localhost:18081/schedules.php)
check "$(grep -c 'data-sortable' <<< "$SCHEDPAGE")" 1 "the schedules table can be sorted by column"
check "$(grep -c 'data-filters' <<< "$SCHEDPAGE")" 1 "the schedules page has a filter bar"
SCAN="{\"schema_version\":1,\"device_id\":\"$DEV_KEY\",\"observed_at\":\"$TS\",\"scan_id\":\"smoke\",\"status\":\"ok\",\"scanner_version\":\"0.69.0\",\"db_version\":\"2026-12-29\",\"findings\":[]}"
check "$(code -X POST -H "X-Device-Token: $DEV_TOKEN" -H 'Content-Type: application/json' -d "$SCAN" localhost:18081/api/v1/trivy)" 200 "the device reports its scan"
DEVPAGE=$(curl -s -b "$JAR" "localhost:18081/device.php?d=$DEV_KEY")
check "$(grep -c 'Raspberry Pi 4 Model B Rev 1.4' <<< "$DEVPAGE")" 1 "the device page shows the board model"
check "$(grep -c 'Trivy 0.69.0 (database 2026-12-29)' <<< "$DEVPAGE")" 1 "the device page shows the scanner version"
check "$(code -X POST -H "X-Device-Token: wrong" -H 'Content-Type: application/json' -d '{"schema_version":1}' localhost:18081/api/v1/heartbeat)" 401 "a wrong token is refused"
check "$(code -X POST -H "X-API-Key: $SERVICE_KEY" localhost:18081/api/v1/admin/migrate)" 200 "service key migrates"
check "$(code -X POST -H "X-Device-Token: $DEV_TOKEN" localhost:18081/api/v1/admin/migrate)" 401 "a device token cannot migrate"
curl -s -o /dev/null -X DELETE -H "X-API-Key: $SERVICE_KEY" "localhost:18081/api/v1/admin/devices/$DEV_KEY"
check "$(code -X POST -H "X-Device-Token: $DEV_TOKEN" -H 'Content-Type: application/json' -d "{\"schema_version\":1,\"device_id\":\"$DEV_KEY\",\"observed_at\":\"$TS\"}" localhost:18081/api/v1/heartbeat)" 401 "a revoked device stops reporting"

# A removed device keeps its page: evidence stays after the device leaves.
check "$(code -b "$JAR" "localhost:18081/device.php?d=$DEV_KEY")" 200 "a removed device keeps its page"
check "$(code -b "$JAR" "localhost:18081/device.php?d=nope")" 404 "an unknown device is a 404"

# Sign out: POST + CSRF; the session dies server-side, not just in the browser.
check "$(code -b "$JAR" localhost:18081/logout.php)" 405 "logout requires POST"
check "$(code -b "$JAR" -X POST localhost:18081/logout.php)" 403 "logout without CSRF refused"
curl -s -o /dev/null -b "$JAR" -c "$JAR" -X POST -d "csrf=$CSRF" localhost:18081/logout.php
check "$(code -b "$JAR" localhost:18081/)" 302 "the signed-out session is dead server-side"
for key in $(curl -s -H "X-API-Key: $SERVICE_KEY" localhost:18081/api/v1/admin/devices | grep -oE '"device_key":"smoke(-pi)?-[0-9a-f]{4}"' | cut -d'"' -f4); do purge "$key"; done
echo "  ok   smoke complete"
