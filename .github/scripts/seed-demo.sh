#!/usr/bin/env bash
# Demo data for the public demo page (.github/workflows/demo.yml): three devices
# shaped like a real fleet — one healthy, one carrying the full story (open
# findings, a brute force, a failing service), one registered but never seen.
# Every value here is throwaway. Runs against the local mirror.
set -euo pipefail
cd "$(dirname "$0")/../../backend"

API=http://localhost:18081/api/v1
SERVICE_KEY=$(docker compose exec -T web php bin/secret.php production.service_key)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ago() { date -u -d "-$1 seconds" +%Y-%m-%dT%H:%M:%SZ; }

provision() { # name, role -> the one-time credential JSON
  curl -sf -X POST -H "X-API-Key: $SERVICE_KEY" -H 'Content-Type: application/json' \
    -d "{\"name\":\"$1\",\"role\":\"$2\"}" "$API/admin/devices"
}
report() { # device token, endpoint, JSON body
  curl -sf -X POST -H "X-Device-Token: $1" -H 'Content-Type: application/json' -d "$3" "$API/$2" >/dev/null
}

# --- Hermes Pi: healthy, scan clean ------------------------------------------------
H=$(provision 'Hermes Pi' 'ai-control')
HK=$(echo "$H" | jq -r .device_key); HT=$(echo "$H" | jq -r .token)
report "$HT" heartbeat "{\"schema_version\":1,\"device_id\":\"$HK\",\"observed_at\":\"$NOW\"}"
report "$HT" service-checks "{\"schema_version\":1,\"device_id\":\"$HK\",\"observed_at\":\"$NOW\",\"checks\":[{\"service\":\"sshd\",\"status\":\"ok\",\"latency_ms\":11},{\"service\":\"pihole-FTL\",\"status\":\"ok\",\"latency_ms\":4},{\"service\":\"docker\",\"status\":\"ok\",\"latency_ms\":28}]}"
report "$HT" trivy "{\"schema_version\":1,\"device_id\":\"$HK\",\"scan_id\":\"demo-hermes-0001\",\"observed_at\":\"$NOW\",\"target\":\"filesystem\",\"status\":\"ok\",\"scanner_version\":\"0.68.0\",\"db_version\":\"2026-12-22\",\"findings\":[]}"

# --- Navi A680: the full story -------------------------------------------------------
N=$(provision 'Navi A680' 'router')
NK=$(echo "$N" | jq -r .device_key); NT=$(echo "$N" | jq -r .token)
report "$NT" heartbeat "{\"schema_version\":1,\"device_id\":\"$NK\",\"observed_at\":\"$NOW\"}"
# Two docker failures, separate batches a minute apart: the shape the evaluator
# answers with an alert (verified against the mirror, not assumed).
report "$NT" service-checks "{\"schema_version\":1,\"device_id\":\"$NK\",\"observed_at\":\"$(ago 120)\",\"checks\":[{\"service\":\"docker\",\"status\":\"error\"}]}"
report "$NT" service-checks "{\"schema_version\":1,\"device_id\":\"$NK\",\"observed_at\":\"$(ago 60)\",\"checks\":[{\"service\":\"sshd\",\"status\":\"ok\",\"latency_ms\":9},{\"service\":\"pihole-FTL\",\"status\":\"ok\",\"latency_ms\":4},{\"service\":\"docker\",\"status\":\"error\"}]}"
# Findings: a fixable CRITICAL (its alert names the upgrade), a HIGH with no fix
# (no alert — without a fix it is not yet an action item), and a MEDIUM the second
# scan resolves (the digest's resolved count).
report "$NT" trivy "{\"schema_version\":1,\"device_id\":\"$NK\",\"scan_id\":\"demo-navi-0001\",\"observed_at\":\"$(ago 300)\",\"target\":\"filesystem\",\"status\":\"ok\",\"scanner_version\":\"0.68.0\",\"db_version\":\"2026-12-22\",\"findings\":[{\"vulnerability_id\":\"CVE-2026-10001\",\"package\":\"openssl\",\"installed_version\":\"3.0.0\",\"fixed_version\":\"3.0.2\",\"severity\":\"CRITICAL\",\"cvss\":9.1},{\"vulnerability_id\":\"CVE-2026-10002\",\"package\":\"curl\",\"installed_version\":\"8.0.0\",\"severity\":\"HIGH\"},{\"vulnerability_id\":\"CVE-2026-10003\",\"package\":\"libxml2\",\"installed_version\":\"2.9.10\",\"fixed_version\":\"2.10.4\",\"severity\":\"MEDIUM\"}]}"
report "$NT" trivy "{\"schema_version\":1,\"device_id\":\"$NK\",\"scan_id\":\"demo-navi-0002\",\"observed_at\":\"$(ago 60)\",\"target\":\"filesystem\",\"status\":\"ok\",\"scanner_version\":\"0.68.0\",\"db_version\":\"2026-12-22\",\"findings\":[{\"vulnerability_id\":\"CVE-2026-10001\",\"package\":\"openssl\",\"installed_version\":\"3.0.0\",\"fixed_version\":\"3.0.2\",\"severity\":\"CRITICAL\",\"cvss\":9.1},{\"vulnerability_id\":\"CVE-2026-10002\",\"package\":\"curl\",\"installed_version\":\"8.0.0\",\"severity\":\"HIGH\"}]}"
# The access story: five failed logins from one address, then the one that got in —
# a brute force that succeeded — plus the sudo and session rows around it.
FAILS=""
for i in 1 2 3 4 5; do
  FAILS="$FAILS,{\"event_id\":\"demo-navi-fail-$i\",\"event_type\":\"ssh.login_failed\",\"severity\":\"warning\",\"source\":\"journald\",\"observed_at\":\"$(ago $((400 - i * 10)))\",\"payload\":{\"user\":\"admin\",\"src_ip\":\"203.0.113.9\",\"message\":\"Failed password for admin from 203.0.113.9\"}}"
done
FAILS=${FAILS#,}
report "$NT" events "{\"schema_version\":1,\"device_id\":\"$NK\",\"observed_at\":\"$NOW\",\"events\":[$FAILS,{\"event_id\":\"demo-navi-ok-1\",\"event_type\":\"ssh.login_success\",\"severity\":\"info\",\"source\":\"journald\",\"observed_at\":\"$(ago 240)\",\"payload\":{\"user\":\"admin\",\"src_ip\":\"203.0.113.9\",\"message\":\"Accepted password for admin from 203.0.113.9\"}},{\"event_id\":\"demo-navi-sudo-1\",\"event_type\":\"sudo.command\",\"severity\":\"info\",\"source\":\"journald\",\"observed_at\":\"$(ago 200)\",\"payload\":{\"user\":\"kibotu\",\"command\":\"/usr/local/bin/homelab-heartbeat.sh\",\"message\":\"kibotu : TTY=unknown ; PWD=/ ; COMMAND=/usr/local/bin/homelab-heartbeat.sh\"}},{\"event_id\":\"demo-navi-sess-1\",\"event_type\":\"session.opened\",\"severity\":\"info\",\"source\":\"journald\",\"observed_at\":\"$(ago 190)\",\"payload\":{\"user\":\"kibotu\",\"message\":\"New session 42 of user kibotu.\"}},{\"event_id\":\"demo-navi-sess-2\",\"event_type\":\"session.closed\",\"severity\":\"info\",\"source\":\"journald\",\"observed_at\":\"$(ago 100)\",\"payload\":{\"user\":\"kibotu\",\"message\":\"Session 42 closed for user kibotu.\"}}]}"

# --- MagicMirror: registered, never seen ---------------------------------------------
provision 'MagicMirror' 'mirror' >/dev/null
# Never reports: no false alarm, a "never seen" row in the overview.

# --- The evaluator turns the data into action items -------------------------------------
docker compose exec -T web php bin/evaluate-alerts.php
# The demo device the snapshot captures:
if [[ -n "${GITHUB_ENV:-}" ]]; then
  echo "DEMO_KEY=$NK" >> "$GITHUB_ENV"
fi
echo "demo device: $NK" >&2
