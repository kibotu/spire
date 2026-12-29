#!/usr/bin/env bash
# The update report's last_run_at: the journal's last "Finished" line for the
# daily upgrade job, and nothing when there is none. Linux only.
set -uo pipefail
cd "$(dirname "$0")/.." || exit
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/lib"
cp lib/redact.jq lib/events.jq VERSION "$T/lib/"
printf "SPIRE_URL='https://spire.test'\nDEVICE_ID='box'\n" > "$T/conf/agent.conf"
echo sp_secret_token > "$T/conf/token"

# apt: fresh lists, nothing to install.
cat > "$T/bin/apt-get" <<'EOF'
#!/bin/sh
case "$1" in
  update) exit 0 ;;
  *) echo '0 upgraded, 0 newly installed, 0 to remove and 0 not upgradable' ;;
esac
EOF
# The journal: whatever the fixture put in it, like the real one.
cat > "$T/bin/journalctl" <<'EOF'
#!/usr/bin/env bash
[ -f "$T/journal" ] || exit 0
cat "$T/journal"
EOF
chmod +x "$T/bin"/*
export T PATH="$T/bin:$PATH" SPIRE_CONF_DIR="$T/conf" SPIRE_STATE_DIR="$T/state" SPIRE_LIB_DIR="$T/lib"

failures=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $3"; failures=$((failures + 1)); fi; }
reported() { bash bin/spire-agent show updates 2>/dev/null | jq -r '.last_run_at // "none"'; }
# systemd writes "Finished <unit>." only when the unit completed.
finished() { printf '{"MESSAGE":"Finished apt-daily-upgrade.service.","__REALTIME_TIMESTAMP":"%s000000"}\n' "$1"; }

# A machine whose job never ran says nothing.
check 'no journal, no answer' 'none' "$(reported)"

now=$(date +%s)
finished "$now" > "$T/journal"
check 'a clean daily run is reported' "$(date -u -d "@$now" +%Y-%m-%dT%H:%M:%SZ)" "$(reported)"

# The job started failing after that: the last success still stands.
printf '{"MESSAGE":"Failed to start apt-daily-upgrade.service.","__REALTIME_TIMESTAMP":"%s000000"}\n' "$((now + 10))" >> "$T/journal"
check 'a failing job does not move the answer back' "$(date -u -d "@$now" +%Y-%m-%dT%H:%M:%SZ)" "$(reported)"

# A later success wins.
finished "$((now + 20))" >> "$T/journal"
check 'the newest success is the answer' "$(date -u -d "@$((now + 20))" +%Y-%m-%dT%H:%M:%SZ)" "$(reported)"

exit "$failures"
