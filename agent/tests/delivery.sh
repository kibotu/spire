#!/usr/bin/env bash
# What happens to access events when things go wrong: nothing is lost, nothing
# is sent twice under a new id, and no secret reaches a command line.
# Runs the real agent against a fake journal and a fake server. Linux only.
set -uo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/lib"
cp lib/redact.jq lib/events.jq VERSION "$T/lib/"
printf "SPIRE_URL='https://spire.test'\nDEVICE_ID='box'\nSERVICES=''\nSPOOL_MAX=3\n" > "$T/conf/agent.conf"
echo sp_secret_token > "$T/conf/token"

# The journal: everything after the cursor. Moves the cursor as soon as it has read, like the real one.
cat > "$T/bin/journalctl" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do [ "$1" = --cursor-file ] && cursor=$2; shift; done
from=$(cat "$cursor" 2>/dev/null || echo 0)
tail -n +"$((from + 1))" "$T/journal"
wc -l < "$T/journal" > "$cursor"
EOF
# The server: answers what $T/code says and keeps every accepted events body.
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$T/argv"
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2 ;; --data-binary) body=${2#@} ;; http*) url=$1 ;; esac; shift
done
code=$(cat "$T/code"); echo '{}' > "$out"
[ "$code" = 000 ] && exit 6
case "$url:$code" in */events:2*) cat "$body" >> "$T/received" ;; esac
case "$url:$code" in */heartbeat:2*) cat "$body" >> "$T/heartbeats" ;; esac
printf '%s' "$code"
EOF
printf '#!/bin/sh\nexit 0\n' | tee "$T/bin/logger" > "$T/bin/systemctl"
chmod +x "$T/bin"/*
export T PATH="$T/bin:$PATH" SPIRE_CONF_DIR="$T/conf" SPIRE_STATE_DIR="$T/state" SPIRE_LIB_DIR="$T/lib"

failures=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $3"; failures=$((failures + 1)); fi; }
login() { printf '{"MESSAGE":"Accepted publickey for alice from 198.51.100.7 port %s ssh2","SYSLOG_IDENTIFIER":"sshd","_UID":"0","__SEQNUM":"%s","__REALTIME_TIMESTAMP":"1766400000000000"}\n' "$1" "$1" >> "$T/journal"; }
run() { echo "$1" > "$T/code"; bash bin/spire-agent report 2>/dev/null; }
received() { jq -s "[.[].events[] | select(.event_type == \"$1\")] | length" "$T/received"; }
spooled() { find "$T/state/spool" -name '*.json' | wc -l; }
: > "$T/journal"; : > "$T/received"

# systemd shows a failed unit for anything but 0, so a quiet minute must be a success.
run 202; check 'a healthy run with nothing to report succeeds' 0 "$?"
check 'the heartbeat carries the board model' string "$(tail -n 1 "$T/heartbeats" | jq -r '.host.model | type')"
run 000; check 'an unreachable server does not' 1 "$?"

login 1; run 202
check 'a login arrives' 1 "$(received ssh.login_success)"

login 2; run 000; login 3; run 503
check 'an outage keeps the events' 2 "$(spooled)"
run 202
check 'and they arrive afterwards' 3 "$(received ssh.login_success)"
check 'the spool is empty again' 0 "$(spooled)"

login 4; mv "$T/lib/events.jq" "$T/lib/hidden"; run 202
mv "$T/lib/hidden" "$T/lib/events.jq"; run 202
check 'a failed transform does not skip the journal' 4 "$(received ssh.login_success)"

login 5; run 422; run 202
check 'a rejected batch leaves a visible gap' 1 "$(received agent.gap)"

for i in 6 7 8 9 10; do login "$i"; run 000; done; run 202
check 'a full spool drops the oldest and keeps the newest' 10 \
  "$(jq -s '[.[].events[].payload.src_port // empty] | max' "$T/received")"
check 'and that leaves a gap, too' true "$([ "$(received agent.gap)" -ge 2 ] && echo true)"

check 'every event id is unique' true "$(jq -s '[.[].events[].event_id] | length == (unique | length)' "$T/received")"
check 'the token never reaches a command line' 0 "$(grep -c sp_secret_token "$T/argv")"
exit "$failures"
