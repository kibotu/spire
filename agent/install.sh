#!/bin/sh
# Installs or upgrades the Spire agent. Run it as root on the device:
#
#   sudo sh install.sh --url https://spire.example.com --device raspi-01
#
# It asks for the device token, or reads it from --token-file or stdin. The
# token is never an argument, because arguments show up in the process list.
# Without --url and --device it only updates the files and keeps your settings.
#
#   --services "ssh docker"   units that must be running (default: ssh)
#   --uninstall               remove the agent, its settings and its state
set -eu

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CONF=/etc/spire-agent
LIB=/usr/local/lib/spire-agent
UNITS=/etc/systemd/system
TIMERS='spire-agent-report.timer spire-agent-updates.timer'

die() { echo "install.sh: $*" >&2; exit 1; }
usage() { sed -n '2,11s/^# \{0,1\}//p' "$0"; exit "${1:-0}"; }
# These values end up in a file the agent sources, so quotes have no place in them.
plain() { case "$2" in *[!A-Za-z0-9._:/@\ -]*) die "$1 contains characters that are not allowed: $2" ;; esac; }

URL='' DEVICE='' TOKEN_FILE='' SERVICES='ssh' UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL=${2:?}; shift 2 ;;
    --device) DEVICE=${2:?}; shift 2 ;;
    --token-file) TOKEN_FILE=${2:?}; shift 2 ;;
    --services) SERVICES=${2?}; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage ;;
    *) usage 64 >&2 ;;
  esac
done

[ "$(id -u)" = 0 ] || die 'please run this as root'
[ -d /run/systemd/system ] || die 'this machine does not run systemd'

if [ "$UNINSTALL" = 1 ]; then
  systemctl disable --now $TIMERS spire-agent-scan.timer 2>/dev/null || true
  rm -rf "$CONF" "$LIB" /var/lib/spire-agent /usr/local/bin/spire-agent \
    "$UNITS/spire-agent@.service" "$UNITS"/spire-agent-*.timer
  systemctl daemon-reload
  echo 'Removed. The device and its history are still in the portal.'
  exit 0
fi

missing=''
for tool in bash curl jq; do command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"; done
if [ -n "$missing" ]; then
  command -v apt-get >/dev/null 2>&1 || die "please install:$missing"
  apt-get update -qq && apt-get install -y -qq --no-install-recommends $missing ca-certificates
fi

install -d -m 0700 "$CONF" /var/lib/spire-agent
install -d -m 0755 "$LIB"
install -m 0755 "$SRC/bin/spire-agent" /usr/local/bin/spire-agent
install -m 0644 "$SRC/lib/redact.jq" "$SRC/lib/events.jq" "$SRC/lib/schedules.jq" "$SRC/VERSION" "$LIB/"
install -m 0644 "$SRC/systemd/spire-agent@.service" "$SRC"/systemd/*.timer "$UNITS/"

if [ -n "$URL$DEVICE" ]; then
  [ -n "$URL" ] && [ -n "$DEVICE" ] || die '--url and --device belong together'
  plain --url "$URL"; plain --device "$DEVICE"; plain --services "$SERVICES"
  case "$URL" in https://*) ;; *) echo 'Careful: without https the token travels in the clear.' >&2 ;; esac
  (umask 077; printf "SPIRE_URL='%s'\nDEVICE_ID='%s'\nSERVICES='%s'\n" "$URL" "$DEVICE" "$SERVICES" > "$CONF/agent.conf")
fi

if [ -n "$TOKEN_FILE" ]; then
  token=$(cat "$TOKEN_FILE")
elif [ -n "$URL" ] && [ -t 0 ]; then
  printf 'Device token (from the Devices page, input stays hidden): '
  trap 'stty echo' EXIT; stty -echo; read -r token || true; stty echo; echo
elif [ -n "$URL" ]; then
  read -r token || true
fi
if [ -n "${token:-}" ]; then
  (umask 077; printf '%s\n' "$token" > "$CONF/token")
fi

systemctl daemon-reload
if [ ! -s "$CONF/token" ] || [ ! -s "$CONF/agent.conf" ]; then
  echo "Installed, but not started: $CONF needs agent.conf and token first."
  exit 0
fi
command -v trivy >/dev/null 2>&1 && TIMERS="$TIMERS spire-agent-scan.timer"
systemctl enable --now $TIMERS
/usr/local/bin/spire-agent status || die 'installed, but the server did not accept the heartbeat (see above)'
command -v trivy >/dev/null 2>&1 || echo 'No Trivy here, so no vulnerability scan. Install it and run this again if you want one.'
