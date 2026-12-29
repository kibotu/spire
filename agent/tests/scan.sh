#!/usr/bin/env bash
# The scan report: when it is clipped to what the server accepts, the findings
# with a fix go first, and a clipped scan says partial so nothing left out looks
# resolved. Linux only.
set -uo pipefail
cd "$(dirname "$0")/.." || exit
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/lib"
cp lib/redact.jq lib/events.jq VERSION "$T/lib/"
# A small limit, so a test report can be small.
printf "SPIRE_URL='https://spire.test'\nDEVICE_ID='box'\nFINDINGS_MAX=3\n" > "$T/conf/agent.conf"
echo sp_secret_token > "$T/conf/token"

# trivy: the fixture as its report, or a failure when the test says so.
cat > "$T/bin/trivy" <<'EOF'
#!/bin/sh
case "$1" in
  --version) printf 'Version: 0.99.0\n  UpdatedAt: 2026-12-29T00:00:00Z\n' ;;
  rootfs)
    out=''
    while [ $# -gt 0 ]; do case "$1" in --output) out=$2 ;; esac; shift; done
    [ -e "$T/trivy-fail" ] && exit 1
    cp "$T/report.json" "$out"
    ;;
esac
EOF
# The server: answers what $T/code says and keeps every accepted trivy body.
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2 ;; --data-binary) body=${2#@} ;; http*) url=$1 ;; esac; shift
done
code=$(cat "$T/code"); echo '{}' > "$out"
[ "$code" = 000 ] && exit 6
case "$url:$code" in */trivy:2*) cat "$body" >> "$T/received" ;; esac
printf '%s' "$code"
EOF
chmod +x "$T/bin"/*
export T PATH="$T/bin:$PATH" SPIRE_CONF_DIR="$T/conf" SPIRE_STATE_DIR="$T/state" SPIRE_LIB_DIR="$T/lib"
echo 202 > "$T/code"; : > "$T/received"

failures=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $3"; failures=$((failures + 1)); fi; }
# One finding per entry, "SEVERITY:1" when a fix exists, in the order given.
fixture() { jq -n --argjson sevs "$1" '{Results: [{Vulnerabilities: [range(0; $sevs | length) as $i
    | ($sevs[$i] | split(":")) as $p | {VulnerabilityID: ("CVE-2026-" + ($i | tostring)), PkgName: ("pkg" + ($i | tostring)),
       InstalledVersion: "1.0", FixedVersion: (if $p[1] == "1" then "2.0" else "" end),
       Severity: $p[0], PrimaryURL: "https://example.com"}]}]}' > "$T/report.json"; }
last() { tail -n 1 "$T/received"; }

fixture '["HIGH:1", "LOW:0"]'
bash bin/spire-agent scan >/dev/null 2>&1; check 'a scan that fits is ok' 0 "$?"
check 'and carries every finding' 'ok:2' "$(last | jq -r '"\(.status):\(.findings | length)"')"

# The limit is 3: three severe findings without a fix, two with one. The
# fixable ones must survive the clip, however severe the fix-less ones are.
fixture '["CRITICAL:0", "HIGH:0", "MEDIUM:0", "LOW:1", "UNKNOWN:1"]'
bash bin/spire-agent scan >/dev/null 2>&1; check 'a clipped scan still finishes' 0 "$?"
check 'and says partial' 'partial' "$(last | jq -r .status)"
check 'the limit is kept' 3 "$(last | jq '.findings | length')"
check 'what can be acted on goes first' 'LOW,UNKNOWN,CRITICAL' "$(last | jq -r '[.findings[].severity] | join(",")')"
check 'and no fixable finding was left out' 2 "$(last | jq '[.findings[] | select(.fixed_version != "")] | length')"

# More fixable findings than the limit: the most severe of them stay.
fixture '["CRITICAL:1", "HIGH:1", "MEDIUM:1", "LOW:1"]'
bash bin/spire-agent scan >/dev/null 2>&1; check 'more fixable than the limit still finishes' 0 "$?"
check 'and keeps the most severe fixable' 'CRITICAL,HIGH,MEDIUM' "$(last | jq -r '[.findings[].severity] | join(",")')"

# Advisories name source packages: one kernel CVE on every binary built from it
# counts once, under the source name. A package without a source name keeps its own.
cat > "$T/report.json" <<'EOF'
{ "Results": [ {
    "Packages": [ {"Name": "attic-image-6.6", "SrcName": "attic-kernel"},
                  {"Name": "attic-headers-6.6", "SrcName": "attic-kernel"} ],
    "Vulnerabilities": [
      {"VulnerabilityID": "CVE-2026-9001", "PkgName": "attic-image-6.6", "InstalledVersion": "6.6",
       "FixedVersion": "6.7", "Severity": "HIGH", "PrimaryURL": "https://example.com"},
      {"VulnerabilityID": "CVE-2026-9001", "PkgName": "attic-headers-6.6", "InstalledVersion": "6.6",
       "FixedVersion": "6.7", "Severity": "HIGH", "PrimaryURL": "https://example.com"},
      {"VulnerabilityID": "CVE-2026-9002", "PkgName": "openssl", "InstalledVersion": "3.0",
       "FixedVersion": "3.1", "Severity": "CRITICAL", "PrimaryURL": "https://example.com"} ] } ] }
EOF
bash bin/spire-agent scan >/dev/null 2>&1; check 'a source-package report still finishes' 0 "$?"
check 'one finding per source package and CVE' 2 "$(last | jq '.findings | length')"
check 'binaries built from one source count once' 'attic-kernel,openssl' "$(last | jq -r '[.findings[].package] | sort | join(",")')"

touch "$T/trivy-fail"
bash bin/spire-agent scan >/dev/null 2>&1; check 'a failed scan fails the unit' 1 "$?"
check 'and reports error' 'error' "$(last | jq -r .status)"
rm "$T/trivy-fail"

exit "$failures"