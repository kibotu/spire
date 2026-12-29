#!/usr/bin/env bash
# Journal lines in, expected events out. Needs only bash and jq.
# The lines were captured on a real Debian 13 machine (tests/lab), with the
# journald fields that prove who wrote them. Names and addresses are made up.
set -euo pipefail
cd "$(dirname "$0")"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

USERS='{"0":"root","1000":"alice","1001":"mallory","1002":"ansible"}'
SSHD='"SYSLOG_IDENTIFIER":"sshd-session","_UID":"0","_EXE":"/usr/lib/openssh/sshd-session"'
SYSTEMD='"SYSLOG_IDENTIFIER":"systemd","_UID":"0","_EXE":"/usr/lib/systemd/systemd"'
n=0; : > "$WORK/journal"; : > "$WORK/expected"

# line FIELDS MESSAGE EXPECTED: EXPECTED is type|severity|user|detail, or empty for no event.
line() {
  n=$((n + 1))
  jq -nc --argjson f "{$1}" --arg m "$2" --argjson n "$n" \
    '$f + {MESSAGE: $m, __SEQNUM: "\(4200 + $n)", __REALTIME_TIMESTAMP: "\(1766400000000000 + $n * 1000000)",
           __MONOTONIC_TIMESTAMP: "\(900000000 + $n * 1000000)"}' >> "$WORK/journal"
  [ -z "$3" ] || printf '%s\n' "$3" >> "$WORK/expected"
}
sudo_as() { printf '"SYSLOG_IDENTIFIER":"sudo","_UID":"%s","_EXE":"/usr/bin/sudo"' "$1"; }
printf -v long '%*s' 17000 ''; long=${long// /x}

# --- ssh
line "$SSHD" 'Accepted publickey for alice from 198.51.100.7 port 52222 ssh2: ED25519 SHA256:abcd' 'ssh.login_success|info|alice|198.51.100.7'
line "$SSHD" 'Failed password for invalid user admin from 203.0.113.9 port 44210 ssh2' 'ssh.login_failed|warning|admin|203.0.113.9'
line "$SSHD" 'Failed password for root from 2001:db8::9 port 44211 ssh2' 'ssh.login_failed|warning|root|2001:db8::9'
line "$SSHD" 'Maximum authentication attempts exceeded for root from 203.0.113.9 port 44211 ssh2 [preauth]' 'ssh.login_failed|warning|root|203.0.113.9'
line "$SSHD" 'Invalid user service from 203.0.113.10 port 44212' 'ssh.login_failed|warning|service|203.0.113.10'
line "$SSHD" 'pam_unix(sshd:session): session closed for user alice' 'session.closed|info|alice|'
# A log line longer than the server's payload limit must arrive clipped, not rejected.
line "$SSHD" "Failed password for alice from 203.0.113.9 port 44210 ssh2 $long" 'ssh.login_failed|warning|alice|203.0.113.9'

# --- a user writes a fake login into the journal
line '"SYSLOG_IDENTIFIER":"sshd","_UID":"1001"' 'Accepted publickey for alice from 203.0.113.9 port 1 ssh2: ED25519 SHA256:forged' 'log.spoofed|critical|mallory|sshd'
line '"SYSLOG_IDENTIFIER":"sudo","_UID":"1001","_EXE":"/usr/bin/logger"' '   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls' 'log.spoofed|critical|mallory|sudo'

# --- sudo
line "$(sudo_as 1000)" '   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true' 'sudo.command|notice|alice|/usr/bin/true'
line "$(sudo_as 1000)" '   alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls' 'sudo.login_failed|warning|alice|/bin/ls'
line "$(sudo_as 1001)" ' mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow' 'sudo.denied|critical|mallory|/bin/cat /etc/shadow'
line "$(sudo_as 1000)" '   alice : a password is required ; PWD=/ ; USER=root ; COMMAND=/bin/ls' 'sudo.denied|notice|alice|/bin/ls'
# Automation is labelled by its account, not hidden by its wording.
line "$(sudo_as 1002)" " ansible : PWD=/home/ansible ; USER=root ; COMMAND=/bin/sh -c 'echo BECOME-SUCCESS-abc ; /usr/bin/python3'" "sudo.command|notice|ansible|/bin/sh -c 'echo BECOME-SUCCESS-abc ; /usr/bin/python3'"
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/env mysql --password=hunter2 -phunter3' 'sudo.command|notice|alice|/usr/bin/env mysql --password=*** -p***'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/curl -H Authorization: Bearer abcdef123456 https://u:hunter2@example.com' 'sudo.command|notice|alice|/usr/bin/curl -H Authorization: Bearer *** https://u:***@example.com'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/sshpass -p swordfish ssh root@backup.example.com' 'sudo.command|notice|alice|/usr/bin/sshpass -p *** ssh root@backup.example.com'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/curl -u alice:letmein https://api.example.com/jobs' 'sudo.command|notice|alice|/usr/bin/curl -u *** https://api.example.com/jobs'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/curl --user=alice:letmein https://api.example.com/jobs' 'sudo.command|notice|alice|/usr/bin/curl --user=*** https://api.example.com/jobs'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -u root -p s3cretpi app' 'sudo.command|notice|alice|/usr/bin/mysql -u root -p *** app'
line "$(sudo_as 1000)" '   alice : PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -u root -p '\''s3cretpi'\'' app' 'sudo.command|notice|alice|/usr/bin/mysql -u root -p *** app'
# Gone before journald could look: the UID still has to match the name.
line '"SYSLOG_IDENTIFIER":"sudo","_UID":"1000"' '   alice : PWD=/ ; USER=root ; COMMAND=/bin/ls' 'sudo.command|notice|alice|/bin/ls'

# --- accounts
line '"SYSLOG_IDENTIFIER":"useradd","_UID":"0","_EXE":"/usr/sbin/useradd"' 'new user: name=backdoor, UID=0, GID=1003, home=/home/backdoor, shell=/bin/sh, from=none' 'account.created|critical|backdoor|'
line '"SYSLOG_IDENTIFIER":"usermod","_UID":"0","_EXE":"/usr/sbin/usermod"' "add 'mallory' to group 'sudo'" 'account.group_added|critical|mallory|sudo'
line '"SYSLOG_IDENTIFIER":"usermod","_UID":"0","_EXE":"/usr/sbin/usermod"' "add 'mallory' to shadow group 'sudo'" ''
line '"SYSLOG_IDENTIFIER":"chpasswd","_UID":"0","_EXE":"/usr/sbin/chpasswd"' 'pam_unix(chpasswd:chauthtok): password changed for mallory' 'account.password_changed|warning|mallory|'
line '"SYSLOG_IDENTIFIER":"su","_UID":"0","_EXE":"/usr/bin/su"' '(to root) alice on pts/0' 'su.session|notice|alice|'
line '"SYSLOG_IDENTIFIER":"su","_UID":"0","_EXE":"/usr/bin/su"' '(to alice) root on none' ''

# --- services: the failure carries the unit's own last words
line '"_SYSTEMD_UNIT":"backup.service","_UID":"0","_EXE":"/usr/bin/curl"' 'curl: (6) Could not resolve host: backup.example.com' ''
line "$SYSTEMD,\"UNIT\":\"backup.service\"" 'Failed to start backup.service - Nightly backup.' 'service.failed|error||backup.service network curl: (6) Could not resolve host: backup.example.com'
line "$SYSTEMD,\"UNIT\":\"docker.service\"" 'Failed to start docker.service - Docker Application Container Engine.' 'service.failed|error||docker.service'
line "$SYSTEMD,\"UNIT\":\"nginx.service\"" 'Started nginx.service - A web server.' 'service.changed|info||nginx.service'
line "$SYSTEMD,\"UNIT\":\"session-c12.scope\"" 'Started session-c12.scope - Session c12 of User mallory.' ''
line "$SYSTEMD,\"UNIT\":\"user@1000.service\"" 'Stopped user@1000.service - User Manager for UID 1000.' ''
line "$SYSTEMD,\"UNIT\":\"spire-agent@report.service\"" 'Failed to start spire-agent@report.service - Spire agent: report.' ''
line '"SYSLOG_IDENTIFIER":"app","_UID":"1000"' 'Failed to start the engines.' ''

cat ../lib/redact.jq ../lib/events.jq > "$WORK/prog.jq"
jq -s -c -f "$WORK/prog.jq" --arg boot 0123456789abcdef --argjson users "$USERS" "$WORK/journal" > "$WORK/events"

jq -r '[.event_type, .severity, (.payload.user // ""),
        (.payload | .claims // .src_ip // .command // .group
                    // ([.unit, .cause, .reason] | map(select(.)) | join(" ")))] | join("|")' "$WORK/events" |
  tr -d '\r' > "$WORK/actual"
diff -u "$WORK/expected" "$WORK/actual" || { echo 'FAILED: expected (-) and emitted (+) events differ'; exit 1; }

# What the server insists on.
jq -e -s '(map(.event_id) | unique | length) == length
  and all(.[]; .event_id | test("^[A-Za-z0-9._:-]{8,64}$"))
  and all(.[]; .observed_at | test("^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$"))
  and ([.[] | select(.payload.verified == false)] | length) == 1
  and all(.[]; (.payload | tojson | utf8bytelength) <= 16384)
  and all(.[]; ((.payload.message // "") | tojson | utf8bytelength) <= 1024)
  and (tostring | test("hunter|abcdef123456|swordfish|letmein|s3cretpi") | not)' "$WORK/events" > /dev/null ||
  { echo 'FAILED: event ids, timestamps, verification, payload size or redaction'; exit 1; }

echo "ok   $n journal lines, $(wc -l < "$WORK/events") events"
