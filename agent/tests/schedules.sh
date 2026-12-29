#!/usr/bin/env bash
# The schedules report: crontab files, directories and anacron in, entries out;
# journal and syslog evidence matched to them; timer results from systemd's own
# words; secrets redacted. Needs only bash and jq. Linux only (GNU date).
#
# The input shapes and message formats were checked against a real Debian 13
# with cron, anacron, at and systemd 257 - see the comments in lib/schedules.jq.
set -uo pipefail
cd "$(dirname "$0")/.." || exit
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat lib/redact.jq lib/schedules.jq > "$T/prog.jq"

failures=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; failures=$((failures + 1)); fi; }
NOW=$(date +%s)
isof() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }
# collect: the collector's shapes, one JSON object per line on stdin
collect() { jq -s -c -f "$T/prog.jq" --arg tz Europe/Berlin; }
# a journald line the way journalctl -o json writes it, appended to $T/j
jline() { printf '{"SYSLOG_IDENTIFIER":"%s","MESSAGE":"%s","__REALTIME_TIMESTAMP":"%s000000"}\n' "$1" "$2" "$3" >> "$T/j"; }
# the lines become one journal element, like the collector's query does
journal() { jq -s '{journal: .}' "$T/j" >> "$T/in"; }

# --- cron files: comments, environment and stock run-parts lines are not jobs
: > "$T/in"
cat >> "$T/in" <<'EOF'
{"cron":"/etc/crontab","system":true,"lines":["# a comment","SHELL=/bin/sh","","17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly","25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }","0\t3 * * 1,4\troot\t/usr/local/bin/backup.sh --password=hunter2","@reboot root /usr/local/bin/boot.sh","MAILTO="]}
{"cron":"/etc/cron.d/logrotate","system":true,"lines":["0 * * * * root /usr/sbin/logrotate /etc/logrotate.conf"]}
{"cron":"/var/spool/cron/crontabs/alice","system":false,"user":"alice","lines":["*/5 * * * * /usr/bin/curl -s https://user:hunter2@example.com/ping"]}
EOF
out=$(collect < "$T/in")
check 'cron files: only real jobs come out' '4' "$(jq '.schedules | length' <<< "$out")"
check 'cron files: keys name file and line' 'cron:/etc/cron.d/logrotate:1 cron:/etc/crontab:6 cron:/etc/crontab:7 cron:/var/spool/cron/crontabs/alice:1' \
  "$(jq -r '[.schedules[].key] | join(" ")' <<< "$out")"
check 'cron files: the schedule is the five fields, tabs and all' '0 3 * * 1,4' \
  "$(jq -r '.schedules[] | select(.key == "cron:/etc/crontab:6") | .schedule' <<< "$out")"
check 'cron files: @reboot is a schedule too' '@reboot' \
  "$(jq -r '.schedules[] | select(.key == "cron:/etc/crontab:7") | .schedule' <<< "$out")"
check 'cron files: a user crontab runs as its owner' 'alice' \
  "$(jq -r '.schedules[] | select(.key == "cron:/var/spool/cron/crontabs/alice:1") | .run_as' <<< "$out")"
check 'cron files: secrets never leave' '0' "$(grep -c hunter2 <<< "$out")"
check 'cron files: the password is masked' '/usr/bin/curl -s https://user:***@example.com/ping' \
  "$(jq -r '.schedules[] | select(.key == "cron:/var/spool/cron/crontabs/alice:1") | .command' <<< "$out")"

# --- the journal says when things ran, and a cron directory inherits its run
: > "$T/in"; : > "$T/j"
cat >> "$T/in" <<'EOF'
{"cron":"/etc/crontab","system":true,"lines":["0 3 * * 1,4 root /usr/local/bin/backup.sh"]}
{"cron_dir":"/etc/cron.daily","files":["logrotate","apt-compat"]}
EOF
jline CRON '(root) CMD (cd / && run-parts --report /etc/cron.daily)' "$((NOW - 7200))"
jline CRON '(root) CMD (/usr/local/bin/backup.sh)' "$((NOW - 3600))"
jline CRON 'pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)' "$((NOW - 3500))"
journal
out=$(collect < "$T/in")
check 'journal: a command that ran gets its moment' "$(isof "$((NOW - 3600))")" \
  "$(jq -r '.schedules[] | select(.key == "cron:/etc/crontab:1") | .last_run_at' <<< "$out")"
check 'journal: a cron directory runs when its run-parts line ran' "$(isof "$((NOW - 7200))")" \
  "$(jq -r '[.schedules[] | select(.source | startswith("/etc/cron.daily/")) | .last_run_at] | unique | join(" ")' <<< "$out")"
check 'journal: cron cannot say whether a job succeeded' 'null' \
  "$(jq -r '[.schedules[].last_result] | unique | map(. // "null") | join(" ")' <<< "$out")"

# --- anacron: the job identifier is the key, and it names the exit status
: > "$T/in"; : > "$T/j"
cat >> "$T/in" <<'EOF'
{"anacron":"/etc/anacrontab","lines":["SHELL=/bin/sh","# c","1 5 cron.daily nice run-parts /etc/cron.daily","7 65 cron.weekly run-parts /etc/cron.weekly","@monthly 15 backup /usr/local/bin/monthly.sh","3 0 odd /usr/local/bin/odd.sh"]}
{"cron_dir":"/etc/cron.weekly","files":["weekly-script"]}
EOF
jline anacron "Job \`backup' locked by another anacron - skipping" "$((NOW - 9000))"
jline anacron "Job \`backup' started" "$((NOW - 8000))"
jline anacron "Job \`backup' terminated (mailing output)" "$((NOW - 7900))"
jline anacron "Job \`odd' started" "$((NOW - 600))"
jline anacron "Job \`odd' terminated (exit status: 1)" "$((NOW - 500))"
jline anacron "Job \`cron.weekly' started" "$((NOW - 300))"
journal
out=$(collect < "$T/in")
check 'anacron: stock run-parts jobs are the directories, not entries' '3' \
  "$(jq '.schedules | length' <<< "$out")"
check 'anacron: @monthly with a delay is still monthly' 'monthly +15m' \
  "$(jq -r '.schedules[] | select(.key == "anacron:backup") | .schedule' <<< "$out")"
check 'anacron: a plain number of days is every that many days' 'every 3d' \
  "$(jq -r '.schedules[] | select(.key == "anacron:odd") | .schedule' <<< "$out")"
check 'anacron: the last start is when it ran' "$(isof "$((NOW - 8000))")" \
  "$(jq -r '.schedules[] | select(.key == "anacron:backup") | .last_run_at' <<< "$out")"
check 'anacron: a clean termination is a success' 'ok' \
  "$(jq -r '.schedules[] | select(.key == "anacron:backup") | .last_result' <<< "$out")"
check 'anacron: an exit status is a failure' 'error' \
  "$(jq -r '.schedules[] | select(.key == "anacron:odd") | .last_result' <<< "$out")"
check 'anacron: the directory anacron ran inherits the job time' "$(isof "$((NOW - 300))")" \
  "$(jq -r '.schedules[] | select(.key == "cron-dir:/etc/cron.weekly/weekly-script") | .last_run_at' <<< "$out")"

# --- systemd timers: moments from the machine, results from its own words
: > "$T/in"
printf '{"timers":["apt-daily-upgrade.timer\\tapt-daily-upgrade.service\\t%s\\t%s","fstrim.timer\\tfstrim.service\\t\\t","memento-off.timer\\tmemento-off.service\\t%s\\t%s"]}\n' \
  "$((NOW + 3600))" "$((NOW - 3700))" "$((NOW + 7200))" "$((NOW - 86500))" >> "$T/in"
echo '{"shows":["apt-daily-upgrade.service\tinactive","memento-off.service\tfailed"]}' >> "$T/in"
jq -n --argjson t "$((NOW - 3600))" \
  '{unit_journal: [{MESSAGE: "Finished apt-daily-upgrade.service - Download and install upgrades.", __REALTIME_TIMESTAMP: ($t * 1000000 | tostring)}]}' >> "$T/in"
out=$(collect < "$T/in")
check 'timers: the next trigger is a concrete moment' "$(isof "$((NOW + 3600))")" \
  "$(jq -r '.schedules[] | select(.key == "timer:apt-daily-upgrade.timer") | .next_run_at' <<< "$out")"
check 'timers: a timer that never fired says so' 'null null' \
  "$(jq -r '.schedules[] | select(.key == "timer:fstrim.timer") | "\(.next_run_at) \(.last_run_at)"' <<< "$out")"
check 'timers: a completed run is a success' 'ok' \
  "$(jq -r '.schedules[] | select(.key == "timer:apt-daily-upgrade.timer") | .last_result' <<< "$out")"
check 'timers: a failed unit is a failed run, journal or not' 'error' \
  "$(jq -r '.schedules[] | select(.key == "timer:memento-off.timer") | .last_result' <<< "$out")"
check 'timers: the last trigger is when it ran' "$(isof "$((NOW - 86500))")" \
  "$(jq -r '.schedules[] | select(.key == "timer:memento-off.timer") | .last_run_at' <<< "$out")"
check 'timers: what runs is the triggered unit' 'fstrim.service' \
  "$(jq -r '.schedules[] | select(.key == "timer:fstrim.timer") | .command' <<< "$out")"

# --- at and pm2
: > "$T/in"
printf '{"atq":["7\\t%s\\troot","8\\t\\troot"]}\n' "$((NOW + 600))" >> "$T/in"
echo '{"pm2":[{"name":"web","script":"/usr/bin/node","args":["server.js","--port","3000"]},{"name":"idle","script":"/opt/app/x.js","args":null}]}' >> "$T/in"
out=$(collect < "$T/in")
check 'at: the moment it will run' "$(isof "$((NOW + 600))")" \
  "$(jq -r '.schedules[] | select(.key == "at:7") | .next_run_at' <<< "$out")"
check 'at: an unreadable moment stays unknown' 'null' \
  "$(jq -r '.schedules[] | select(.key == "at:8") | .next_run_at' <<< "$out")"
check 'pm2: the command behind each process' '/opt/app/x.js /usr/bin/node server.js --port 3000' \
  "$(jq -r '[.schedules[] | select(.kind == "pm2") | .command] | join(" ")' <<< "$out")"
echo '{"pm2":[]}' > "$T/in"
out=$(collect < "$T/in")
check 'pm2: installed but idle is still a hint' 'pm2:installed' "$(jq -r '.schedules[0].key' <<< "$out")"

# --- odd names and oversized fields are made server-legal, never sent raw
: > "$T/in"; : > "$T/j"
printf -v long '%*s' 150 ''; long=${long// /a}
many=$(printf 'é%.0s' $(seq 1 300))
cat >> "$T/in" <<EOF
{"pm2":[{"name":"web app","script":"/usr/bin/node","args":["server.js"]},{"name":"web_app","script":"/bin/cat","args":[]},{"name":"$long 1","script":"/bin/true","args":[]},{"name":"$long 2","script":"/bin/true","args":[]}]}
{"cron":"/etc/cron.d/$long$long","system":true,"lines":["0 3 * * * root /bin/echo $many"]}
EOF
out=$(collect < "$T/in")
check 'odd names: every key is legal, unique and bounded' 'true' \
  "$(jq -e '([.schedules[].key] | length) == ([.schedules[].key] | unique | length)
        and all(.schedules[]; (.key | test("^[A-Za-z0-9._:@/-]{1,160}$")))' <<< "$out" >/dev/null 2>&1 && echo true)"
check 'odd names: a space never leaks into a key, and similar long names stay apart' 'true' \
  "$(jq -e '[.schedules[] | select(.kind == "pm2") | .key] as $k
        | ($k | length) == 4
          and ($k | map(select(test(" "))) | length) == 0
          and ([$k[] | select(startswith("pm2:web_app"))] | length) == 2
          and ([$k[] | select(test("^pm2:a+"))] | length) == 2
          and ($k | unique | length) == 4' <<< "$out" >/dev/null 2>&1 && echo true)"
check 'oversized fields are clipped by bytes' 'true' \
  "$(jq -e 'all(.schedules[];
        ((.source | utf8bytelength) <= 160)
    and ((.schedule | utf8bytelength) <= 80)
    and ((.command | utf8bytelength) <= 500)
    and ((.run_as | utf8bytelength) <= 60))' <<< "$out" >/dev/null 2>&1 && echo true)"
check 'long unicode command is cut by bytes between characters' '500' \
  "$(jq -r '.schedules[] | select(.kind == "cron") | .command | utf8bytelength' <<< "$out")"

# --- evidence outside the window, or in the future, says nothing
: > "$T/in"; : > "$T/j"
echo '{"cron":"/etc/crontab","system":true,"lines":["0 3 * * * root /usr/local/bin/old.sh","0 4 * * * root /usr/local/bin/future.sh"]}' >> "$T/in"
jline CRON '(root) CMD (/usr/local/bin/old.sh)' "$((NOW - 40 * 86400))"
jline CRON '(root) CMD (/usr/local/bin/future.sh)' "$((NOW + 600))"
journal
out=$(collect < "$T/in")
check 'evidence: older than the window or in the future is no evidence' 'null null' \
  "$(jq -r '[.schedules[].last_run_at] | map(. // "null") | join(" ")' <<< "$out")"

# --- the whole agent, with the system commands stubbed and the real /etc beside it
mkdir -p "$T/conf" "$T/lib" "$T/bin"
cp lib/redact.jq lib/schedules.jq VERSION "$T/lib/"
printf "SPIRE_URL='https://spire.test'\nDEVICE_ID='box'\n" > "$T/conf/agent.conf"
cat > "$T/bin/journalctl" <<'EOF'
#!/usr/bin/env bash
mode=''
for a in "$@"; do [ "$a" = "-t" ] && mode=cron; [ "$a" = "-u" ] && mode=units; done
case "$mode" in
  cron)  printf '{"SYSLOG_IDENTIFIER":"CRON","MESSAGE":"(root) CMD (/usr/local/bin/stub-job.sh)","__REALTIME_TIMESTAMP":"%s000000"}\n' "$(date -d '-1 hour' +%s)" ;;
  units) printf '{"MESSAGE":"Finished stub.service - Stub.","__REALTIME_TIMESTAMP":"%s000000"}\n' "$(date -d '-30 minutes' +%s)" ;;
esac
EOF
cat > "$T/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
# systemd prints the properties in no particular order - Id can come last.
case "$1 $*" in
  *list-unit-files*) printf 'stub.timer enabled enabled\nother.timer disabled enabled\n' ;;
  *NextElapseUSecRealtime*)
    printf 'NextElapseUSecRealtime=%s\nLastTriggerUSec=\nId=stub.timer\nTriggers=stub.service\n' "$(date -d '+2 hours' '+%a %F %T UTC')" ;;
  *ActiveState*) printf 'ActiveState=inactive\nId=stub.service\n' ;;
esac
EOF
cat > "$T/bin/atq" <<'EOF'
#!/usr/bin/env bash
printf '7\t%s\troot\n' "$(date -d '+1 day' '+%a %b %e %T %Y')"
EOF
cat > "$T/bin/pm2" <<'EOF'
#!/usr/bin/env bash
[ "$1" = jlist ] && echo '[{"name":"stub-web","pm2_env":{"script":"/usr/bin/node","args":["app.js"]}}]'
EOF
chmod +x "$T/bin"/*
out=$(PATH="$T/bin:$PATH" SPIRE_CONF_DIR="$T/conf" SPIRE_LIB_DIR="$T/lib" bash bin/spire-agent show schedules 2>/dev/null) || out=''
check 'the whole agent builds a report on this machine' 'true' "$([ -n "$out" ] && echo true)"
check 'the report carries the timezone' 'true' "$(jq -r '.timezone | length > 0' <<< "$out")"
check 'every entry passes what the server insists on' 'true' \
  "$(jq -e '[.schedules[] | (.key | test("^[A-Za-z0-9._:@/-]{1,160}$")) and (.kind | IN("cron","anacron","timer","at","pm2"))
        and ((.source | utf8bytelength) <= 160) and ((.schedule | utf8bytelength) <= 80)
        and ((.command | utf8bytelength) <= 500) and ((.run_as | utf8bytelength) <= 60)
        and ((.last_result == null) or (.last_result == "ok") or (.last_result == "error"))
        and ((.next_run_at == null) or (.next_run_at | test("^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$")))
        and ((.last_run_at == null) or (.last_run_at | test("^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$")))] | all' <<< "$out" >/dev/null 2>&1 && echo true)"
check 'the stubbed sources arrive' 'true' \
  "$(jq -e '["at:7", "timer:stub.timer", "pm2:stub-web"] - [.schedules[].key] | length == 0' <<< "$out" >/dev/null 2>&1 && echo true)"
check 'cron directories skip the names run-parts would never run' 'true' \
  "$(jq -e '[.schedules[] | select(.source | startswith("/etc/cron.")) | (.source | split("/") | .[-1])] | map(test("^\\.") | not) | all' <<< "$out" >/dev/null 2>&1 && echo true)"

exit "$failures"