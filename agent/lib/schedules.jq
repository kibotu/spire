# What a machine has on its schedule, out: Spire's Schedules tab.
#
# Usage, from bin/spire-agent (redact.jq is prepended - it holds the shared
# definitions):
#   jq -s -c -f schedules.jq --arg tz Europe/Berlin < inputs.jsonl
#
# bin/spire-agent feeds it one tagged object per source, so every parser here
# is a plain filter over data that was already collected. tests/schedules.sh
# feeds the same shapes from made-up files, and the formats were checked
# against a real Debian 13 with cron, anacron, at and systemd 257.
#
# Input elements:
#   {cron: file, system: true, lines: [...]}                /etc/crontab, /etc/cron.d/*
#   {cron: file, system: false, user: name, lines: [...]}   a user's crontab
#   {cron_dir: "/etc/cron.daily", files: [...]}             the scripts run-parts runs
#   {anacron: "/etc/anacrontab", lines: [...]}
#   {journal: [journald objects]}                           CRON and anacron lines
#   {syslog: ["epoch<TAB>ident<TAB>message"]}               the same evidence from /var/log/syslog
#   {timers: ["unit<TAB>trigger<TAB>next<TAB>last"]}        enabled timers, epochs or ""
#   {shows: ["unit<TAB>state"]}                             the triggered units' ActiveState
#   {unit_journal: [journald objects]}                      "Finished"/"Failed" lines for those units
#   {atq: ["id<TAB>epoch<TAB>user"]}
#   {pm2: [{name, script, args}]}                           key present = pm2 is installed
#
# A machine that cannot prove when something ran says so: the field stays null
# and the portal shows "unknown", never a time. cron logs a start and nothing
# else, so cron entries carry no result; anacron and systemd units do.

# Evidence older than this says nothing about a job that runs monthly.
def WINDOW: 35 * 86400;

def norm: gsub("\\s+"; " ") | sub("^ "; "") | sub(" $"; "");
def iso_at($v): if ($v | type) == "number" and $v > 0 then ($v | todate) else null end;
def newest($a; $b): ([$a // 0, $b // 0] | max) as $m | if $m > 0 then $m else null end;

# The server checks these fields by byte length and refuses the whole report
# over one bad row (Ingestion::schedules).
def field($n):
  (if type == "string" then . elif . == null then "" else tostring end)
  | gsub("[\\x00-\\x1F\\x7F]"; " ")
  | clip($n);

# Keys must match [A-Za-z0-9._:@/-]{1,160}. A changed key gets a hash of its raw
# text, so two odd names cannot collapse into the same key after cleanup.
def key_hash:
  reduce explode[] as $c (5381; ((. * 33) + $c) % 4294967296)
  | . as $n
  | reduce range(0; 8) as $i ({n: $n, s: ""};
      .n as $x
      | {n: (($x - ($x % 16)) / 16),
         s: ("0123456789abcdef"[($x % 16):(($x % 16) + 1)] + .s)})
  | .s;

def safe_key:
  if test("^[A-Za-z0-9._:@/-]{1,160}$") then .
  else . as $raw
    | "\(($raw | gsub("[^A-Za-z0-9._:@/-]"; "_") | .[0:150]))-\($raw | key_hash)"
  end;

# ---- when things really ran --------------------------------------------------

# cron writes "(user) CMD (command)" for every start. anacron writes
# "Job `x' started" and "Job `x' terminated", and names the exit status or
# the signal only when the job did not finish cleanly.
def evidence:
  [ (([ .[] | select(has("journal")) ][0].journal // []) []
     | select((.SYSLOG_IDENTIFIER // "") | test("^(CRON|cron|anacron)$"))
     | { ts: ((.__REALTIME_TIMESTAMP | tonumber? // 0) / 1000000 | floor),
         ident: .SYSLOG_IDENTIFIER,
         msg: (if (.MESSAGE | type) == "string" then .MESSAGE else "" end) }),
    (([ .[] | select(has("syslog")) ][0].syslog // []) []
     | split("\t") | select(length >= 3)
     | { ts: (.[0] | tonumber? // 0), ident: .[1], msg: (.[2:] | join("\t")) }) ]
  | map(select(.ts >= (now | floor) - WINDOW and .ts <= (now | floor) + 120))
  | map(
      if .ident == "anacron" then
        (.msg | capture("^Job [`'](?<job>[^'`]+)['`] (?<event>started|terminated)(?<detail>.*)$")) as $c
        | { ts: .ts, job: $c.job, event: $c.event, detail: $c.detail }
      else
        (.msg | capture("^\\((?<user>[^)]*)\\) CMD \\((?<cmd>.*)\\)$")) as $c
        | { ts: .ts, user: $c.user, cmd: ($c.cmd | norm) }
      end);

# What an anacron "terminated" line made of the job. A bare "terminated" or
# "(mailing output)" means anacron had no complaint about the exit status.
def anacron_outcome($detail):
  if $detail == "" or $detail == " (mailing output)" then "ok"
  elif ($detail | startswith(" (exit status: ")) then
    (if (($detail | capture("^ \\(exit status: (?<n>\\d+)\\)$").n | tonumber)) > 0 then "error" else "ok" end)
  elif ($detail | startswith(" due to signal")) then "error"
  else null end;

# The newest start of every (user, command), of every cron directory, and the
# last word of every anacron job.
def run_maps($ev):
  { cmd: (reduce ($ev[] | select(.cmd != null)) as $e ({};
            .[$e.user + "\n" + $e.cmd] = ([.[$e.user + "\n" + $e.cmd] // 0, $e.ts] | max))),
    dir: (reduce ($ev[] | select(.cmd != null)) as $e ({};
            if ($e.cmd | test("run-parts")) and ($e.cmd | test("/etc/cron\\.(hourly|daily|weekly|monthly)")) then
              ($e.cmd | capture("/etc/cron\\.(?<name>hourly|daily|weekly|monthly)").name) as $dir
              | .["/etc/cron." + $dir] = ([.["/etc/cron." + $dir] // 0, $e.ts] | max)
            else . end)),
    anacron: ([ $ev[] | select(.job != null) ]
              | group_by(.job)
              | map(. as $g
                  | ($g[0].job) as $job
                  | ($g | sort_by(.ts)
                      | reduce .[] as $e ({ts: null, outcome: null};
                          if $e.event == "started" then {ts: $e.ts, outcome: null}
                          else {ts: (.ts // $e.ts), outcome: (anacron_outcome($e.detail))} end))
                  | {($job): .})
              | add // {}) };

# systemd's own words on a triggered unit's last run: "Finished <unit>." when
# it completed, "<unit>: Failed with result ..." or "Failed to start <unit>"
# when it did not. The same evidence the update report already reads.
def unit_runs:
  [ (([ .[] | select(has("unit_journal")) ][0].unit_journal // []) []
     | { ts: ((.__REALTIME_TIMESTAMP | tonumber? // 0) / 1000000 | floor),
         msg: (if (.MESSAGE | type) == "string" then .MESSAGE else "" end) }) ]
  | map(select(.ts >= (now | floor) - WINDOW))
  | map(. as $e
      | ($e.msg | first(
          (capture("^Finished (?<unit>[A-Za-z0-9@:._-]+)") | {unit: .unit, result: "ok"}),
          (capture("^(?<unit>[A-Za-z0-9@:._-]+): Failed with result") | {unit: .unit, result: "error"}),
          (capture("^Failed to start (?<unit>[A-Za-z0-9@:._-]+)") | {unit: .unit, result: "error"}))) as $m
      | $m + {ts: $e.ts})
  | map({(.unit): {ts: .ts, result: .result}}) | add // {};

# ---- the entries -------------------------------------------------------------

# A crontab line: five schedule fields (or an @word), then - in a system file -
# the user, then the command. Comments, blank lines and VAR=value lines are
# not jobs. So is a line that only runs run-parts over a stock cron directory:
# the scripts in it are listed on their own, with the directory's time.
def cron_entries($runs):
  [ .[] | select(has("cron"))
    | . as $f
    | ($f.system // false) as $system
    | $f.lines | to_entries[]
    | select((.value | test("^\\s*(#|$)")) | not)
    | select(.value | test("^[A-Za-z_][A-Za-z0-9_]*\\s*=") | not)
    | . as $l
    | $l.value
    | (if $system then
         capture("^(?<sched>@\\S+|\\S+(\\s+\\S+){4})\\s+(?<user>\\S+)\\s+(?<cmd>.*)$")
       else
         capture("^(?<sched>@\\S+|\\S+(\\s+\\S+){4})\\s+(?<cmd>.*)$")
       end)
    | select((.cmd | norm) != "")
    | select(((.cmd | test("run-parts")) and (.cmd | test("/etc/cron\\.(hourly|daily|weekly|monthly)"))) | not)
    | (.cmd | norm) as $cmd
    | (if $system then (.user // "") else ($f.user // "") end) as $who
    | { key: "cron:\($f.cron):\($l.key + 1)",
        kind: "cron",
        source: $f.cron,
        schedule: (.sched | norm),
        command: ($cmd | redact),
        run_as: $who,
        next_run_at: null,
        last_run_at: iso_at($runs.cmd[$who + "\n" + $cmd]),
        last_result: null } ];

def cron_dir_entries($runs):
  [ .[] | select(has("cron_dir"))
    | . as $d
    | ($d.cron_dir | split("/") | .[-1]) as $name
    | $d.files[]
    | { key: "cron-dir:\($d.cron_dir)/\(.)",
        kind: "cron",
        source: "\($d.cron_dir)/\(.)",
        schedule: ($name | sub("^cron\\."; "")),
        command: "\($d.cron_dir)/\(.)",
        run_as: "",
        next_run_at: null,
        last_run_at: iso_at(newest($runs.dir[$d.cron_dir]; $runs.anacron[$name].ts)),
        last_result: ($runs.anacron[$name].outcome // null) } ];

# anacrontab: period (a number of days or an @word), delay in minutes, a job
# identifier, then the command. The identifier is also what anacron logs, so
# it is the key for both the entry and its evidence.
def anacron_entries($runs):
  [ .[] | select(has("anacron"))
    | . as $f
    | $f.lines[]
    | select((test("^\\s*(#|$)")) | not)
    | select((test("^[A-Za-z_][A-Za-z0-9_]*\\s*=")) | not)
    | capture("^(?<period>@?[A-Za-z0-9]+)\\s+(?<delay>\\d+)\\s+(?<id>\\S+)\\s+(?<cmd>.*)$")
    | select((.cmd | norm) != "")
    # The same stock-directory aggregate the cron files skip: the scripts in
    # the directory are listed on their own, and anacron's log names the job
    # by its identifier, which is what maps the evidence back to them.
    | select(((.cmd | test("run-parts")) and (.cmd | test("/etc/cron\\.(hourly|daily|weekly|monthly)"))) | not)
    | . + { key: "anacron:\(.id)",
            kind: "anacron",
            source: $f.anacron,
            schedule: ((if (.period | test("^@?(daily|weekly|monthly|yearly)$"; "i")) then (.period | ltrimstr("@") | ascii_downcase)
                        elif .period == "@annually" then "yearly"
                        elif .period == "1" then "daily"
                        elif .period == "7" then "weekly"
                        elif .period == "30" then "monthly"
                        elif (.period | test("^\\d+$")) then "every \(.period)d"
                        else (.period | ascii_downcase) end)
                       + (if (.delay | tonumber) > 0 then " +\(.delay)m" else "" end)),
            command: (.cmd | norm | redact),
            run_as: "root",
            next_run_at: null,
            last_run_at: iso_at($runs.anacron[.id].ts),
            last_result: ($runs.anacron[.id].outcome // null) } ];

# A timer's own moments come from the machine; its result from the journal or
# the triggered unit's state. The trigger unit stands in for the command: what
# a timer runs is defined by that unit.
def timer_entries($shows; $unit_runs):
  [ .[] | select(has("timers")) | .timers[] | split("\t") | select(length >= 2)
    | . as $t
    | { key: "timer:\($t[0])",
        kind: "timer",
        source: $t[0],
        schedule: "",
        command: ($t[1] // ""),
        run_as: "",
        next_run_at: iso_at($t[2] | tonumber? // null),
        last_run_at: iso_at(newest($t[3] | tonumber? // null; $unit_runs[$t[1]].ts)),
        last_result: ($unit_runs[$t[1]].result // (if ($shows[$t[1]] // "") == "failed" then "error" else null end)) } ];

# at jobs run once, at the moment atq names. What the job itself contains is
# not collected: `at -c <id>` shows it, on the device.
def at_entries:
  [ .[] | select(has("atq")) | .atq[] | split("\t") | select(length >= 3)
    | { key: "at:\(.[0])", kind: "at", source: "atq", schedule: "once",
        command: "", run_as: .[2],
        next_run_at: iso_at(.[1] | tonumber? // null),
        last_run_at: null, last_result: null } ];

# pm2 keeps processes alive on its own, outside every system mechanism above.
# That is the hint: which ones, and with what command. Its internal cron is
# not parsed.
def pm2_entries:
  ([ .[] | select(has("pm2")) ][0].pm2 // null) as $procs
  | if $procs == null then []
    elif ($procs | length) == 0 then
      [{ key: "pm2:installed", kind: "pm2", source: "pm2", schedule: "", command: "",
         run_as: "", next_run_at: null, last_run_at: null, last_result: null }]
    else
      [ $procs[]
        | { key: "pm2:\(.name // "?")", kind: "pm2", source: "pm2", schedule: "",
            command: (((.script // "") + " " +
                       (if (.args | type) == "array" then (.args | join(" ")) else (.args // "") end)) | norm | redact),
            run_as: "", next_run_at: null, last_run_at: null, last_result: null } ]
    end;

# ---- one pass over everything -------------------------------------------------

. as $in
| ($in | evidence) as $ev
| ($in | run_maps($ev)) as $runs
| ($in | unit_runs) as $unit_runs
| ($in | [ .[] | select(has("shows")) ][0].shows // []
          | map(split("\t") | select(length >= 2) | {(.[0]): .[1]}) | add // {}) as $shows
| { schedules: ([ ($in | cron_entries($runs)),
                  ($in | cron_dir_entries($runs)),
                  ($in | anacron_entries($runs)),
                  ($in | timer_entries($shows; $unit_runs)),
                  ($in | at_entries),
                  ($in | pm2_entries) ]
                | flatten
                | map((.key |= safe_key)
                      | (.source |= field(160))
                      | (.schedule |= field(80))
                      | (.command |= field(500))
                      | (.run_as |= field(60)))
                | sort_by(.key) | .[:200]),
    timezone: $tz }