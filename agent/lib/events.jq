# Journal entries in, Spire security events out (one per line with jq -c).
#
# Usage: journalctl -o json | jq -s -c -f events.jq --arg boot ID --argjson users '{"1000":"alice"}'
#
# Anyone can write "Accepted publickey for root" into the journal, so wording
# alone proves nothing. The fields starting with an underscore are added by
# journald from kernel data, and those decide who really wrote a line:
#
#   sshd, logind, account tools   must run as root
#   sudo                          logs as the *calling* user, so the executable
#                                 has to be sudo itself
#
# A process can exit before journald reads its executable. Such a sudo line is
# kept when its UID belongs to the user it names, and marked verified: false.
# A line that claims to be sshd or sudo but is not becomes a log.spoofed event.
#
# The patterns come from a real Debian machine: see tests/lab.

def msg: .MESSAGE | if type == "string" then . else "" end;
def exe: ._EXE // "";
def ident: .SYSLOG_IDENTIFIER // "";
def by_root: ._UID == "0";
def time_us: (.__REALTIME_TIMESTAMP | tonumber?) // 0;

# Commands and messages leave the device, so obvious secrets must not.
def redact:
    gsub("(?<k>--?(password|passwd|pass|token|secret|api[-_]?key|access[-_]?key)[= ]+)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b[a-z0-9_]*(password|passwd|token|secret|api_?key)[a-z0-9_]*=)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b(mysql|mariadb|mysqldump|mariadb-dump)\\b.*? -p)(?<v>\\S+)"; "\(.k)***")
  | gsub("(?<k>://[^/\\s:@]+:)(?<v>[^@\\s]+)@"; "\(.k)***@")
  | gsub("(?<k>(authorization: *)?(bearer|basic) +)(?<v>[A-Za-z0-9._~+/=-]{8,})"; "\(.k)***"; "i");

# boot + journal position + a hint of the text: the same line always gets the
# same id, so a batch that is sent twice is stored once.
def event($type; $severity; $extra):
  (((.__SEQNUM // .__MONOTONIC_TIMESTAMP) | tonumber?) // 0) as $position
  | { event_id: "evt-\($boot[0:8])-\($position)-\(msg | @base64 | gsub("[+/=]"; "") | .[0:8])",
      event_type: $type,
      severity: $severity,
      source: "journald",
      observed_at: (time_us / 1000000 | floor | todate),
      payload: (($extra + { session: ._SYSTEMD_SESSION, message: (msg | redact) })
                | with_entries(select(.value != null))) };

def spoofed($claims):
  event("log.spoofed"; "critical";
        { claims: $claims, user: ($users[._UID // ""] // "uid \(._UID // "unknown")") });

# ---- ssh --------------------------------------------------------------------

def ssh_event:
  . as $e
  | msg as $m
  | first(
      ($m | capture("^Accepted (?<method>\\S+) for (?<user>\\S+) from (?<src_ip>\\S+) port (?<port>[0-9]+)(?: ssh2)?(?:: (?<key_type>\\S+) (?<key>SHA256:\\S+))?")
          | . as $c | $e
          | event("ssh.login_success"; "info"; ($c | del(.port)) + { src_port: ($c.port | tonumber) })),
      ($m | capture("^Failed (?<method>\\S+) for (?:invalid user )?(?<user>.*?) from (?<src_ip>\\S+) port ")
          | . as $c | $e | event("ssh.login_failed"; "warning"; $c)),
      ($m | capture("^(?:error: )?[Mm]aximum authentication attempts exceeded for (?:invalid user )?(?<user>.*?) from (?<src_ip>\\S+) port ")
          | . as $c | $e | event("ssh.login_failed"; "warning"; $c)),
      ($m | capture("^Invalid user (?<user>.*?) from (?<src_ip>\\S+) port ")
          | . as $c | $e | event("ssh.login_failed"; "warning"; $c + { method: "unknown user" })),
      ($m | capture("^pam_unix\\(sshd:session\\): session closed for user (?<user>\\S+)$")
          | . as $c | $e | event("session.closed"; "info"; $c)));

# ---- sudo -------------------------------------------------------------------
# "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"
# The problem, the terminal and several other fields are optional.

def sudo_fields:
  first(
    capture("^\\s*(?:sudo: )?(?<user>\\S+) : (?:(?<problem>[^=;]+?) ; )?(?:TTY=(?<tty>\\S+) ; )?(?:CHROOT=.*? ; )?(?:PWD=(?<pwd>.*?) ; )?(?:USER=(?<as_user>\\S+) ; )?(?:GROUP=\\S+ ; )?(?:TSID=\\S+ ; )?(?:ENV=.*? ; )?COMMAND=(?<command>.*)$"),
    # sudo splits very long commands over several lines.
    capture("^\\s*(?<user>\\S+) : \\(command continued\\) (?<command>.*)$") + { continued: true });

def sudo_event:
  . as $e
  | (msg | sudo_fields) as $c
  | (if exe == "/usr/bin/sudo" or exe == "/bin/sudo" then true
     elif exe == "" and $users[._UID // ""] == $c.user then false
     else null end) as $verified
  | (($c | del(.problem) | .command |= redact) + { verified: $verified }) as $fields
  | if $verified == null then spoofed("sudo")
    elif $c.problem == null then event("sudo.command"; "notice"; $fields)
    elif ($c.problem | test("incorrect password")) then
      event("sudo.login_failed"; "warning";
            $fields + { attempts: ($c.problem | capture("^(?<n>[0-9]+)").n | tonumber) })
    # `sudo -n` in a script, without a cached password: a nuisance, not an attack.
    elif ($c.problem | test("password is required")) then
      event("sudo.denied"; "notice"; $fields + { reason: $c.problem })
    else event("sudo.denied"; "critical"; $fields + { reason: $c.problem }) end;

# ---- accounts ---------------------------------------------------------------

def admin_group: test("^(root|sudo|wheel|admin|docker|lxd|disk|shadow)$");

def account_event:
  . as $e
  | msg as $m
  | first(
      ($m | capture("^new user: name=(?<user>[^,]+), UID=(?<uid>[0-9]+)")
          | . as $c | $e
          # Packages create accounts below 1000 for their services all the time.
          | event("account.created";
                  (($c.uid | tonumber) as $uid | if $uid == 0 then "critical" elif $uid < 1000 then "notice" else "warning" end); $c)),
      ($m | capture("^delete user '(?<user>[^']+)'")
          | . as $c | $e | event("account.deleted"; "warning"; $c)),
      ($m | capture("^add '(?<user>[^']+)' to group '(?<group>[^']+)'")
          | . as $c | $e
          | event("account.group_added"; (if $c.group | admin_group then "critical" else "notice" end); $c)),
      ($m | capture("^(?:user|member) (?<user>\\S+) added by (?<by>\\S+) to group (?<group>\\S+)$")
          | . as $c | $e
          | event("account.group_added"; (if $c.group | admin_group then "critical" else "notice" end); $c)),
      ($m | capture("password changed for (?<user>\\S+)$")
          | . as $c | $e | event("account.password_changed"; "warning"; $c)));

# ---- su ---------------------------------------------------------------------

def su_event:
  . as $e
  | msg as $m
  | first(
      ($m | capture("^\\(to (?<as_user>\\S+)\\) (?<user>\\S+) on (?<tty>\\S+)")
          # root becoming someone else gives nothing away: only the way up matters.
          | select(.as_user == "root" and .user != "root")
          | . as $c | $e | event("su.session"; "notice"; $c)),
      ($m | capture("^FAILED SU \\(to (?<as_user>\\S+)\\) (?<user>\\S+) on (?<tty>\\S+)")
          | . as $c | $e | event("su.failed"; "warning"; $c)));

# ---- services ---------------------------------------------------------------

# $last holds what each unit printed most recently: when a unit fails moments
# later, that line is usually the reason.

def service_event($last):
  . as $e
  | msg as $m
  | (.UNIT // .USER_UNIT) as $named
  | first(
      ($m | capture("^Failed to start (?<unit>.+?)\\.?$")
          | . as $c | $e
          | ($named // ($c.unit | split(" - ")[0])) as $unit
          | ($last[$unit] // null) as $why
          | (if $why != null and (time_us - $why.t) <= 10000000 and time_us >= $why.t
             then { reason: ($why.m | redact) }
                  # The link's fault, not the unit's.
                  + (if $why.m | test("^curl: \\((5|6|7|28|35|52|56)\\)") then { cause: "network" } else {} end)
             else {} end) as $reason
          | event("service.failed"; "error"; { unit: $unit } + $reason)),
      # Services only: targets, timers and login sessions come and go all day,
      # and in the first two minutes after a boot everything starts.
      ($m | select((($e.__MONOTONIC_TIMESTAMP | tonumber?) // 1e12) > 120000000)
          | capture("^(?<state>Started|Stopped) (?<description>.+?)\\.?$")
          | select(($named // (.description | split(" - ")[0])) | test("\\.service$") and (test("^(user@|user-runtime-dir@)") | not))
          | . as $c | $e
          | event("service.changed"; "info";
                  { unit: ($named // ($c.description | split(" - ")[0])), state: ($c.state | ascii_downcase) })));

# ---- one pass over the batch --------------------------------------------------

foreach .[] as $entry ({};
    if ($entry | (._SYSTEMD_UNIT != null) and (msg != "") and (exe | endswith("/systemd") | not))
    then .[$entry._SYSTEMD_UNIT] = { t: ($entry | time_us), m: ($entry | msg) }
    else . end;
    . as $last
    | $entry
    | if msg == "" then empty
      elif ident | test("^sshd") then
        (if by_root then ssh_event
         elif msg | test("^(Accepted|Failed|Invalid user) ") then spoofed("sshd")
         else empty end)
      elif ident == "sudo" then sudo_event
      elif ident == "su" then su_event
      elif ident | test("^(useradd|usermod|userdel|gpasswd|passwd|chpasswd)$") then
        (if by_root or (exe | test("^/usr/s?bin/(gpasswd|passwd|chpasswd)$")) then account_event else empty end)
      # Someone at the keyboard. ssh logins already have their own event.
      elif (ident | test("^(login|gdm-password|sddm|lightdm)$")) and by_root then
        (. as $e | msg | capture("session\\): session (?<state>opened|closed) for user (?<user>[^ (]+)")
           | . as $c | $e | event("session.\($c.state)"; "info"; { user: $c.user, method: "console" }))
      # The server notices a broken agent by its silence; reporting it here as
      # well would add an event for every minute of a network outage.
      elif ident == "systemd" and (exe | endswith("/systemd")) and ((.UNIT // "") | startswith("spire-agent") | not) then
        service_event($last)
      else empty end)
