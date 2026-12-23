# Integrating Raspberry Pis with Spire

A practical guide for getting Linux devices — the four Pis, or any Linux PC — reporting to
Spire. Outbound only: the devices never open an inbound port.

> **Status:** this is the *bridge* setup. The full `homelab-agent` package (spec §11) with a
> durable queue, journald collectors and Docker inspection does not exist yet. These
> cron/systemd scripts speak the same API and the same payload schema, so they are real
> integrations today and drop-in replaceable later.

What you will set up per device:

| Piece | What it does | Spire endpoint |
|---|---|---|
| heartbeat | liveness + host identity + one service check, every 60 s | `POST /api/v1/heartbeat` |
| Trivy | daily vulnerability scan of the filesystem, findings shipped as JSON | `POST /api/v1/trivy` |
| access-log monitoring | SSH/sudo/session/service-state messages turned into security events — the portal's access timeline | `POST /api/v1/events` |

---

## 0. Prerequisites

- A running Spire server (see the [backend README](../backend/README.md)) and its HTTPS URL.
- Each Pi reachable by SSH from your Ansible control machine (any Linux/macOS; on Windows use WSL2).
- `ansible` on the control machine: `pipx install ansible` (or `brew install ansible`,
  `apt install ansible-core`).
- Time sync on the Pis (`timedatectl` / `systemd-timesyncd`) — event quality depends on it.

## 1. Provision the devices

On the machine that holds `secrets.yml` (service key = `production.service_key`):

```bash
SERVICE_KEY=$(php backend/bin/secret.php production.service_key)   # or from the docker mirror

provision() {  # provision "$1" "$2-role"
  curl -fsS -X POST -H "X-API-Key: $SERVICE_KEY" -H 'Content-Type: application/json' \
       -d "{\"name\":\"$1\",\"role\":\"$2\"}" \
       https://spire.example.com/api/v1/admin/devices
}

provision pi-hermes-01  ai-control
provision pi-docker-01  workloads
provision pi-mirror-01  display
provision pi-dns-01     dns
```

Each answer is `{"device_key":"pi-dns-01-a1b2","token":"<48 hex>"}` — **the token is shown
once**. Write the pairs down (or straight into the vault below). `device_key` is the stable
`device_id` the agents report as; it never changes, even if the hostname does.

Rotate or revoke later:

```bash
curl -X POST   -H "X-API-Key: $SERVICE_KEY" https://spire.example.com/api/v1/admin/devices/<key>/rotate
curl -X DELETE -H "X-API-Key: $SERVICE_KEY" https://spire.example.com/api/v1/admin/devices/<key>
```

## 2. Ansible project

```text
spire-pi-setup/
├── inventory.ini
├── site.yml
├── group_vars/
│   ├── homelab/vars.yml        # shared, no secrets
│   └── homelab/vault.yml       # ansible-vault: the device tokens
└── roles/
    ├── homelab_base/           # config dir, scripts, timers
    ├── trivy/                  # scanner install + daily scan + shipper
    └── auth_events/            # journald → security events
```

### inventory.ini

```ini
[homelab]
pi-hermes-01   ansible_host=192.168.1.11
pi-docker-01   ansible_host=192.168.1.12
pi-mirror-01   ansible_host=192.168.1.13
pi-dns-01      ansible_host=192.168.1.14

[homelab:vars]
ansible_user=pi
ansible_python_interpreter=/usr/bin/python3
```

### group_vars/homelab/vars.yml

```yaml
spire_url: https://spire.example.com
device_ids:
  pi-hermes-01:  pi-hermes-01-a1b2     # the device_key from provisioning
  pi-docker-01:  pi-docker-01-c3d4
  pi-mirror-01:  pi-mirror-01-e5f6
  pi-dns-01:     pi-dns-01-a7b8
trivy_version: 0.77.0                  # pin it; upgrade deliberately (0.69.0 does not exist - verified 2026-12-22)
```

### group_vars/homelab/vault.yml

```bash
ansible-vault create group_vars/homelab/vault.yml
```

```yaml
device_tokens:
  pi-hermes-01:  "<48 hex token>"
  pi-docker-01:  "<48 hex token>"
  pi-mirror-01:  "<48 hex token>"
  pi-dns-01:     "<48 hex token>"
```

The tokens never appear in command lines, logs or git. Run with `--ask-vault-pass` (or a
vault password file you keep out of the repo).

### site.yml

```yaml
- name: Set up Spire reporting on the homelab Pis
  hosts: homelab
  become: true
  roles:
    - homelab_base
    - trivy
    - auth_events
```

## 3. Role: homelab_base — config dir, heartbeat, timers

`roles/homelab_base/tasks/main.yml`

```yaml
- name: Config directory (root-only: it holds the device token)
  ansible.builtin.file:
    path: /etc/homelab-agent
    state: directory
    owner: root
    mode: "0700"

- name: Server URL
  ansible.builtin.copy:
    content: "{{ spire_url }}/api/v1"
    dest: /etc/homelab-agent/url
    owner: root
    mode: "0644"

- name: This device's id
  ansible.builtin.copy:
    content: "{{ device_ids[inventory_hostname] }}"
    dest: /etc/homelab-agent/device-id
    owner: root
    mode: "0644"

- name: This device's token
  ansible.builtin.copy:
    content: "{{ device_tokens[inventory_hostname] }}"
    dest: /etc/homelab-agent/token
    owner: root
    mode: "0600"
  no_log: true

- name: Scripts and timers
  ansible.builtin.copy:
    src: "{{ item }}"
    dest: "/usr/local/bin/{{ item | basename }}"
    mode: "0755"
  loop: [files/homelab-heartbeat.sh, files/homelab-auth-events.sh]

- name: systemd units
  ansible.builtin.copy:
    src: "{{ item }}"
    dest: "/etc/systemd/system/{{ item | basename }}"
  loop: [files/homelab-heartbeat.service, files/homelab-heartbeat.timer,
         files/homelab-auth-events.service, files/homelab-auth-events.timer]
  notify: reload systemd

- name: Enable and start
  ansible.builtin.systemd:
    name: "{{ item }}"
    enabled: true
    state: started
  loop: [homelab-heartbeat.timer, homelab-auth-events.timer]

handlers:
  - name: reload systemd
    ansible.builtin.systemd:
      daemon_reload: true
```

`roles/homelab_base/files/homelab-heartbeat.sh`

```bash
#!/usr/bin/env bash
# One heartbeat per run (timer: every 60 s). The token is fed to curl over stdin,
# so it never appears in the process list.
set -euo pipefail
CONF=/etc/homelab-agent
URL="$(cat "$CONF/url")"
DEVICE_ID="$(cat "$CONF/device-id")"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)"
SSH_STATE="$(systemctl is-active ssh 2>/dev/null || true)"
[ "$SSH_STATE" = "active" ] && SSH_STATUS=ok || SSH_STATUS=error

# The body is built first: the token rides curl's stdin as the header source,
# so the body cannot also come from stdin (-d @- with a heredoc here sends an
# empty body and no token - verified broken).
BODY=$(cat <<EOF
{
  "schema_version": 1,
  "device_id": "$DEVICE_ID",
  "agent_version": "0.1.0",
  "observed_at": "$NOW",
  "boot_id": "$BOOT_ID",
  "host": {
    "hostname": "$(hostname -s)",
    "os": "$(. /etc/os-release && echo "${PRETTY_NAME:-Linux}")",
    "architecture": "$(uname -m)",
    "kernel": "$(uname -r)",
    "uptime_seconds": $(cut -d. -f1 /proc/uptime)
  },
  "services": [
    {"name": "sshd", "status": "$SSH_STATUS"}
  ]
}
EOF
)

printf 'X-Device-Token: %s\n' "$(cat "$CONF/token")" |
curl -fsS --max-time 15 -H @- -H 'Content-Type: application/json' -d "$BODY" "$URL/heartbeat"
```

Add the checks your Pi actually runs the same way (`systemctl is-active <unit>`, or a real
functional check — e.g. `dig @localhost example.com` for the Pi-hole Pi, not just
"is pihole-FTL running"). The evaluator needs **two** consecutive failures before it alerts,
so transient blips stay quiet.

`homelab-heartbeat.service`

```ini
[Unit]
Description=Spire heartbeat
[Service]
Type=oneshot
ExecStart=/usr/local/bin/homelab-heartbeat.sh
```

`homelab-heartbeat.timer`

```ini
[Unit]
Description=Spire heartbeat timer
[Timer]
OnBootSec=60
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
```

## 4. Role: trivy — daily scan, findings shipped

`roles/trivy/tasks/main.yml`

```yaml
- name: Trivy architecture mapping
  ansible.builtin.set_fact:
    trivy_arch: "{{ {'aarch64': 'ARM64', 'armv7l': 'ARM', 'x86_64': '64bit'}[ansible_facts['architecture'] | default('aarch64')] }}"
    # the asset names carry this casing - lowercase 404s (verified against the v0.77.0 release)

- name: Download Trivy
  ansible.builtin.get_url:
    url: "https://github.com/aquasecurity/trivy/releases/download/v{{ trivy_version }}/trivy_{{ trivy_version }}_Linux-{{ trivy_arch }}.deb"
    dest: /tmp/trivy.deb
    mode: "0644"

- name: Install Trivy
  ansible.builtin.apt:
    deb: /tmp/trivy.deb
  notify: clean trivy deb

- name: State directory
  ansible.builtin.file:
    path: /var/lib/homelab-agent
    state: directory
    owner: root
    mode: "0755"

- name: Scan and shipper script
  ansible.builtin.copy:
    src: files/homelab-trivy.sh
    dest: /usr/local/bin/homelab-trivy.sh
    mode: "0755"

- name: Units
  ansible.builtin.copy:
    src: "{{ item }}"
    dest: "/etc/systemd/system/{{ item | basename }}"
  loop: [files/homelab-trivy.service, files/homelab-trivy.timer]
  notify: reload systemd

- name: Enable the daily scan
  ansible.builtin.systemd:
    name: homelab-trivy.timer
    enabled: true
    state: started

# One scan now, not at the next 04:00 - the deployment proves scanner,
# report, token and schema in one go. Minutes on a Pi; the first run also
# fetches Trivy's vulnerability DB. (The command fails the run on a
# nonzero exit - a failed scan still ships as status error.)
- name: Run the first scan and ship it
  ansible.builtin.command: /usr/local/bin/homelab-trivy.sh

handlers:
  - name: clean trivy deb
    ansible.builtin.file: {path: /tmp/trivy.deb, state: absent}
  - name: reload systemd
    ansible.builtin.systemd: {daemon_reload: true}
```

`roles/trivy/files/homelab-trivy.sh`

```bash
#!/usr/bin/env bash
# Daily: scan the filesystem, ship the findings. A scan that failed is reported as
# status "error" — Spire then resolves NOTHING from it (spec 5.4).
set -uo pipefail
CONF=/etc/homelab-agent
URL="$(cat "$CONF/url")"
DEVICE_ID="$(cat "$CONF/device-id")"
OUT=/var/lib/homelab-agent/trivy.json

if trivy fs --scanners vuln --format json --output "$OUT" /; then
  STATUS=ok
else
  STATUS=error   # partial or failed: findings may be incomplete, do not let it resolve anything
fi

SCAN_ID="scan-$(date +%s)"
OBSERVED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# The payload is built on disk, never as a command-line argument: a real
# scan's findings outgrow the kernel's 128 KiB per-argument limit (E2BIG —
# seen on a real Pi: 1663 packages, findings > 128 KiB, and curl shipped an
# empty body for a 400). jq reads the report from the file; an unusable
# report ships as the failure itself, never as a false "ok" that would
# resolve findings (spec 5.4).
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

if [ -s "$OUT" ] && jq -e '(.Results | length) > 0' "$OUT" >/dev/null 2>&1; then
  jq -c -n \
    --arg device "$DEVICE_ID" --arg scan "$SCAN_ID" --arg observed "$OBSERVED" --arg status "$STATUS" \
    --slurpfile report "$OUT" \
    '{schema_version: 1, device_id: $device, scan_id: $scan, observed_at: $observed,
      target: "filesystem", status: $status,
      findings: [$report[0].Results[]?.Vulnerabilities[]? | {
        vulnerability_id: .VulnerabilityID,
        package: .PkgName,
        installed_version: .InstalledVersion,
        fixed_version: (.FixedVersion // ""),      # never invent a fix
        severity: .Severity,
        url: .PrimaryURL,
        aliases: (.Aliases // [])
      }]}' > "$TMP"
else
  jq -c -n \
    --arg device "$DEVICE_ID" --arg scan "$SCAN_ID" --arg observed "$OBSERVED" \
    '{schema_version: 1, device_id: $device, scan_id: $scan, observed_at: $observed,
      target: "filesystem", status: "error", findings: []}' > "$TMP"
fi

printf 'X-Device-Token: %s\n' "$(cat "$CONF/token")" |
curl -fsS --max-time 300 -H @- -H 'Content-Type: application/json' -d @"$TMP" "$URL/trivy"
```

`homelab-trivy.service` / `.timer`

```ini
[Unit]
Description=Spire Trivy scan
[Service]
Type=oneshot
ExecStart=/usr/local/bin/homelab-trivy.sh
```

```ini
[Unit]
Description=Daily Trivy scan
[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=1800
[Install]
WantedBy=timers.target
```

Notes:

- A full-root `trivy fs` scan on a Pi takes minutes and some RAM — fine overnight, but on the
  **Docker runner** also scan the images in use (`trivy image <ref>`) and ship them with a
  different `target` (e.g. `image:<name>`); findings only resolve within the same target.
- `scan_id` must be unique per scan — the timestamp recipe above is enough; the agent will
  use proper UUIDs later.
- Trivy's DB updates on first run; if the DB update fails the scan errors and Spire keeps
  every open finding — exactly the behaviour the spec demands.

## 5. Role: auth_events — access-log monitoring

The journald tail that turns authentication, session and service-state messages into
Spire security events. What lands in the portal is the per-device **access timeline**:
who logged in (user), from where (source IP), when (the event's own timestamp — not the
batch's), and whether a pattern is worth a look.

### 5.1 The prerequisite that bites: make the journal persistent

Raspberry Pi OS ships a **volatile** journal — `Storage=volatile` in
`/usr/lib/systemd/journald.conf.d/40-rpi-volatile-storage.conf`. The journal lives in
RAM and is gone at every reboot — including a weekly upgrade reboot — so the access
history dies before Spire sees most of it. (Verified against Debian 13 "trixie",
2026-12-23; the Raspberry Pi maintainers confirm the same fix in
raspberry-pi/trixie-feedback#55.) On plain Debian the journal is persistent by default
and the drop-in below is a no-op.

`roles/auth_events/tasks/main.yml` (abridged — the rest is the config check, the file
copies and the run-once assert, same shape as the trivy role):

```yaml
- name: Persistent journal directory
  ansible.builtin.file:
    path: /var/log/journal
    state: directory
    owner: root
    group: systemd-journal
    mode: '2755'

# copy does not create parents, and trixie does not ship this one.
- name: journald drop-in directory
  ansible.builtin.file:
    path: /etc/systemd/journald.conf.d
    state: directory
    owner: root
    mode: '0755'

- name: journald drop-in - persistent storage
  ansible.builtin.copy:
    content: |
      [Journal]
      Storage=persistent
    dest: /etc/systemd/journald.conf.d/95-persistent.conf   # /etc wins over the RPi drop-in
    owner: root
    mode: '0644'
  register: journald_dropin

# Inline, not a handler: the flush and the assert must see the restart's result.
- name: Restart journald - only when the drop-in changed
  ansible.builtin.systemd:
    name: systemd-journald.service
    state: restarted
  when: journald_dropin.changed

- name: Flush the runtime journal to the persistent store
  ansible.builtin.command: journalctl --flush
  changed_when: false

- name: Check the persistent journal has entries
  ansible.builtin.find:
    paths: /var/log/journal
    patterns: '*.journal*'
    recurse: true
  register: journal_files

- name: Assert the journal survives reboots - the history depends on it
  ansible.builtin.assert:
    that: [journal_files.matched > 0]
    fail_msg: >-
      /var/log/journal is still empty: journald is not persisting. Check
      systemd-analyze cat-config systemd/journald.conf for a Storage= line
      that wins over this drop-in, then re-run.
```

### 5.2 The transform

The patterns live in their own file and are pinned by a fixture test — real journal
lines in, expected events out — because a regex that silently stops matching means
the history quietly stops. They were verified against trixie's wording (sshd, sudo,
systemd-logind, 2026-12-23) and match on the message only: the journal identifier
changes across OpenSSH versions (`sshd` vs `sshd-session`), the wording does not.

Two field names bite harder than any pattern, and both cost a debugging afternoon
on a real box before the fixture pinned the class of bug: journalctl's JSON names
the message **`MESSAGE`** — an older recipe here read `_MESSAGE`, a key journalctl
never emits, and collected nothing, silently — and the clock is
**`__REALTIME_TIMESTAMP`**, not the `__REALTIMESTAMP` that recipe also invented.
The transform reads both message keys; everything else is pinned against a real
Pi's live journal: 208 events from one boot, with correct users, sources and
timestamps.

`roles/auth_events/files/auth-events.jq`

```jq
# journal line -> Spire security event (one compact JSON object per line).
#
# Field names verified against journalctl -o json on Debian 13 "trixie"
# (systemd 257, 2026-12-23): the message arrives as MESSAGE (older journalctl
# and some tools say _MESSAGE - both are accepted), the clock as
# __REALTIME_TIMESTAMP, the entry number as __SEQNUM (added in systemd 254;
# the monotonic timestamp is the fallback). The guide's original recipe read
# _MESSAGE and __REALTIMESTAMP - neither key exists in journalctl's JSON
# output, which is why it collected nothing, silently.
#
# Message patterns verified against the same box's journal: sshd (OpenSSH
# 9.x logs as sshd-session - the wording is what stays stable), sudo 1.9.x
# (no "sudo:" prefix, no TTY field; the classic format still matches for
# older distros), systemd-logind session opens, the ssh PAM stack's session
# closes. Pinned by scripts/test-auth-events.sh: a pattern edit that breaks
# detection fails there, not on a Pi at 3 a.m.
#
# event_id = boot + seqnum + message fingerprint: distinct across reboots,
# stable across re-reads, so a spooled retry dedupes on the server instead
# of writing a second record. (An older recipe hashed the message with
# @base64 - that emits +/= and the server's event_id validator rejects them.)
#
# observed_at is the entry's own moment, not the batch's: the timeline is
# only truthful when every event carries its own time.
#
# $boot is passed by homelab-auth-events.sh (--arg boot <boot_id>).

def msg($e): ($e.MESSAGE // $e._MESSAGE // "");
def epoch_us($e): ($e.__REALTIME_TIMESTAMP | tonumber? // 0);
def seq($e): (($e.__SEQNUM // $e.__MONOTONIC_TIMESTAMP) | tonumber? // 0);
def ev($entry; $type; $sev; $extra):
  { event_id: ("evt-" + $boot[0:8] + "-" + (seq($entry) | tostring) + "-" +
               (msg($entry) | @base64 | gsub("[+/=]"; "") | .[0:8])),
    event_type: $type,
    severity: $sev,
    source: "journald",
    observed_at: ((epoch_us($entry) / 1000000) | todate),
    payload: ($extra + { message: msg($entry) }) };

select(msg(.) != "")
| . as $entry
| msg(.) as $m
| if    ($m | test("^Accepted (publickey|password|keyboard-interactive) for \\S+ from \\S+ port [0-9]+"))
        then ($m | capture("^Accepted (?<method>publickey|password|keyboard-interactive) for (?<user>\\S+) from (?<ip>\\S+) port (?<port>[0-9]+)")) as $c
             | ev($entry; "ssh.login_success"; "info"; { user: $c.user, src_ip: $c.ip, src_port: ($c.port | tonumber), method: $c.method })
  elif  ($m | test("^Failed (password|publickey|keyboard-interactive[^ ]*) for (invalid user )?\\S+ from \\S+"))
        then ($m | capture("^Failed (?<method>password|publickey|keyboard-interactive[^ ]*) for (?:(invalid|authenticating) user )?(?<user>\\S+) from (?<ip>\\S+)")) as $c
             | ev($entry; "ssh.login_failed"; "warning"; { user: $c.user, src_ip: $c.ip, method: $c.method })
  elif  ($m | test("^Maximum authentication attempts exceeded for (invalid user )?\\S+ from \\S+"))
        then ($m | capture("^Maximum authentication attempts exceeded for (?:invalid user )?(?<user>\\S+) from (?<ip>\\S+)")) as $c
             | ev($entry; "ssh.login_failed"; "warning"; { user: $c.user, src_ip: $c.ip })
  elif  ($m | test("^Invalid user \\S+ from \\S+"))
        then ($m | capture("^Invalid user (?<user>\\S+) from (?<ip>\\S+)")) as $c
             | ev($entry; "ssh.login_failed"; "warning"; { user: $c.user, src_ip: $c.ip, method: "preauth" })
  # sudo 1.9.x on trixie drops the "sudo:" prefix and the TTY field; the
  # classic format still matches for older distros. ansible's become
  # plumbing (BECOME-SUCCESS) is not a command someone chose to run - it
  # buries the timeline in noise (navi: 621 of 1863 sudo records) - so the
  # select() below drops it; adjust the marker if your automation wraps
  # commands differently.
  elif  ($m | test("^sudo: (?<user>\\S+) : TTY=\\S+ ; PWD=\\S+ ; USER=\\S+ ; COMMAND=.+$"))
        then ($m | capture("^sudo: (?<user>\\S+) : TTY=(?<tty>\\S+) ; PWD=(?<pwd>\\S+) ; USER=(?<as_user>\\S+) ; COMMAND=(?<command>.+)$")) as $c
             | select($c.command | test("BECOME-SUCCESS") | not)
             | ev($entry; "sudo.command"; "notice"; { user: $c.user, as_user: $c.as_user, command: $c.command, tty: $c.tty, pwd: $c.pwd })
  elif  ($m | test("^\\s*(?<user>\\S+) : PWD=\\S+ ; USER=\\S+ ; COMMAND=.+$"))
        then ($m | capture("^\\s*(?<user>\\S+) : PWD=(?<pwd>\\S+) ; USER=(?<as_user>\\S+) ; COMMAND=(?<command>.+)$")) as $c
             | select($c.command | test("BECOME-SUCCESS") | not)
             | ev($entry; "sudo.command"; "notice"; { user: $c.user, as_user: $c.as_user, command: $c.command, pwd: $c.pwd })
  elif  ($m | test("^sudo: \\S+ : [0-9]+ incorrect password attempt"))
        then ($m | capture("^sudo: (?<user>\\S+) : [0-9]+ incorrect password attempt")) as $c
             | ev($entry; "sudo.login_failed"; "warning"; { user: $c.user })
  # systemd-logind opens the session; the ssh PAM stack closes it. The
  # scope-unit lines ("Started session-N.scope - ...") fall through to
  # service.changed - they are state changes too, and journald's wording
  # for them drifts between systemd versions, so sessions ride logind's.
  elif  ($m | test("^New session [0-9]+ of user [A-Za-z0-9_-]+\\.$"))
        then ($m | capture("^New session (?<id>[0-9]+) of user (?<user>[A-Za-z0-9_-]+)\\.$")) as $c
             | ev($entry; "session.opened"; "info"; { session_id: ($c.id | tonumber), user: $c.user })
  elif  ($m | test("^pam_unix\\(sshd:session\\): session closed for user [A-Za-z0-9_-]+$"))
        then ($m | capture("^pam_unix\\(sshd:session\\): session closed for user (?<user>[A-Za-z0-9_-]+)$")) as $c
             | ev($entry; "session.closed"; "info"; { user: $c.user })
  elif  ($m | test("Failed to start \\S+"))
        then ($m | capture("Failed to start (?<unit>.+?)\\.?$")) as $c
             | ev($entry; "service.failed"; "error"; { unit: $c.unit })
  elif  ($m | test("^(Started|Stopped) .+\\.$"))
        then ($m | capture("^(?<state>Started|Stopped) (?<description>.+)\\.$")) as $c
             | ev($entry; "service.changed"; "info"; { description: $c.description })
  else empty end
```

What it captures, and why the severities sit where they do:

| Event type | Source message (trixie) | Severity |
|---|---|---|
| `ssh.login_success` | `Accepted publickey for USER from IP port P ssh2: ...` | info |
| `ssh.login_failed` | `Failed password/publickey ... for [invalid user] USER from IP`, `Invalid user USER from IP`, `Maximum authentication attempts exceeded ...` | warning |
| `sudo.command` | `sudo: USER : TTY=... ; PWD=... ; USER=root ; COMMAND=...` — or, on sudo 1.9.x (trixie): `  USER : PWD=... ; USER=root ; COMMAND=...` (no prefix, no TTY). Ansible's `BECOME-SUCCESS` plumbing is filtered: it is automation, not a command someone chose to run. | notice |
| `sudo.login_failed` | `sudo: USER : N incorrect password attempt(s)` | warning |
| `session.opened` | `New session N of user USER.` (systemd-logind) | info |
| `session.closed` | `pam_unix(sshd:session): session closed for user USER` | info |
| `service.failed` | `Failed to start UNIT.` | error |
| `service.changed` | `Started/Stopped UNIT - DESCRIPTION.` (systemd 254+ wording; the older `Started DESCRIPTION.` also matches) | info |

The portal's flag column then reads the patterns off the stored events: failed auth,
a success right after failures from the same source (a brute force that worked), a
login as root, severity at or above warning. Evidence, not verdicts — an IP is not
an identity, and a quiet night is not a clean one (spec §5.7).

### 5.3 The tail-and-ship script

`roles/auth_events/files/homelab-auth-events.sh`

```bash
#!/usr/bin/env bash
# Tail journald into Spire security events - the access-log bridge.
#
# Incremental: --cursor-file keeps our place in the journal. Durable: new batches
# land in a spool first, so a server outage delays delivery instead of losing the
# evidence, and the spool replays oldest-first when the server answers again.
# Capped: the spool holds at most SPOOL_MAX batches; past that the oldest are
# dropped and the loss is logged (journal + a counter file), never silent.
# Idempotent: event ids carry boot + seqnum, so a re-read or a replayed batch
# dedupes on the server instead of doubling a record.
#
# The token rides curl's stdin as the header source - never in the process list.
set -uo pipefail
CONF=/etc/homelab-agent
LIB=/usr/local/lib/homelab-agent
URL="$(cat "$CONF/url")"
DEVICE_ID="$(cat "$CONF/device-id")"
STATE=/var/lib/homelab-agent
CURSOR="$STATE/auth.cursor"
SPOOL="$STATE/spool"
JQ="$LIB/auth-events.jq"
MAX_BATCH=250     # the server's cap per POST
SPOOL_MAX=200     # ~50k events held; past this the oldest go (logged)
failed=0

mkdir -p "$SPOOL"

# ---- collect: everything new in the journal ---------------------------------
# -b keeps a first run bounded to the current boot (a fresh device carries weeks
# of journal, and older boots are not the story); the cursor keeps later runs
# incremental across reboots and rotations.
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
if ! journalctl -b --cursor-file "$CURSOR" -o json --no-pager |
     jq -c -f "$JQ" --arg boot "$(cat /proc/sys/kernel/random/boot_id)" > "$TMP"; then
  logger -t homelab-auth-events "collect failed - journal read or transform; check $JQ"
  exit 1
fi

# ---- spool: chunks of at most MAX_BATCH events -------------------------------
# Names start with EPOCHREALTIME, so the directory sorts in arrival order.
total=$(grep -c '' "$TMP" || true)
idx=0
while [ "$idx" -lt "$total" ]; do
  end=$((idx + MAX_BATCH)); [ "$end" -gt "$total" ] && end=$total
  sed -n "$((idx + 1)),${end}p" "$TMP" > "$SPOOL/$EPOCHREALTIME.$idx.jsonl"
  idx=$end
done

# ---- rotation: the spool holds at most SPOOL_MAX batches ---------------------
# Oldest out first - and it says so (spec 11: never silently claim complete history).
shopt -s nullglob
files=("$SPOOL"/*.jsonl)
if [ "${#files[@]}" -gt "$SPOOL_MAX" ]; then
  dropped=$(cat "$SPOOL/dropped" 2>/dev/null || echo 0)
  for ((i = 0; i < ${#files[@]} - SPOOL_MAX; i++)); do
    logger -t homelab-auth-events "spool overflow: dropped ${files[i]} - the queue is full"
    rm -f "${files[i]}"
    dropped=$((dropped + 1))
  done
  printf '%s\n' "$dropped" > "$SPOOL/dropped"
fi

# ---- deliver: oldest batch first; stop at the first failure ------------------
# 429 or a 5xx: the server is busy or broken - keep the queue, the timer retries
# (natural backoff). A 4xx: our payload is wrong and retrying cannot fix it -
# drop the batch and log why. Either way the run ends nonzero when something did
# not ship, so the unit stays visibly honest.
for f in "$SPOOL"/*.jsonl; do
  events=$(jq -c -s '.' "$f" 2>/dev/null) || {
    logger -t homelab-auth-events "dropping corrupt batch $f"
    rm -f "$f"
    continue
  }
  body=$(jq -c -n \
    --arg device "$DEVICE_ID" \
    --arg observed "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson events "$events" \
    '{schema_version: 1, device_id: $device, observed_at: $observed, events: $events}')
  code=$(printf 'X-Device-Token: %s\n' "$(cat "$CONF/token")" |
    curl -sS --max-time 30 -o /dev/null -w '%{http_code}' \
      -H @- -H 'Content-Type: application/json' -d "$body" "$URL/events" 2>/dev/null) || code=000
  case "$code" in
    2*) rm -f "$f" ;;
    429|5*) failed=1; break ;;
    *) logger -t homelab-auth-events "batch $f rejected (HTTP $code) - dropping"; rm -f "$f"; failed=1 ;;
  esac
done

exit "$failed"
```

`homelab-auth-events.service` (oneshot) + `homelab-auth-events.timer`:

```ini
[Unit]
Description=Spire access-log timer
[Timer]
OnBootSec=60
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
```

Every 60 s, like the heartbeat: spec §6 says forward important events promptly, and
the server's per-device rate limits absorb the cadence. The role also ships one batch
during the deploy run and asserts it arrived — same proof pattern as the heartbeat
and the Trivy scan.

### 5.4 Why it is shaped this way

- **Incremental.** `journalctl --cursor-file` reads only what is new. The first run
  uses `-b` (current boot only), so a fresh device backfills its own history instead
  of weeks of journal.
- **Durable.** The cursor advances when journalctl *reads*, not when the server
  *receives* — so new batches land in a spool first and are delivered oldest-first,
  one request per ≤250-event chunk. A server outage delays delivery; it does not
  lose the evidence. This is the spec's local-queue requirement in its smallest
  honest form.
- **Idempotent.** `event_id` = boot prefix + `__SEQNUM` + a message fingerprint.
  Re-reads and replayed batches dedupe on the server.
- **Capped.** The spool holds at most 200 batches; past that the oldest are dropped
  *and logged*. Retention is three-layered: journald rotates itself (`SystemMaxUse`,
  default 10% of the filesystem), the spool caps, and the server expires security
  events after 180 days (`retention.security_event_days` in `secrets.yml`).
- **Attribution.** `user` and `src_ip` in the payload are how one account's activity
  is told apart from another's on the timeline — an agent running as its own user
  (spec §5.7/§6) shows up as itself, not as a mystery.

### 5.5 Honest limits (the agent in spec §11 fixes all of them)

- Pattern matching, not structured parsing: good enough to see SSH brute force, sudo
  usage and session history; not a SIEM.
- Spool-overflow drops are recorded on the device (journal + `spool/dropped` counter),
  not shipped to Spire — check after a long outage.
- A journal vacuumed past the cursor makes the next run re-read what remains — the
  server dedupes, so a re-read costs bandwidth, never a double record.

## 6. Run and verify

```bash
cd spire-pi-setup
ansible-playbook -i inventory.ini site.yml --ask-vault-pass
```

Then in the Spire portal (signed in):

- **Overview** — all four devices show `online`, with OS, architecture and agent version.
- Stop one Pi (or its network): within ~3 minutes it turns `stale` and a
  `device_unreachable` alert appears. Power it back on: two heartbeats later it recovers.
- **Device page** — the latest heartbeat with its drift flag, the `sshd` check result, and the
  latest Trivy scan with findings, installed vs. fixed versions — the deploy run ships one
  scan immediately; the timer keeps it daily.
- **Access timeline** (the device page's lead section, and the cross-device
  `/timeline.php`) — try `ssh` into a Pi with a wrong password once, then a correct
  one: within a minute, `ssh.login_failed` (warning, flagged) and `ssh.login_success`
  appear with user, source IP and their own timestamps. The flag column reads the
  patterns: failures from one source followed by a success are flagged **brute force
  succeeded** — the classic compromise shape — and a success from an address the device
  has never seen is flagged **new source**. That pair five minutes apart is exactly the
  demo `docs/onboard-a-device.ipynb` walks through. The per-device timeline page
  (`/timeline.php?d=<key>`) adds filters (event type, source address, time window,
  flagged-only) and hour-of-day + by-type charts drawn by the vendored, pinned d3:
  a login at 03:00 lights up the night, and a quiet night is labelled as
  possibly-a-gap, never silently quiet.

## 7. Hardening notes

- **Outbound only.** No inbound ports, no port forwarding, no VPN needed for monitoring.
- **Tokens** live in `/etc/homelab-agent/token` (root, 0600) and in ansible-vault. Rotate
  per device any time; the old token dies immediately.
- **Least privilege.** The bridge scripts need root only for journald access. The future
  agent will split privileged collection into narrow helpers (spec §11) — do not grant the
  agent the Docker socket "because one collector needs it".
- **Hermes (pi-hermes-01)** is a high-value control plane (spec §6). The access log ships
  on it like everywhere else — a read-only journald read adds no surface — but until its
  health/status interface is settled, no extra *service checks*. Its own Linux user gives
  the agent an identity on the timeline: its logins and gateway lifecycle arrive tagged
  `user=hermes`, told apart from yours (spec §5.7 — attribution by account, not by a
  special channel). Its development setup stays off-limits to this tooling.
- **Rotation is three-layered.** journald rotates itself (`SystemMaxUse`, default 10% of
  the filesystem — and §5.1's persistent journal makes the history survive reboots); the
  device spool caps at 200 batches (oldest dropped *and logged*); the server expires
  security events after 180 days (`retention.security_event_days` in `secrets.yml`).
  Tune after measuring actual volume.
- **Router/firewall telemetry** (DHCP leases, allow/deny, port-forward changes) is a phase-5
  concern: syslog relay on the LAN, normalized over HTTPS. Not part of this guide yet.