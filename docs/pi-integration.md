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
| access-log monitoring | SSH/sudo/systemd messages turned into security events | `POST /api/v1/events` |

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
# seen on navi: 1663 packages, findings > 128 KiB, and curl shipped an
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

`roles/auth_events/files/homelab-auth-events.sh`

```bash
#!/usr/bin/env bash
# Turn journal messages (ssh, sudo, systemd) into Spire security events.
# --cursor-file makes the run incremental: nothing is read twice, nothing is lost
# between runs (journal keeps the window; the cursor keeps our place).
set -uo pipefail
CONF=/etc/homelab-agent
URL="$(cat "$CONF/url")"
DEVICE_ID="$(cat "$CONF/device-id")"
CURSOR=/var/lib/homelab-agent/auth.cursor

BATCH=$(journalctl --cursor-file "$CURSOR" -o json --no-pager 2>/dev/null |
  jq -c '
    select(._MESSAGE != null) |
    (if    ._MESSAGE | test("Failed password|Invalid user")        then {t: "ssh.login_failed",  s: "warning"}
     elif  ._MESSAGE | test("Accepted (password|publickey)")       then {t: "ssh.login_success", s: "info"}
     elif  ._MESSAGE | test("sudo:")                               then {t: "sudo.command",      s: "notice"}
     elif  ._MESSAGE | test("Failed to start")                     then {t: "service.failed",    s: "error"}
     elif  ._MESSAGE | test("(Started|Stopped|Removed) ")          then {t: "service.changed",   s: "info"}
     else empty end) as $m |
    {event_id: ("evt-" + (.__REALTIMESTAMP | tostring) + "-" + (._MESSAGE | @base64 | .[0:8])),
     event_type: $m.t, severity: $m.s, source: "journald",
     payload: {message: ._MESSAGE}}')

[ "$BATCH" = "" ] && exit 0

BODY=$(printf '[%s]' "$(echo "$BATCH" | paste -sd, -)" |
  jq -c --arg device "$DEVICE_ID" --arg observed "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
       '{schema_version: 1, device_id: $device, observed_at: $observed, events: .}')

printf 'X-Device-Token: %s\n' "$(cat "$CONF/token")" |
curl -fsS --max-time 30 -H @- -H 'Content-Type: application/json' -d "$BODY" "$URL/events"
```

Units: same oneshot/timer pattern, `OnUnitActiveSec=300` (every 5 minutes).

Honest limits of this bridge (the agent in spec §11 fixes all of them):

- One `observed_at` per batch — the original message time travels inside `payload.message`.
- `event_id` is derived from the journal's monotonic timestamp; after a reboot the counter
  restarts, so a collision window exists (the server dedupes on `device_id + event_id`, so
  the worst case is a dropped duplicate, never a double record).
- Pattern matching, not structured parsing. Good enough to see SSH brute force, sudo usage
  and service state changes; not a SIEM.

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
- **Recent security events** — try `ssh` into a Pi with a wrong password once, then a correct
  one: `ssh.login_failed` (warning) and `ssh.login_success` (info) appear with device and time.

## 7. Hardening notes

- **Outbound only.** No inbound ports, no port forwarding, no VPN needed for monitoring.
- **Tokens** live in `/etc/homelab-agent/token` (root, 0600) and in ansible-vault. Rotate
  per device any time; the old token dies immediately.
- **Least privilege.** The bridge scripts need root only for journald access. The future
  agent will split privileged collection into narrow helpers (spec §11) — do not grant the
  agent the Docker socket "because one collector needs it".
- **Hermes (pi-hermes-01)** is a high-value control plane (spec §6). Until its health/status
  interface is settled, report only the host heartbeat and sshd check for it — no extra
  surface. Its own development setup is off-limits to this tooling.
- **Router/firewall telemetry** (DHCP leases, allow/deny, port-forward changes) is a phase-5
  concern: syslog relay on the LAN, normalized over HTTPS. Not part of this guide yet.