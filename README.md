# Spire

Self-hosted observability and security for your homelab. Small Linux agents on your devices
report heartbeats, service health, inventory, Trivy findings and security events **outbound**
to one central PHP/MySQL portal. No inbound ports on your devices, no VPN required, no
packet capture — a small, reliable control plane that answers three questions:

1. **Is the infrastructure healthy?** Device heartbeats, service checks, container health.
2. **What needs patching?** Software inventory, Trivy findings, installed vs. fixed versions.
3. **What happened?** A timestamped history of authentication, system and container events.

The full roadmap and design lives in [spec/spec.md](spec/spec.md). This repository currently
implements the **backend core**: the secure ingestion API, the alert evaluator, the device
registry, and a minimal portal — the first two phases of the spec's roadmap.

## Features

**Working today**

- **Device ingestion API** (`/api/v1/…`): heartbeat, metrics, inventory (packages, containers,
  runtimes), service checks, security events, Trivy scans. Every payload is strictly validated,
  versioned (`schema_version: 1`) and **idempotent** — queued replays after an outage never
  duplicate records (unique event IDs, scan IDs, `(device, observed_at)` keys).
- **Per-device credentials**: provisioning issues a one-time 192-bit token; only its SHA-256
  is stored. Tokens rotate and revoke per device, independently. One device can never
  impersonate another.
- **Rate limiting** per device (always on) and per-IP login throttling (configurable).
- **Alert evaluator**: nine rules (spec §10) — device unreachable, service down, SSH
  brute force, unknown successful login (**once per source**: a returning address is
  known, not news), disk space, CPU, temperature (per-device ceilings), critical and
  high vulnerabilities (**only while a fix exists** — an alert is an action item;
  findings without a fix stay in the findings view and the daily digest) — one open
  alert per rule + device, recovery with hysteresis. Alerts mail the admin account through PHP `mail()` (no
  SMTP client, no dependency) with bounded retry, and a daily digest summarizes once
  a day. The delivery record exists even when mail() refuses, because the record is
  the truth either way.
- **Software & container inventory** with last-known state; Trivy findings with installed
  and fixed versions — a fix is never invented when the scanner reports none, and findings
  resolve **only** through a successful comparable scan.
- **Access timeline**: per-device history of SSH, sudo, session and service events —
  every event with its own timestamp, user and source IP — flagged for the known
  attack patterns: failed authentication, a brute force that succeeded, root logins,
  a new source address, high severity. Evidence, not verdicts (spec §5.7): an IP is
  not an identity, and a quiet night is not a clean one. The page leads with a
  one-line **gist** (counts by event kind); sudo commands get their own column —
  every command in full; and back-to-back failed logins from one source collapse
  into one run row, while the API and the database keep every event.
  `/timeline.php` is per device: filter by event type, source address and time
  window, with hour-of-day and by-type charts drawn by a vendored, pinned d3
  (no CDN — the CSP is `default-src 'self'`). A quiet hour is labelled as
  possibly-a-gap, never silently quiet.
- **Portal**: signed-in overview (device state, active alerts, a **what you can fix**
  list — open findings with a known fix, the rest behind a toggle — resolved counts,
  recent events),
  per-device detail pages (the access timeline leads — sudo commands in full — then
  heartbeats with clock-drift flag,
  services, metrics, containers, findings, alert history), dark/light UI, **version in the
  footer of every page**,
  responsive on phones and desktops (tables swipe instead of squashing, touch-sized buttons),
  and a **Remove device** button — a removed device leaves the portal list, its data stays
  for the record.
- **Admin account from `secrets.yml`**: the portal has exactly one account —
  `production.admin_email` + `production.admin_password_hash`. No user table, no OAuth,
  no signup. CSRF-protected sessions, server-side session death on logout.
- **Local mirror**: one `docker compose` stack (Apache + PHP 8.5 + MariaDB) that mirrors
  production, with PHPUnit and an HTTP smoke test.
- **One-command deploy**: tests → build → FTPS upload → migrate → verify, from laptop to
  your server, with guard rails that refuse to ship secrets into the web root.

**Planned (see spec and [progress.md](progress.md))**

- The Python `homelab-agent` package with systemd units and a durable local queue
  (spec §11). Until then, devices report via the cron/Ansible bridge in
  [docs/pi-integration.md](docs/pi-integration.md).
- The alert rules whose data has no collector yet (container health, new accounts,
  listening ports, router events — spec §10, phases 4–5). The digest and the
  event/metric-driven rules landed 2026-12-23.
- Patch dashboard UI with acknowledge/accept-risk workflow; router, Pi-hole and DHCP
  telemetry; Wazuh proof-of-concept decision (spec phases 3–6).

## Architecture

```text
  your devices (Pis, Linux PCs)                your server
  ┌──────────────────────────┐         ┌───────────────────────────────┐
  │ heartbeat / metrics /    │  HTTPS  │ PHP ingestion API (validated, │
  │ inventory / trivy /      │ ──────► │ rate-limited, idempotent)     │
  │ security events          │ outbound│ MySQL (UTC, indexed)          │
  │ (agent or cron bridge)   │         │ alert evaluator + retention   │
  └──────────────────────────┘         │ portal (signed-in dashboard)  │
                                       └───────────────────────────────┘
```

Devices only ever talk outbound. The portal never exposes MySQL or any device socket.
Code and `secrets.yml` live **above** the web root; only `public/` is served.

## Quick start (local mirror)

Prerequisites: Docker with Compose. Nothing else — no local PHP, no local MySQL.

```bash
cd backend
./run.sh            # macOS/Linux: Apache + PHP 8.5 + MariaDB, migrated
.\run.ps1           # Windows: same, dependencies built in a composer container
```

- Portal: <http://localhost:18081/> — locally, `/dev-login.php` signs in without a password
  (it refuses in production).
- API health: <http://localhost:18081/api/v1/health>
- Stop: `./run.sh down` / `.\run.ps1 down`

Ports 18081/33082 — they stay out of the way of other local stacks.

## Test

```bash
./test.sh           # PHPUnit in the production mirror + HTTP smoke test
.\test.ps1          # same in PowerShell
./test.sh --filter TrivyTest    # PHPUnit args pass through
```

The smoke test walks the real HTTP path: auth refusal, secrets denial, portal gating,
CSRF enforcement, a full device round trip (provision → report → revoke), and session death.

## Deploy

One command, laptop to your server (FTPS, certificate-verified, credentials never printed):

```bash
./deploy.sh              # full deploy: test → build → upload → migrate → verify
./deploy.sh --dry-run    # show what would be uploaded, change nothing
.\deploy.ps1             # same in PowerShell (needs lftp: choco install lftp)
```

Windows note: the choco lftp build carries no CA bundle of its own, and without one every
transfer fails certificate verification. `deploy.ps1` therefore uses Git for Windows'
bundled `ca-bundle.crt` — or set `SPIRE_LFTP_CA_FILE` to any PEM bundle. Verification is
never skipped.

Before the first deploy, set the admin password in `backend/secrets.yml`:

```bash
docker compose exec web php -r "echo password_hash('your-password', PASSWORD_DEFAULT);"
# paste the result into production.admin_password_hash
```

The deploy scripts **refuse** to ship without it — a portal without an admin is not a portal.

Remote layout (the FTP user lands in the account root; the domain serves its `public/`):

```text
<account root>/<domain>/
├── public/                 ← web root: api/, assets/, portal pages
├── src/  vendor/  migrations/  bin/
└── secrets.yml             ← chmod 600, never under public/
```

## Configuration: `secrets.yml`

`backend/secrets.yml` is gitignored and the **single source of truth**. Copy
`secrets.yml.sample` and fill it in. Key values:

| Key | What |
|---|---|
| `production.admin_email` + `production.admin_password_hash` | the portal's one admin account |
| `production.service_key` | deploy scripts and cron; acts as admin, never leaves your machines |
| `app.encryption_key` | session-CSRF HMAC key |
| `database.*` | connection + `spire_` table prefix |
| `ftp.*` | deploy target |
| `local:` | docker mirror overrides (applied only when `SPIRE_ENV=local`) |

## Integrating a device

1. Provision (admin side, service key):

   ```bash
   curl -X POST -H "X-API-Key: $SERVICE_KEY" -H 'Content-Type: application/json' \
        -d '{"name":"pi-dns-01","role":"dns"}' \
        https://spire.example.com/api/v1/admin/devices
   # → {"device_key":"pi-dns-01-a1b2","token":"<48 hex chars>"}   shown once
   ```

2. On the device, report with that token (`X-Device-Token`). The full Ansible + Trivy +
   heartbeat + access-log tutorial for Raspberry Pis:
   [docs/pi-integration.md](docs/pi-integration.md).

Rotate or remove anytime — in the portal, click **Remove device** on the device's page (the
device leaves the list; its data stays for the record), or by API:

```bash
curl -X POST -H "X-API-Key: $SERVICE_KEY" .../api/v1/admin/devices/<key>/rotate
curl -X DELETE -H "X-API-Key: $SERVICE_KEY" .../api/v1/admin/devices/<key>
```

For test junk you want erased completely (not just hidden), purge it — device and all its data:

```bash
curl -X DELETE -H "X-API-Key: $SERVICE_KEY" .../api/v1/admin/devices/<key>/purge
```

## Security notes

- **No anonymous endpoints.** Every API request carries a credential: `/health` needs any of
  them; `production.api_key` is read-only (health + admin reads, never writes); ingestion needs
  the device's own token; admin writes and migrations need the service key or a portal sign-in
  with CSRF. Failed portal logins are throttled per IP (20/hour by default).
- HTTPS only in production; HSTS, `nosniff`, CSP and frame denial are set in `.htaccess`.
- Device tokens: 192 bits of randomness, SHA-256 at rest, constant-time lookups, per-device
  rate limits, strict schema validation, 8 MB body cap (16 KB per event payload),
  future-timestamp rejection.
- Idempotency everywhere: event IDs, scan IDs and observation keys make queued replays safe.
- Portal: one admin account, HttpOnly + SameSite session cookies, CSRF echo on every browser
  write, login throttling, audit log of logins/provisions/migrations.
- `secrets.yml` sits above the web root; `.htaccess` denies dotfiles, YAML and SQL even if
  something lands in `public/` by mistake; the deploy refuses to stage secrets there.
- Retention is on by default (spec §17 values); open findings and open alerts are never expired.

## Repository layout

```text
spec/spec.md              the full roadmap and design
progress.md               step tracker — updated before each step
handover.md               state + operations pointers — read this when taking over
docs/pi-integration.md    Ansible + Trivy + heartbeat + access-log guide for the Pis
docs/onboard-a-device.ipynb  runnable tutorial: hook up any Linux device (for a smart IT friend)
backend/                  the PHP backend (this is the deployable unit)
  src/                    Config, Db, Migrator, Request/Response/Router, Sessions,
                          Devices, Ingestion, Alerts, Retention, Portal, Api
  migrations/             schema, applied once in name order
  public/                 web root: portal pages + api/ front controller
  bin/                    migrate, secret reader, evaluate-alerts, rollup, expire
  tests/                  PHPUnit against a disposable database
  docker/ + compose       the local mirror of production
  run/test/deploy .sh+.ps1
```

## Versioning

Every page footer shows the running version (`Spire vX.Y.Z`), and `/api/v1/health` reports
it too — so you can always tell what is deployed. The version lives in `src/Api.php`.