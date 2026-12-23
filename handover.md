# Spire — handover

**State: 2026-12-23 · v1.0.0 · suite green (135 tests, 675 assertions + 27 smoke checks).**

Read in this order: [spec/spec.md](spec/spec.md) — the design; [README.md](README.md) —
the product; [progress.md](progress.md) — the build history, incidents included; this
file — what exists, how to operate it, what is next.

---

## What Spire is

Self-hosted observability and security for a small fleet. Devices report **outbound**
(HTTPS, per-device tokens) to one PHP/MySQL portal: heartbeats, service checks,
inventory, Trivy findings, security events. The portal answers three questions: is the
infrastructure healthy? what needs patching? what happened? — the last one is the
**access timeline**: who logged in, from where, when, and which patterns are worth a
look. No inbound ports on devices, no VPN, the portal never exposes MySQL or any
device socket.

## What works today

- **Ingestion API** (`/api/v1/…`): heartbeat, metrics, inventory, service-checks,
  events, trivy. Strict schema (`schema_version: 1`), **idempotent** (event IDs, scan
  IDs, `(device, observed_at)` keys), per-device rate limits (120/min, 2000/hour),
  future-skew guard (120 s), 8 MB body cap, 16 KB per-event payload cap.
- **Per-device credentials**: 192-bit tokens, SHA-256 at rest, constant-time lookups.
  Rotate, revoke, purge per device. One device can never impersonate another.
- **Alert evaluator**: device unreachable after 180 s of silence; service down after 2
  consecutive failed checks; recovery after 2 successes; dedupe per rule+device.
  Delivery is *recorded* whether mail() landed or refused — see **Alert mail** below.
- **Retention**: spec §17 defaults (security events 180 days, metrics 7 days, …).
  Open findings and open alerts are never expired — they are work, not history.
  A `retention:` block in `secrets.yml` overrides any default.
- **Portal**: signed-in overview (device state, active alerts, a **what you can fix**
  list — open findings with a known fix, the rest behind a toggle — resolved counts,
  recent events) and per-device pages, ordered most-valuable-first: **alerts** (open
  ones lead — they are the work item), then the **scan** (the digest leads with the
  fixable count), then the **access timeline** (ssh/sudo/session/service events, each
  with its own timestamp, user and source attribution, and suspicion flags — `failed
  authentication`, `brute force succeeded`, `root login`, `new source`, `high
  severity`; the preview links to the full filtered timeline), then the context —
  services (failing checks first), containers, heartbeat, metrics. Flags are evidence,
  not verdicts (spec §5.7): an IP is not an identity, and a quiet night is not a clean
  one.
- **Access timeline, per device** (`/timeline.php?d=<key>`, no key = a picker;
  `GET /admin/timeline` stays cross-device for API consumers): one device's events in
  one chronological view — filters for event type, source address, time window and
  flagged-only (plain GET params, bookmarkable) — plus hour-of-day and by-type charts
  drawn with the **self-hosted d3** (`assets/d3.min.js`, pinned 7.9.2; the CSP is
  `default-src 'self'`, so a CDN copy could never load anyway). The **new source**
  flag: a successful login from an address with no earlier sighting on that device —
  history-based, no registry needed. The event table is server-rendered and is the
  substance; the charts are the shape and vanish with JS off. A quiet hour is labelled
  as possibly-a-gap, never silently quiet.
- **Alert rules** (spec §10, nine of them): device unreachable, service down, SSH
  brute force, unknown successful login, disk space, CPU, temperature (per-device
  ceilings), critical and high vulnerabilities. An alert is an action item:
  vulnerability alerts exist only while the package has a fixable finding (owner
  decision 2026-12-23; no-fix findings stay in the findings view and the digest),
  and unknown-login alerts fire once per source. Thresholds configurable in an
  `alerts:` block of `secrets.yml`; the daily digest mails the summary once a day
  (`bin/send-digest.php`, or the piggyback — `digest_log` is the guard). The rules
  whose data has no collector yet (container health, new accounts, listening ports,
  router events) are deliberately absent: a rule over empty data would be a lie.
- **Alert mail, the reference-app way**: PHP `mail()` with a multipart/alternative body —
  no SMTP client, no dependency; the host's sendmail path delivers. Every open or
  recovery transition mails the admin account (`production.admin_email`) once and
  records the outcome in `alert_deliveries`; a failed delivery retries on later
  evaluations, five attempts at 5/10/20/40/80-minute spacing. `From:` derives from
  the portal's own host (`app.base_url`). No sendmail on the host means mail()
  refuses and the record says so — the alert itself still stands (spec 10).
- **Trivy**: findings with installed vs fixed versions; a fix is never invented when
  the scanner reports none; findings resolve **only** through a successful comparable
  scan. Device-page patch view: one row per package, search, severity chips.
- **Deploy tooling**: one command — test → build → FTPS upload → migrate → verify —
  with guard rails that refuse to ship secrets into the web root or a portal without
  an admin.
- **Local mirror**: one `docker compose` stack (Apache + PHP 8.5 + MariaDB) that
  mirrors production: ports 18081 (web) / 33082 (db), `dev-login.php` (refuses in
  production), PHPUnit and an HTTP smoke test.

## What is pending (in priority order)

1. **`homelab-agent`** (spec §11): the Python package with a durable local queue and
   structured collectors. The cron/Ansible bridge is real and drop-in replaceable;
   the agent is the upgrade path.
2. **The spec §10 rules whose data has no collector yet** (container health, new
   accounts, listening ports, router events — phases 4–5). The digest and the
   event/metric-driven rules landed 2026-12-23; the metric names collectors must
   honour (`cpu.util_percent`, `disk.free_percent`, `hw.temp_celsius`) are in the
   backend README — the Pi bridge and the future agent are where they come from.
3. **Patch-dashboard acknowledge/accept-risk workflow** (spec §9). Finding statuses
   are `open|resolved` only for now. (The cross-device timeline landed 2026-12-23.)
4. **Network telemetry** (phase 5): router syslog relay, DHCP leases, Pi-hole.
5. **Wazuh proof-of-concept decision** (spec §12) — only if its operational cost is
   justified by the value.
6. Small items, none blocking: spool-drop counts reported to the server (today they
   are device-side only: journal + counter file).

## How to run it

```bash
cd backend
./run.sh          # or .\run.ps1 on Windows - the local mirror, migrated
./test.sh         # or .\test.ps1 - PHPUnit in the mirror + HTTP smoke test
./test.sh --filter TrivyTest    # PHPUnit args pass through
./deploy.sh       # or .\deploy.ps1 - full deploy: test -> build -> FTPS -> migrate -> verify
./deploy.sh --dry-run           # show what would be uploaded, change nothing
```

GitHub Actions runs the same story: `ci.yml` is this `test.sh` on the runner
(throwaway secrets from the sample, the mirror built from the repo), and
`demo.yml` publishes a signed-in snapshot of the portal to GitHub Pages, seeded
with demo data by `.github/scripts/seed-demo.sh`.

Before the first deploy, set the admin password in `backend/secrets.yml`:

```bash
docker compose exec web php -r "echo password_hash('your-password', PASSWORD_DEFAULT);"
# paste into production.admin_password_hash - the deploy refuses until then
```

`backend/secrets.yml` is the single source of truth and is gitignored
(`**/secrets.yml`). Key values: `production.admin_email` +
`admin_password_hash` (the portal's one account), `production.service_key` (admin
writes, migrations, cron), `production.api_key` (read-only tier: health + admin
reads), `app.encryption_key` (session-CSRF HMAC), `database.*`, `ftp.*`, and the
`local:` mirror overrides (applied only when `SPIRE_ENV=local`).

Every page footer and `/api/v1/health` carries the running version — the version
lives in `src/Api.php` and is bumped deliberately.

## Layout

```text
spec/spec.md              the full roadmap and design
progress.md               build history and incidents - the "why" behind decisions
handover.md               this file
docs/pi-integration.md    device-side guide: Ansible bridge, Trivy, access log
docs/onboard-a-device.ipynb  runnable tutorial: hook up any Linux device
.github/                    CI + demo workflows, the demo seeder
backend/
  src/                    Config, Db, Migrator, Request/Response/Router, Sessions,
                          Cookies, LoginGuard, Devices, Ingestion, Alerts, Mailer,
                          Digest, Retention, Portal, Api, Audit, Caller, HttpError
  migrations/             schema, applied once in name order, {p} = table prefix
  public/                 web root: portal pages + api/ front controller + assets
  bin/                    migrate, secret reader, evaluate-alerts, rollup, expire
  tests/                  PHPUnit against a disposable database (ApiTestCase pattern)
  docker/ + compose       the local mirror of production
  run/test/deploy .sh+.ps1
```

The API front controller (`src/Api.php`) never throws: every failure becomes a JSON
error. Auth has three tiers — device token opens ingestion; an admin session, the
service key, or the read-only api key open the portal side; browser writes must
additionally echo the CSRF token. Nothing is anonymous, including `/health`.

## Device integration

The wire contract, in one paragraph: JSON bodies, `schema_version: 1`, the
authenticated device's `device_key` in every payload, `observed_at` in ISO 8601
(per event where the source has it — the timeline needs every event's own moment),
unique `event_id` per event (replays dedupe, never double), at most 250 events per
request. Full guides: [docs/pi-integration.md](docs/pi-integration.md) (the Ansible
bridge: heartbeat, daily Trivy scan, the journald access-log tail — including the
Raspberry Pi OS volatile-journal trap it fixes) and
[docs/onboard-a-device.ipynb](docs/onboard-a-device.ipynb) (the API path end to
end, for someone who would rather read code than a playbook).

## Security posture

- HTTPS only in production; HSTS, `nosniff`, CSP and frame denial in `.htaccess`.
- Device tokens: 192 bits, hashed at rest, per-device revocation and rate limits.
- Tamper stance (spec §6): the server stores receipt time beside observation time;
  absence of an event is not proof that nothing happened; backups follow the same
  access and retention controls. Central collection reduces local-tampering risk,
  it does not eliminate it.
- The portal is one admin account, CSRF-protected, login-throttled per IP
  (burst 5/min, 20/hour), audited. Secrets sit above the web root; the deploy
  refuses to stage them under `public/`.
- Retention never deletes open findings or open alerts.

## Operations

Runbook pointers (spec §15 has the full list): add a device (provision → token
shown once → wire it up); rotate or revoke anytime (portal button, or
`.../admin/devices/<key>/rotate`); purge only test junk — a removed device keeps
its data as evidence. Missing heartbeat: check the device's timer unit, then
`/api/v1/health`. Unknown SSH login: the device's access timeline carries the
user, source, time and the raw journal message. Suspected compromise (spec §15):
preserve central evidence first, isolate the device at the firewall, revoke its
credentials, investigate from a trusted machine — never trust the suspect host
as the sole source.

## Gotchas — every one of these is real, paid for in progress.md

- **PowerShell 5.1 reads BOM-less UTF-8 as CP1252.** All `.ps1` files are ASCII
  only; keep them that way.
- **lftp on Windows** carries no CA bundle (verification is never skipped — point
  `SPIRE_LFTP_CA_FILE` at one) and resolves `-f` against its own cwd (the deploy
  writes its scratch file absolutely and `cd`s there).
- **Some shared hosts ignore remote chmod** and 403 on unreadable `.htaccess`;
  the deploy keeps its chmod lines anyway (correct on hosts that honour them).
- **The access bridge's cursor advances when journalctl reads, not when the server
  receives** — hence the device spool. Event ids must stay inside the server's
  `[A-Za-z0-9._:-]` charset: a `@base64` fingerprint emits `+/=` and gets events
  rejected (fixed, pinned by a fixture test).
- **Raspberry Pi OS ships a volatile journal** — the access-history role makes it
  persistent first, or every reboot eats the history.
- **journald rate-limits bursts** (default 10k messages/30 s): a suppressed burst
  is a gap, and a gap is visible as a gap, never filled in silently.
- **DATETIME is UTC everywhere**; PHP comparisons of event times are relative
  (timezone-independent) on purpose.
- **d3 is vendored, not fetched**: `public/assets/d3.min.js` is d3 7.9.2, sha256
  `912111098EA99503A6F4967361D2BBDC9DBF58CF9C678C8E27E5B02D1A07F0C1` (verified
  identical from jsdelivr and unpkg; the smoke test checks the served copy carries
  the version). It sits at the assets root, NOT under `assets/vendor/`: deploy.sh's
  rsync carries `--exclude vendor` at every level and would silently drop it.

## Testing

`ApiTestCase` resets the test database before every test and drives the real
`Api::handle` — no mocks on the request path. The suite covers auth tiers,
impersonation, idempotency, rate limits, schema validation, alert state
transitions, retention, trivy resolve-only-on-success, and the timeline flags.
Device-side transforms are pinned by fixture tests (real journal lines in,
expected events out — see pi-integration §5.2). Hardware and end-to-end checks
are in spec §14: run them on real devices, not in the abstract.