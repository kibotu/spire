# Spire backend

PHP 8.5 + MySQL/MariaDB. Ingestion API for monitoring devices, an alert evaluator, and a
minimal signed-in portal. The project overview, features and deploy guide are in the
[repository README](../README.md); the full design is in [spec/spec.md](../spec/spec.md).

| URL | What |
|---|---|
| `/api/v1/health` | Public: status + version (the footer and the deploy check read it) |
| `/api/v1/heartbeat`, `/metrics`, `/inventory`, `/service-checks`, `/events`, `/trivy` | Device ingestion — every call needs the device's own `X-Device-Token` |
| `/api/v1/admin/…` | Portal side: admin session (browser) or `X-API-Key: <service_key>` (scripts) |
| `/` | Portal overview — signed in only |
| `/device.php?d=<key>` | Per-device detail |
| `/login.php` `/logout.php` | The one admin account from `secrets.yml` |

## Everyday

```bash
./run.sh            # local mirror on http://localhost:18081 (migrated)   — .\run.ps1 on Windows
./test.sh           # PHPUnit in the same container + HTTP smoke test      — .\test.ps1
./deploy.sh         # tests → build → FTPS upload → migrate → verify       — .\deploy.ps1
./run.sh down
```

`secrets.yml` is the single source of truth (gitignored; see `secrets.yml.sample`).
Scripts read single values with `php bin/secret.php <path>` and never parse YAML themselves.
`local:` overlays production values when `SPIRE_ENV=local` (docker-compose sets it).

## API

All ingestion bodies are JSON with `schema_version: 1`, the authenticated device's
`device_id` (its `device_key`), and an `observed_at` ISO timestamp. Old timestamps are
accepted — that is the offline-queue replay path — while far-future ones are rejected
(`clock_skew`). Responses are `{status, accepted/duplicates/…}`; errors are
`{error: {code, message}}`.

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | any credential | status + version |
| POST | `/heartbeat` | device | host heartbeat; optional `host{}` and embedded `services[]` checks |
| POST | `/metrics` | device | metric samples `{name, value}` (≤ 500/batch) |
| POST | `/inventory` | device | `packages[]`, `containers[]`, `runtimes[]` (last-known state) |
| POST | `/service-checks` | device | `{service, status: ok\|error, latency_ms?, error_category?}` |
| POST | `/events` | device | security/system events with unique `event_id` (≤ 250/batch) |
| POST | `/trivy` | device | scan `{scan_id, target, status, findings[]}` (≤ 500 findings) |
| GET | `/admin/summary` | admin | dashboard polling payload |
| GET | `/admin/devices` · `/{key}` | admin | registry / one device with all its data |
| POST | `/admin/devices` | admin + CSRF | provision: `{name, role}` → `{device_key, token}` **once** |
| POST | `/admin/devices/{key}/rotate` | admin + CSRF | new token; the old one dies at once |
| DELETE | `/admin/devices/{key}` | admin + CSRF | disable + revoke (data stays) |
| DELETE | `/admin/devices/{key}/purge` | admin + CSRF | **hard delete**: device + all its data |
| GET | `/admin/alerts` · `/admin/events` | admin | alert and event history |
| GET | `/admin/trivy/findings` | admin | findings with filters: `severity` (comma list), `status` (`open`/`resolved`), `fixable=1`, `device`, `limit` (≤ 20000) |
| GET | `/admin/trivy/report.md` | admin | same filters, downloads `report.md` — markdown for coding agents: fixable and no-fix sections, most severe first, package + fixed version + advisory per finding |
| POST | `/admin/evaluate` | admin + CSRF | run the alert evaluator now |
| POST | `/admin/expire` | admin + CSRF | run retention now |
| POST | `/admin/migrate` | **service key only** | apply pending migrations |

`admin` = portal session, service key, or the read-only `production.api_key` — which opens
health and admin **reads** and nothing else. Browser (session) writes must echo
`X-CSRF-Token`; service-key calls are exempt (a foreign page cannot set that header). A
device token never reaches any admin endpoint, a session never runs migrations, and the api
key never writes. Nothing on the API is anonymous — `/health` included.

## Database

Migrations in `migrations/NNN_name.sql` (`{p}` = table prefix), applied once in name order
by `bin/migrate.php` or `POST /api/v1/admin/migrate`. All timestamps UTC, InnoDB,
utf8mb4. Core tables: `devices`, `device_credentials`, `services`, `service_checks`,
`heartbeats`, `metric_samples`, `metric_rollups`, `software_inventory`,
`container_inventory`, `trivy_scans`, `trivy_findings`, `security_events`,
`network_events` (reserved for the phase-5 router relay), `alert_rules`, `alerts`,
`alert_deliveries`, `audit_log`, `sessions`, `rate_limits`.

Idempotency comes from unique keys, not from application bookkeeping:
`heartbeats(device_id, observed_at)`, `security_events(device_id, event_id)`,
`trivy_scans(device_id, scan_id)`, `metric_samples(device_id, metric_name, observed_at)`,
`service_checks(device_id, service_name, checked_at)` — writes are `INSERT IGNORE` or
upserts, so a replayed queue is a no-op.

## Scheduled jobs

Without cron (shared hosting), `Api::handle` piggybacks a rare alert evaluation (1/100
requests) and retention run (1/200). With cron, run:

```cron
*    *    *    *    *    php /path/to/backend/bin/evaluate-alerts.php
0    *    *    *    *    php /path/to/backend/bin/rollup-metrics.php
30   3    *    *    0    php /path/to/backend/bin/expire-data.php
```

Retention defaults follow spec §17 (`src/Retention.php`); a `retention:` block in
`secrets.yml` overrides any value. Open findings and open alerts are never expired.

## Adding an endpoint

Route in `src/Api.php`, logic in `src/Ingestion.php` / `src/Devices.php` / `src/Alerts.php`
/ `src/Portal.php`, tests in `tests/` (they run against the disposable `spire_test`
database, reset and re-migrated per test). Keep every payload validated at the boundary:
types, lengths, enums, list caps.

## Security notes

- Device tokens: 192 random bits, SHA-256 at rest (`device_credentials.token_hash`),
  lookups by hash index; rotation revokes the old credential in the same statement batch.
- Ingestion: 8 MB body cap (413), per-device rate limit (429, always on), strict envelope
  validation, `device_mismatch` (403) when a token carries another device's id.
- Trivy semantics: a finding resolves only via a **successful, same-target** scan; failed or
  partial scans resolve nothing; re-appearing findings reopen; missing fixed versions stay
  empty — never invented.
- Sessions: 256-bit cookie token, SHA-256 in the DB, CSRF HMAC echoed by the browser,
  10-session cap, server-side destroy on logout. The login form carries a short-lived
  guard cookie against cross-site submissions; failed logins are audit-logged and (optionally)
  rate-limited per IP.
- Apache: `.htaccess` denies dotfiles/YAML/SQL, forces HTTPS (except localhost), sets HSTS,
  `nosniff`, CSP `default-src 'self'`, frame denial. `secrets.yml` lives above the web root
  and the deploy scripts refuse to stage secret-looking files under `public/`.
- Alerts keep a delivery record (`alert_deliveries`) even when nothing was sent — the mail
  wiring arrives with spec phase 6.