# Spire backend

Plain PHP and MySQL, no framework. What Spire is and how to run it is in the
[main README](../README.md). This is for working on it, or reporting to it from your own code.

## Where things are

| Path | What |
|---|---|
| `public/` | The web root: one file per page, `_layout.php` with the shared parts, `api/` |
| `src/Api.php` | Every route, and who may call it |
| `src/Ingestion.php` | Checks and stores what devices send |
| `src/Alerts.php` | The rules: what's worth an alert, and what to do about it |
| `src/Overview.php` | The three verdicts and the to-do list |
| `src/Activity.php` | Who did what |
| `src/Schedules.php` | What runs on a schedule, and when it is next due |
| `migrations/` | The schema, applied once each, in order. `{p}` is the table prefix |
| `tests/` | PHPUnit, through the real API against a real database |

A new alert rule is an entry in `Alerts::RULES`, a method next to the others, a row in a
migration, and a test.

## Scripts

`./run.sh`, `./test.sh` and `./deploy.sh`, each with a `.ps1` twin for Windows. Inside the
container, or on the server:

| Command | What |
|---|---|
| `php bin/migrate.php` | Apply new migrations |
| `php bin/evaluate-alerts.php` | Check all rules now. The one worth a cron job, see the main README |
| `php bin/seed-demo.php` | Made-up devices, local only |
| `php bin/send-digest.php`, `php bin/expire-data.php` | The daily mail and the cleanup, by hand |

Alerts, the daily mail and the cleanup normally run by themselves after a heartbeat.

## API

Everything is under `/api/v1`, in JSON. Nothing is anonymous:

| Who | Header | May |
|---|---|---|
| A device | `X-Device-Token` | report, and only for itself |
| `production.api_key` | `X-API-Key` | read |
| `production.service_key` | `X-API-Key` | read, write, migrate |
| You, signed in | cookie, plus `X-CSRF-Token` to write | read, write |

### Reporting

Every report is a `POST` with these three fields and its own:

```json
{ "schema_version": 1, "device_id": "attic-pi-1a2b", "observed_at": "2026-01-31T12:00:00Z" }
```

| Path | Its own fields |
|---|---|
| `/heartbeat` | optional: `host` with system details, `services` with checks like below |
| `/service-checks` | `checks`: `service`, `status` (`ok`, `error`), optional `latency_ms`, `error_category` |
| `/metrics` | `metrics`: `name`, `value`. Alerts read `cpu.util_percent`, `disk.free_percent` and `hw.temp_celsius` |
| `/updates` | `manager`, `index_at`, `last_upgrade_at`, `last_full_upgrade_at`, `last_run_at`, `reboot_required`, `packages`: `name`, `installed`, `available`, `security` |
| `/listeners` | `listeners`: `proto`, `port`, `process` |
| `/schedules` | `schedules`: `key`, `kind` (`cron`, `anacron`, `timer`, `at`, `pm2`), `source`, `schedule`, `command`, `run_as`, optional `next_run_at`, `last_run_at`, `last_result` (`ok`, `error`); `timezone` |
| `/events` | `events`: `event_id`, `event_type`, `severity`, `source`, `payload`, own `observed_at` |
| `/inventory` | `packages`, `containers`, `runtimes` |
| `/trivy` | `scan_id`, `target`, `status`, `findings` |

Good to know:

- **Send it again if you're unsure.** Repeats are recognized and counted once. Old timestamps
  are fine, so a device can catch up after an outage. Timestamps in the future are refused.
- `/updates`, `/listeners`, `/inventory` and `/schedules` replace the previous list. An empty
  `packages` means fully patched; an empty `schedules` means the device has nothing scheduled.
- Only a scan with `status: ok` resolves findings. A failed scan proves nothing.
- Limits: 120 requests a minute and 2000 an hour per device, 8 MB per request, 250 events.
- Errors look like `{"error": {"code": "...", "message": "..."}}`.

The shortest possible device:

```bash
curl -H "X-Device-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"schema_version\":1,\"device_id\":\"$DEVICE\",\"observed_at\":\"$(date -u +%FT%TZ)\"}" \
  https://spire.example.com/api/v1/heartbeat
```

### Reading and managing

| Call | What |
|---|---|
| `GET /health` | Status and version |
| `GET /admin/summary` | The home page as data |
| `GET /admin/devices`, `GET /admin/devices/{key}` | All devices, or everything about one |
| `POST /admin/devices` | Add one: `name`, `role`. Answers with its key and, only this once, its token |
| `POST /admin/devices/{key}/rotate` | New token. The old one stops working right away |
| `DELETE /admin/devices/{key}` | Stop it from reporting, keep its history |
| `DELETE /admin/devices/{key}/purge` | Delete it and its history |
| `GET /admin/activity` | Who did what. Filters: `device`, `who`, `kind`, `src`, `q`, `hours`, `attention=1` |
| `GET /admin/alerts` | Alerts, newest first |
| `POST /admin/alerts/{id}/acknowledge` | "I know about this" |
| `GET /admin/trivy/findings` | Vulnerabilities. Filters: `device`, `severity`, `status`, `fixable=1`, `nofix=1`, `limit` |
| `GET /admin/trivy/report.md` | The same as Markdown, handy for a coding agent |
| `POST /admin/evaluate`, `/admin/expire`, `/admin/migrate` | Run it now. Migrating needs the service key |
