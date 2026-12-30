# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.6.1] - 2026-12-30

### Fixed

- Scans no longer die with "no space left on device" on small machines. The unit
  keeps /tmp to itself, and that tmpfs is half the RAM — too small for Trivy's
  database downloads and the scan report. The agent now keeps every temporary
  file on disk, inside its own state directory.

## [2.6.0] - 2026-12-30

### Added

- A device's page knows its board: About shows the model the firmware names
  (Raspberry Pi and friends report one; machines without stay quiet about it),
  and Updates says which Trivy, and which database, the last scan used.

## [2.5.0] - 2026-12-29

### Changed

- A scan counts each CVE once per source package: one kernel CVE used to land
  on every binary built from it, the same finding thousands of times over.
  The nightly scan also moves to the rootfs scan Trivy documents for a running
  system, so the language packages it reports may shift a little.

## [2.4.1] - 2026-12-29

### Fixed

- A filesystem scan gets thirty minutes instead of Trivy's default five: a slow disk
  can outlast the five.
- A scan that finds more than the server accepts no longer loses the whole report. The
  agent sends the findings with a fix first, most severe among them, then the most
  severe of the rest, and marks the scan partial, so nothing left out looks resolved.
  The overview names the scan partial instead of failed.

## [2.4.0] - 2026-12-29

### Added

- The Schedules tab sorts by any column: click a header, click again to turn it around; the
  arrows say which way it goes. And it narrows: by device, by kind, and by what a row
  answers — failed last, future schedules, past runs — beside the search box that was there.
  Worst-first stays the order the page arrives in.

### Changed

- Each device has a daily data budget of 16 MiB beside the per-minute and per-hour limits,
  and unapproved listening ports are capped at 500 per device.
- Event payloads must be a JSON object. The write-only `services` table is dropped
  (migration 014). Device rotate, revoke and purge each write in one transaction.
- A failed digest mail no longer claims the day; the next run tries again.

### Fixed

- The agent redacts `sshpass -p`, `curl -u`/`--user` and `mysql -p <secret>` properly. Long
  event fields and schedule fields are clipped to what the server accepts, and odd pm2 or
  cron names get legal, unique keys instead of rejecting the whole hourly report.
- Alert text no longer breaks on payload fields that are not strings.
- The activity page's total counts events that match the active filter.
- Deploy verifies that `dev-login.php` is disabled on the live site.
- Trivy findings accept the package names scanners actually report (`libc6:armhf`,
  `@scope/pkg`, module paths). A failed or stale last scan is unknown, never "fully patched".
- Sign-in keeps `?next=`, and a production hit on `dev-login.php` says password-less
  sign-in is off.

## [2.3.0] - 2026-12-29

### Added

- **Schedules**: a new tab, and a section on every device page, listing what runs on a
  schedule — cron files and directories, anacron, systemd timers, `at` jobs, and a pm2 hint —
  with the exact command, who runs it, when it last ran and when it is next due. Failed jobs
  come first. cron only logs that a job started, so its result stays unknown; timers and
  anacron say how theirs ended, and the portal never invents a result. The agent reports
  hourly with its updates run; the next run of a cron spec is computed in the device's own
  timezone.

## [2.2.0] - 2026-12-26

### Added

- The Updates and device pages show **when the daily update job last succeeded**
  ("Update job"). The agent reads it from the journal's last `Finished` line for
  `apt-daily-upgrade.service`, reported as `last_run_at`. A job that only fails
  leaves the old answer, so a stale one means the daily updates stopped working -
  not that nothing was installed.

## [2.1.0] - 2026-12-25

### Added

- The Devices page can change what a device is for: an **Edit role** button per device.

### Changed

- Installing the agent no longer needs git on the device, and can be repeated.
- The README is split into setting up once and everyday use, and names every tool a deploy needs.
- The footer's version links to its release on GitHub.

### Fixed

- `deploy.sh` says so when `rsync` is missing, before it starts.

## [2.0.0] - 2026-12-24

Spire now answers three questions on one page: patched, running, hacked? The old pages were
lists of everything. This one starts with what needs you.

### Before you upgrade

- Cron jobs that call `bin/rollup-metrics.php` can go. The script is gone.
- `/timeline.php` and `/api/v1/admin/timeline` are now `/activity.php` and `/api/v1/admin/activity`.
- Scripts that report to the API keep working. The new agent replaces them and reports more.

### Added

- **An agent**, in `agent/`. One script for any Linux with systemd: heartbeat, health, pending
  updates, open ports, failed services, containers, logins, sudo, account changes, Trivy.
- **Who did what**: activity grouped by person, automation, stranger and system, on a timeline,
  with search and filters. Accounts used by tools are named in `access.automation_users`.
- **Patched or not** comes from the package manager, with the last update, the last full upgrade
  and whether a reboot is due.
- **New alerts**: login after many failed attempts, first use of sudo, refused sudo, changed
  accounts, new open port, forged log entry, gap in the access log.
- **"I know about this"** closes a security alert.
- A **Devices** page to add, remove and re-key devices, with the install command.
- `bin/seed-demo.php` fills the local portal with made-up devices.
- `run.sh` writes `secrets.yml` with fresh keys on the first run. Docker is all it needs.

### Changed

- Mail goes out right away only for security concerns, silent devices, stopped services and
  nearly full disks. The rest waits for the daily mail, which stays away when there's nothing to say.
- Every heartbeat keeps the alerts running, so cron is optional.
- Vulnerabilities without an update no longer raise alerts or turn anything red.
- A finding is one row now, not one per scan.
- Light and dark theme, and pages built for phones as well as desktops.
- The content security policy no longer allows inline styles or scripts.

### Fixed

- A second login from the same address closed the alert about the first one.
- A successful login after a few failed ones could pass without an alert.
- Forged log lines counted as real logins. The sender is checked now.
- MySQL 8 works. Until now only MariaDB did, and CI tests both from here on.

### Removed

- The hourly metric rollups and the network events table. Nothing used them.
- The old design document, the handover notes and the setup tutorials. The three READMEs replace them.

## [1.0.1] - 2026-12-23

### Changed

- The examples, docs and demo page carry a fictional fleet now (device names,
  usernames, hosts, paths): nothing in the working tree points at a real
  setup. Git history still carries the old strings — rewriting it is a
  separate, deliberate decision (owner decision 2026-12-23: history stays).

## [1.0.0] - 2026-12-23

### Added

- **CI**: a GitHub Action runs the full test story on every push to main — the
  mirror (Apache + PHP 8.5 + MariaDB) built from the repo, then the same PHPUnit
  suite and HTTP smoke checks `./test.sh` runs locally. Throwaway secrets only;
  no real credential ever touches CI.
- **Demo page**: a GitHub Action publishes a signed-in snapshot of the portal to
  GitHub Pages — the mirror seeded with demo data, captured through
  `dev-login.php`: the overview, a device carrying the full story (open findings,
  a brute force, a failing service) and its access timeline. Refreshed on every
  push to main. The static snapshot keeps the client-side parts working
  (findings search and sorting, the d3 timeline charts); the API behind it does
  not exist.
- The project carries a license: Apache-2.0 (`LICENSE`).

### Fixed

- `run.sh`, `test.sh` and `deploy.sh` carried no executable bit in git; the CI
  runner — and any Linux checkout — invokes them directly. 100755 now.

## [0.11.0] - 2026-12-23

### Added

- The device page header carries an **N open alerts** badge beside the online/stale
  status: one glance answers "is it reporting, and is anything wrong on it".
- The access-timeline preview links to the full per-device timeline
  (`/timeline.php?d=<key>` — filters, hour-of-day and by-type charts).

### Changed

- The device page is ordered most-valuable-first: **alerts** (open ones lead — they
  are the work item) → **scan** (what needs patching) → **access timeline** (what
  happened) → services, containers, heartbeat, metrics (the context).
- `GET /api/v1/admin/devices/<key>` lists open alerts before resolved history;
  a resolved alert opened later no longer buries the open one.
- The scan digest leads with the fixable count — the number that turns into work:
  fixable · open CVEs · packages · resolved.
- The services table sorts failing checks first; ties keep the name order.

### Removed

- The dead "Last check" column from the device page's services table (always empty,
  duplicating "Checked at").

## [0.10.0] - 2026-12-23

### Changed

- A vulnerability alert exists only while the package has an open finding **with a
  known fix**, and names the upgrade ("CVE-X on pkg (installed Y -> fixed Z)"). A
  finding without a fix is not yet an action item; it stays in the findings view
  and the daily digest (owner decision, a deliberate deviation from the spec's
  "new finding on a successful scan" table).
- Unknown-login alerts fire **once per source**: a source is alerted on once, then
  it is known. The historical first-sighting condition used to re-open the same
  alert after every recovery — open → resolve → open at every evaluation, mailing
  each time. A genuinely new source still alerts.

### Fixed

- The 137 open alerts from before fix-gating closed **silently** in the deploy's
  piggybacked evaluation pass (mailing 137 "recovered!" at once would have been
  noise of a different kind). A package that becomes fixable re-opens its alert,
  fix named, on the next evaluation.
- The piggybacked daily digest (2% of API requests) could claim the day mid-test,
  a 2%-per-run flake. The piggyback is now `app.piggyback.enabled` (default on;
  the test suite turns it off).

## [0.9.0] - 2026-12-23

### Added

- The overview's **What you can fix**: open findings whose scanner reported a
  `fixed_version` — severity, device, package, installed → fixed, advisory — most
  severe first. Findings without a known fix hide behind a toggle (top 100 shown,
  the count exact). "Fixable" is never invented (spec 5.4).
- The findings API filter `nofix=1`, the mirror of `fixable=1`; both filters set
  is an empty answer, never a contradiction.
- The access timeline's one-line **gist**: counts by event kind over the same
  window as the charts.
- A **Command** column: every `sudo.command` shows what was run, in full, in the
  cell's tooltip — on the timeline page and the device page's preview.

### Changed

- Back-to-back failed logins from one source+user **collapse into one run row**
  (×N badge, the range in the tooltip) — a brute force is one story, not twenty.
  A reading aid only (`Portal::collapseRuns`, mechanical adjacency): the API and
  the database keep every event.

## [0.8.0] - 2026-12-23

### Added

- `open_findings_fixable`, `critical_findings_fixable` and `resolved_findings`
  in `Portal::summary()` / `GET /api/v1/admin/summary`; the overview cards carry
  the fixable counts as sub-lines (kept fresh by the 30 s poll) plus a new
  **resolved findings** card.
- The resolved count in the device page's scan digest (both branches).

### Changed

- "Resolved" counts a finding only when **no open sighting is left**. Findings
  rows accumulate one per scan and a finding that reappears under a newer scan is
  open again — a raw resolved-row count credits those replaced rows (production
  carries 124,403 of them). The grouped count is the honest one, per device too.

## [0.7.0] - 2026-12-23

### Added

- The rest of spec §10's alert rules, every one whose data source exists today:
  `ssh_brute_force` (N failures from one source in a window), `unknown_ssh_login`
  (a success from an unseen source), `disk_space`, `cpu_high`,
  `temperature_high` (per-device ceilings), `critical_vulnerability` and
  `high_vulnerability`. The metric names collectors must honour
  (`cpu.util_percent`, `disk.free_percent`, `hw.temp_celsius`) are documented in
  the backend README.
- The **daily digest** (`bin/send-digest.php`, plus a piggyback in `Api::handle`
  for hosts without cron — at most one per day): open alerts, resolved since
  yesterday, open findings by grade.
- Alert thresholds configurable through an `alerts:` block in `secrets.yml`
  (spec §17 defaults built in; `alerts.temperature.devices.<key>` overrides per
  device).

## [0.6.0] - 2026-12-23

### Added

- **Alert mail**, the reference-app way: PHP `mail()` with a multipart/alternative
  body (text + HTML) — no SMTP client, no dependency; the host's sendmail path
  delivers. Every open or recovery transition mails the admin account once and
  records the outcome in `alert_deliveries` — the record exists whether mail()
  landed or refused.
- Bounded retry: an open alert with no successful delivery retries on later
  evaluations, five attempts at 5/10/20/40/80-minute spacing.

## [0.5.0] - 2026-12-23

### Added

- Two charts on **self-hosted d3 7.9.2**, vendored at `public/assets/d3.min.js`
  and pinned by hash — the CSP is `default-src 'self'`, so a CDN copy could never
  load anyway: events per hour of day and events by type, server-computed data
  embedded once. The charts are the shape; the server-rendered event table is the
  substance and works with JS off.

### Changed

- The timeline page is **per device** (`?d=<key>`; no key shows a device picker;
  an unknown key is a 404, not an empty timeline). The cross-device mix is gone.

## [0.4.0] - 2026-12-23

### Added

- `Portal::timeline()` and `GET /admin/timeline`: every device's security events
  in one chronological view, filtered by device, event type, source address, time
  window and flagged-only — the spec's network-view filters.
- Hour-of-day activity bars on the timeline page, server-rendered CSS.
- The **new source** suspicion flag: a successful login from an address with no
  earlier sighting on that device — history-based, no registry needed.
- `public/timeline.php` with shareable GET-param filters (nav link included).

## [0.3.0] - 2026-12-23

### Added

- The access timeline is real now: **`observed_at` is per event** — a batch used
  to stamp every event with the ship time, which makes a timeline a lie.
  Suspicion flags, evidence and not verdicts (spec 5.7): failed authentication,
  a brute force that succeeded, root logins, high severity.
- The device side: the journald access-log bridge (Ansible role) — incremental
  cursor, a spool that survives server outages, event ids carrying boot + seqnum
  so replays dedupe. Raspberry Pi OS ships a volatile journal; the role makes it
  persistent first, or every reboot eats the history.

### Fixed

- The bridge read journalctl JSON keys that do not exist (`_MESSAGE`,
  `__REALTIMESTAMP`): it collected nothing and exited 0 with an empty batch,
  silently. Real field names (`MESSAGE`, `__REALTIME_TIMESTAMP`) and real-world
  sudo 1.9.x / logind / systemd 254+ wording, verified against a live journal;
  ansible's `BECOME-SUCCESS` plumbing filtered — it buries the timeline.
- Event ids stay inside the server's `[A-Za-z0-9._:-]` charset: a `@base64`
  fingerprint emits `+/=` and gets events rejected. Pinned by a fixture test.

## [0.2.0] - 2026-12-22

### Added

- The device page's **findings table**: digest line (packages · open CVEs ·
  fixable), one row per package with search (package/CVE/version), severity
  chips, a hide-no-known-fix toggle and click-to-sort columns. All of it is
  client-side DOM work over `data-*` attributes (~70 lines, no framework); with
  JS off the full table still renders.
- **Trivy findings, readable and agent-ready**: `GET /admin/trivy/findings`
  (JSON; severity list, status, `fixable`, `device`, `limit`) and
  `GET /admin/trivy/report.md` — the same data as a markdown report written for
  coding agents ("show only fixable findings, fix all now"): fixable-first
  sections, one ordered list with package, installed → fixed version, CVSS and
  advisory per finding. Device tokens stay out; the read-only api key may read.
- Trivy **UNKNOWN** severity: unclassified findings are a grade, not a crash
  (migration 007).

### Changed

- Deploy guard rails: refuse to deploy an `app.environment: local` config
  (`dev-login.php` would be a passwordless admin on the live server) and refuse
  a missing `app.encryption_key`. The API key now travels over stdin, never in
  the process command line.

### Fixed

- `Portal::devices()` never selected `os_version`, so every overview row emitted
  a PHP warning (production's `display_errors` hid it).

## [0.1.0] - 2026-12-22

### Added

- Spire: self-hosted observability and security for a small fleet. Devices report
  **outbound** (HTTPS, per-device tokens) — heartbeats, service checks, software
  and container inventory, Trivy findings, security events. No inbound ports, no
  VPN; the portal never exposes MySQL or any device socket.
- The **ingestion API** (`/api/v1/…`): strict schema (`schema_version: 1`),
  idempotent (event IDs, scan IDs, `(device, observed_at)` keys), per-device rate
  limits, future-skew guard, body and payload caps.
- **Per-device credentials**: 192-bit tokens, SHA-256 at rest, constant-time
  lookups. Rotate and revoke per device; one device can never impersonate
  another. The soft remove keeps a device's data — evidence, per the spec;
  **purge** hard-deletes it, for test junk and closed investigations.
- The **alert evaluator**: device unreachable after 180 s of silence, service down
  after 2 consecutive failed checks, recovery after 2 successes, dedupe per
  rule+device.
- The **portal**: signed-in overview (device state, active alerts, recent
  events), per-device pages, login/logout for the one admin account, 30 s live
  polling. Mobile/desktop pass: scroll-wrapped tables, 44px touch targets,
  two-up cards under 768px.
- **Retention** per spec §17 defaults (security events 180 days, metrics 7 days);
  open findings and open alerts are never expired — they are work, not history.
- **Deploy tooling**: one command — test → build → FTPS upload → migrate → verify —
  with guard rails that refuse to ship secrets into the web root or a portal
  without an admin. A local `docker compose` stack mirrors production.
- First deploy: 2026-12-22, green end to end.

### Security

- **No anonymous endpoints**: `/health` requires any credential. The read-only
  `api_key` tier opens health + admin reads; it can never write, provision,
  migrate or evaluate. Ingestion keeps per-device tokens — a shared key would be
  weaker, not stronger.
- Login hardening: per-IP throttle (burst 5/min, 20/hour), a successful login
  clears the counters, stale buckets are cleaned on failure so the table cannot
  grow forever. The error message is generic — email and password failures look
  identical on purpose.

### Fixed

- The first migrate on a fresh remote database 500'd: the route audited *before*
  running migrations, but `audit_log` is created by migration 001. Audited after;
  pinned by a regression test that drops every table and migrates through the API.
- Deploy: this MSYS2 lftp opens `-f` relative to its own cwd — the scratch script
  is written absolutely and the shell `cd`s there. Choco's lftp ships **no CA
  bundle**, so every TLS handshake failed until the deploy points one at itself.
  The upload runs as a timeout-capped background job: a wedge fails loudly
  instead of freezing the deploy forever.
- PowerShell 5.1 reads BOM-less UTF-8 as CP1252, where `✓`/`—`/`→` bytes decode
  to quote characters and scramble the parser. All `.ps1` files are ASCII-only.
