# Spire — progress tracker

**Rule: update this file before starting each step.** Mark `[x]` only when the step's verify command actually passed.

Status: backend phase 1–2 slice complete and verified locally (secure ingestion foundation +
heartbeats/service checks + alerts + minimal portal + deploy tooling).
Later phases (agent package, patch dashboard UI, email delivery, Wazuh, router telemetry)
are tracked at the bottom.

## Steps

- [x] **0. Read spec + reference project** — `spec/spec.md`, the reference project's
  `backend/` (run/test/deploy pattern, docker mirror, secrets.yml-as-source-of-truth,
  migrations, smoke tests).
  - verify: reference scripts and layout understood; port plan set (Spire local: web **18081**, db **33082**).
- [x] **1. Repo skeleton** — `backend/composer.json`, `phpunit.xml`, `.gitignore`,
  `docker-compose.yml` (with `name: spire` — see incident below), `docker/Dockerfile`,
  `docker/initdb/01-test-db.sql`.
  - verify: `docker compose up -d --wait` → both containers healthy.
  - **Incident (fixed):** both projects' compose dirs are named `backend`, so the first Spire
    `up` collided with the reference project's stack (same project name → same containers, same
    `backend_dbdata` volume → `Access denied for user 'spire'`). Fixed by pinning
    `name: spire` in the compose file (own containers `spire-*`, own volume `spire_dbdata`)
    and rebuilding + restarting the reference project's stack in its own folder — its data
    volume was never touched and its health endpoint answers again (401 without key = its normal).
- [x] **2. Core src** — `Config`, `Db`, `Migrator`, `Request`, `Response`, `Router`,
  `HttpError`, `Cookies`, `Sessions`, `Caller`, `Audit` (namespace `Spire\`).
  - verify: all files load (composer autoload + phpunit bootstrap); `php -l` clean via container.
- [x] **3. Migrations (schema)** — `001_core` … `006_alerts`: devices, credentials, services,
  checks, heartbeats, metrics, rollups, inventory, containers, trivy scans/findings, events,
  network events (reserved for phase 5), alert rules/alerts/deliveries, audit log, sessions,
  rate limits. Idempotency via unique keys.
  - verify: `php bin/migrate.php` → `applied: 001…006` on the fresh volume.
- [x] **4. Device ingestion API** — `Devices` (provision/rotate/revoke, one-time 192-bit
  tokens, SHA-256 at rest), `Ingestion` (heartbeat, metrics, inventory, service-checks,
  events, trivy — strict validation, idempotency, per-device rate limit, clock-skew guard,
  trivy resolve-only-on-successful-scan), `Api` (routing, three auth paths, CSRF, error wrap).
  - verify: PHPUnit `DeviceAuthTest`, `HeartbeatTest`, `MetricsTest`, `ServiceChecksTest`,
    `EventsTest`, `TrivyTest`, `RateLimitTest` green (2 fixes found by tests: service-name
    charset was lowercase-only and broke `pihole-FTL`; nested `host` object unguarded).
- [x] **5. Alerts evaluator** — `Alerts` (unreachable after 180 s, 2 consecutive failures
    open, 2 successes recover, dedupe, delivery record), `Retention` (spec §17 defaults),
    `bin/evaluate-alerts.php`, `bin/rollup-metrics.php`, `bin/expire-data.php`,
    `bin/migrate.php`, `bin/secret.php`. Piggyback runs in `Api::handle` where hosting has
    no cron.
  - verify: `AlertsTest` green (virtual clock, no races); bin scripts run clean.
- [x] **6. Portal** — `index.php` (overview), `device.php` (detail incl. clock-drift flag),
  `login.php`/`logout.php`/`dev-login.php` (admin = `production.admin_email` +
  `admin_password_hash` from secrets.yml; guard cookie against login CSRF; login throttle
  optional), `_layout.php` (footer with version on every page), `assets/ui.css`,
  `assets/dashboard.js` (30 s polling).
  - verify: smoke through Apache — signed out 302, dev-login 200, footer `Spire v0.1.0`,
    CSRF-less write 403, with-CSRF 201, logout kills the session server-side.
    Two real bugs found and fixed by this smoke: `dirname(__DIR__, 2)` one level too high
    (pages loaded `/var/www/vendor/autoload.php`), and an unparenthesized nested ternary
    (PHP 8 compile error that masked the first bug).
- [x] **7. Test + run + deploy scripts** — `run.sh`/`run.ps1`, `test.sh`/`test.ps1`,
  `deploy.sh`/`deploy.ps1` (tests → build → FTPS → migrate → verify; guard rails refuse
  empty `admin_password_hash` or short `service_key`, and any secret-looking file under
  `public/`; device round trip proves the pipeline remotely).
  - verify: `.\test.ps1` fully green (phpunit 57 tests, 224 assertions + 16 smoke checks);
    all three `.ps1` parse and are pure ASCII; all three `.sh` pass `bash -n`;
    `deploy.ps1 --dry-run` correctly refuses at the guard (exit 1, nothing uploaded).
  - **Incident 2 (fixed):** PowerShell 5.1 reads BOM-less UTF-8 as CP1252, where the
    `✓`/`—`/`→` bytes decode to quote characters and scramble the parser — the first
    broken dry-run skipped the guards. All `.ps1` files are now ASCII-only. A read-only
    GET confirmed the production domain still serves the hosting provider's placeholder
    page: nothing was uploaded by the broken run.
  - **Incident 3 (fixed, first real deploy attempt 2026-12-22 12:47):** lftp died with
    `source: spire-deploy-lftp.txt: No such file or directory`. Root cause, proven by
    repro: this MSYS2 lftp opens `-f` relative to its own cwd, and the cwd `cmd` hands
    it follows neither `Set-Location` nor `Directory.SetCurrentDirectory` (cmd kept the
    shell's launch dir while the script was written elsewhere). Fix: the scratch script
    is written under `$PSScriptRoot` (absolute) and `cmd` now `cd /d`s there explicitly
    before invoking lftp. Verified rc=0 from a mismatched launch dir; script stays
    ASCII+LF. Side cleanup: a stray scratch file holding the FTP password in cleartext
    had landed in the repo root — removed, and `spire-deploy-lftp.txt` is now gitignored
    at the root level too. Nothing reached the server in any failed attempt.
  - **Incident 4 (fixed, second deploy attempt 2026-12-22):** lftp died with `unable to
    get local issuer certificate` on mirror and chmod. Proven root cause: the server cert
    is fine (openssl verified the full Sectigo E36/E46 chain, code 0; the fingerprint in
    the error matches the served cert) — but choco's lftp ships with **no CA bundle at
    all**, so `ssl:verify-certificate yes` had nothing to verify against and every
    handshake failed. Fix: deploy.ps1 copies a CA bundle (Git for Windows' `ca-bundle.crt`,
    or `$env:SPIRE_LFTP_CA_FILE`) next to the script and references it by bare name —
    this Cygwin lftp mangles Windows absolute paths in `set` values. Verified: real
    connect + login + listing (rc=0), dry-run clean, scratch files cleaned up.
  - **Incident 5 (resolved 2026-12-22): every URL on the production domain returned 403**
    ("Server unable to read htaccess file"). The leading suspect was file modes — lftp
    uploads everything 750 — but a live `chmod -R 755` probe changed nothing (the hosting
    provider appears to ignore remote chmod), and the site came up healthy on its own (domain was
    freshly created; most likely propagation finished, or a re-run server-side). Live
    state confirmed: `/api/v1/health` 200 (`v0.1.0`, production), portal root 302 to
    sign-in, login page 200, admin hash set. The web layer runs as the account user, so
    owner-only files are readable; the deploy scripts keep the `chmod -R 755 public/`
    lines anyway (no-op on that host, correct on hosts that honour chmod and run Apache
    as a different user). Two probe lessons: never `ls` a remote path that may not exist
    (this lftp/host pair hangs on it — two probes died that way), and
    `net:connect-timeout` is not a valid setting in this lftp build.
  - **Incident 6 (fixed): the first migrate on the fresh remote database 500'd.** The
    migrate route audited *before* running migrations, but `audit_log` is created by
    migration 001 — on a fresh database the audit INSERT hit a missing table. (The 500,
    rather than the 503 the front controller answers for a dead connection, also proved
    the production database itself was reachable.) Fix: audit after `run()`, plus a
    regression test that drops every table and migrates through the API
    (`testMigrateOnAFreshDatabase`) — the local suite had never exercised the
    fresh-database path, which is exactly how production met it.
  - **Incident 7 (fixed): the deploy verify's device round trip 400'd.** `deploy.ps1`'s
    `api()` helper sends no body, but provisioning requires `{"name": ...}`; the bash
    `deploy.sh` sends one, the PowerShell port did not. Fix: provision through a body
    file (PS 5.1 quote-stripping makes inline JSON unreliable). Same run also exposed
    three latent flaky tests — the ServiceChecks/Metrics/Events replay tests built
    their payload twice and could straddle a second boundary, so the "replay" inputs
    differed; they now build one payload and send it twice, stress-run 3x green.
  - **Nav + login diagnosis (2026-12-22):** the portal nav rendered "Sign out" on
    signed-out pages (the login page) — `page()` now takes `$signedIn`; verified
    locally and on the remote login page after a redeploy. The reported login failure
    was **not** a code or config fault: the remote `secrets.yml` hash matched the
    local one, the guard cookie is set correctly, and the full flow was proven with a
    known test password (correct credentials → 302 + session + dashboard 200; wrong
    password → the generic error), with `secrets.yml` restored byte-for-byte after the
    test. Conclusion: the typed password does not match the stored hash — reset it with
    `docker compose exec web php -r "echo password_hash('your-password', PASSWORD_DEFAULT);"`,
    paste it into `production.admin_password_hash`, and redeploy. (The error message
    stays deliberately generic — email and password failures look identical on purpose.)
  - **Trivy findings query + agent report (2026-12-22, owner request)**: the trivy data
    is now readable with filters — `GET /admin/trivy/findings` (JSON; `severity` comma
    list, `status`, `fixable=1`, `device`, `limit`) and `GET /admin/trivy/report.md`,
    the same data as a downloadable markdown report written for coding agents
    ("show only fixable findings, fix all now"): fixable-first sections, one ordered
    list with package, installed → fixed version, CVSS and advisory per finding.
    Device tokens stay out; the read-only api key may read. Covered by `TrivyTest`
    (suite 75 tests, 303 assertions, green).
  - **Device dashboard, findings table (2026-12-22, owner request)**: the per-device page
    now leads with the scan — digest line (packages · open CVEs · fixable), then one row
    per package with search (package/CVE/version), severity chips, a hide-no-known-fix
    toggle (on by default) and click-to-sort columns. All of it is client-side DOM work
    over data-* attributes (`public/assets/findings.js`, ~70 lines, no framework); with
    JS off the full table still renders. Sections reordered most-valuable-first: scan →
    services → containers → heartbeat → metrics → events → alerts. Latent bug fixed
    along the way: `Portal::devices()` never selected `os_version`, so every overview
    row emitted a PHP warning (production's display_errors hid it). Verified in Chrome:
    search, chips, hide-toggle, sorting, pluralisation; suite 76 tests, 312 assertions.
  - **Deploy robustness (2026-12-22):** the lftp upload in `deploy.ps1` had no timeout —
    this connection wedged twice during setup (a dead session, no error at all), and one
    such wedge would freeze the deploy forever with no output. The upload now runs in a
    background job capped at 10 minutes: a wedge fails loudly ("re-run to retry") and the
    scratch files are cleaned up either way. Verified with a full green run in 1:07.
    (The 14:09 run the owner reported as "never finishing" had in fact completed —
    `Deployed.` + exit code 0; the new admin hash it synced was verified on the server.)
  - **Owner-requested hardening + UX pass (2026-12-22):**
    - **No anonymous endpoints**: `/health` now requires any credential (api key, service
      key, device token, or session). `production.api_key` (previously dead config) is now
      the **read-only tier**: health + admin GETs; it can never write, provision, migrate or
      evaluate — those need the service key or a portal session with CSRF. Ingestion keeps
      per-device tokens (a shared key on device endpoints would be weaker, not stronger —
      per-device revocation is the point). Failed portal logins throttled per IP (20/h;
      the secrets.yml block had reference-project-era "off" values). Covered by `AuthTiersTest`.
    - **Device removal UX**: removed (disabled) devices now **leave the portal list and the
      counts** (data stays in the database — the spec's evidence stance); the detail page of
      an already-removed device shows a status note instead of a dead button; a successful
      removal sends the browser back to the overview. Covered by
      `testRemovedDevicesLeaveThePortalList`.
    - **Mobile/desktop pass**: tables wrapped in scroll containers (narrow screens swipe
      instead of crushing columns), 44px touch targets, two-up cards and tightened padding
      under 768px.
    - **Deploy verify is read-only now**: the production device round trip (provision →
      heartbeat → revoke) is gone — it left a disabled `deploy-smoke` device in the
      registry on every deploy. The pipeline is proven by the local smoke test and PHPUnit
      instead.
    - **Purge endpoint**: soft remove (portal button / `DELETE /admin/devices/<key>`)
      hides a device but keeps its data — evidence, per the spec. `DELETE
      /admin/devices/<key>/purge` (service key or session+CSRF, never the api key)
      hard-deletes the device and all its rows, for test junk and closed investigations.
      The seven `deploy-smoke` rows left by earlier deploys were purged from production.
    - **Login hardening (2026-12-22, owner request)**: the login error is now just
      "Email or password is wrong." (the secrets.yml hint leaked implementation
      details to the page; it lives in the README instead). The brute-force guard
      moved into `src/LoginGuard.php` — testable, using the `security.rate_limit`
      params: per-minute burst cap (`requests_per_minute`, default 5) **and** per-hour
      cap (`requests_per_hour`, default 20) per IP; **a successful login now clears
      the counters** (previously they never reset, so a few typos could lock a legit
      user out); stale buckets are cleaned on every failure so a rotating-IP attacker
      cannot grow `rate_limits` forever. Covered by `LoginGuardTest` (virtual clock,
      deterministic) and an end-to-end check: five wrong passwords then a throttled
      sixth, and a correct login still yields a session.
  - **Access-log mechanism (2026-12-23):** the access timeline is real now. Server
    side: `observed_at` is per event — a batch used to stamp every event with the
    ship time, which makes a timeline a lie (tests in `EventsTest`, flags in
    `Portal::flagEvents`: failed auth, a brute force that succeeded, root logins,
    high severity — evidence, not verdicts, spec 5.7). The device side is the
    journald bridge in `docs/pi-integration.md` §5, deployed as an ansible role:
    incremental cursor, a spool that survives server outages (capped, drops
    logged), event ids carrying boot + seqnum so replays dedupe. Version 0.3.0.
    Suite green: 86 tests, 338 assertions. Research verified against current
    sources 2026-12-23: trixie sshd/sudo/logind journal wording, the Raspberry
    Pi OS volatile-journal trap (raspberry-pi/trixie-feedback#55 — the role makes
    the journal persistent first, or the weekly reboot eats the history), and the
    old guide recipe's `@base64` event ids that the server validator rejects.
  - **Access-log field-name fix (2026-12-23, found on the real box):** the bridge
    collected nothing, silently — journalctl's JSON names the message `MESSAGE`,
    not `_MESSAGE` (and the clock `__REALTIME_TIMESTAMP`, not the `__REALTIMESTAMP`
    the guide's recipe invented): the transform read keys that do not exist, and
    every run exited 0 with an empty batch. Also real-world wording, verified
    against the first Pi's journal: sudo 1.9.x drops the `sudo:` prefix and the
    TTY field; sessions ride logind's `New session N of user X.` plus the ssh PAM
    stack's close; systemd 254+ unit messages are `Started UNIT - DESCRIPTION.`.
    ansible's `BECOME-SUCCESS` plumbing (621 of that box's 1863 sudo records) is
    filtered — it buries the timeline. The fixture test now carries the real field
    names; verified on the live journal: 208 events from one boot, correct users,
    sources and timestamps.
- [x] **8. Secrets wiring** — `secrets.yml`: `production.admin_password_hash` added (empty —
    **you must set it**: `docker compose exec web php -r "echo password_hash('your-password', PASSWORD_DEFAULT);"`,
    deploy refuses until then); `production.service_key` generated locally; `local:` block
    points at 18081/33082. `secrets.yml.sample` documents every key.
  - verify: `php bin/secret.php production.service_key` returns the key; login page renders
    with the account note; deploy guard trips on the empty hash.
- [x] **9. Docs** — root `README.md` (features, quickstart, install/run/test/deploy, secrets,
    device integration, security notes, layout, versioning), `backend/README.md` (endpoints,
    schema, cron, adding endpoints, security), `docs/pi-integration.md` (Ansible + Trivy +
    heartbeat + access-log tutorial, outbound-only, vault-protected tokens, Hermes note).
  - verify: every command in the READMEs matches a script that exists and runs.
- [x] **10. First deploy** — done 2026-12-22: `.\deploy.ps1` ran green end to end
  (58 phpunit tests + 16 smoke checks → build → FTPS upload → migrate → verify).
  Remote state: all 6 migrations applied, portal live (health 200 / login 200 /
  http→https 301), device round trip proven (provision → heartbeat → revoke), admin
  account configured. `database.*` (the production database) verified working — the
  migrations ran on it. `ftp.*` verified: the FTP account is Spire's *own* (correction
  to an earlier note: the reference project's domain is not on it — nothing there
  needed replacing).
- [ ] **11. First commit** — the repo has no commits yet; `git add` + commit when happy
  (not automated on purpose). `vendor/` and `build/` are gitignored; `secrets.yml` is
  gitignored by both the root and backend ignore files.
- [x] **12. Cross-device access timeline (the visualization slice)** — the pending
  timeline items from handover.md, all of them:
  - `Portal::timeline()` + `GET /admin/timeline`: every device's security events in one
    chronological view, filtered by device / event type / source address / time window /
    flagged-only (the spec's network-view filters), flags computed server-side.
  - `Portal::hourActivity()`: 24 hour-of-day bars over the last 7 days on the timeline
    page — the "offered, not built" item. Server-rendered CSS, no JS.
  - `Portal::sourceHistory()` + a `new source` flag in `Portal::flagEvents()`: a
    successful login whose source address has no earlier sighting on that device.
    History-based — no registry needed; the handover's blocker does not apply.
  - `public/timeline.php` (nav link, shareable GET-param filters), the per-device page
    gets the new-source flag too, smoke checks in test.sh/test.ps1. Version 0.4.0.
  - verify: `.\test.ps1` green — 92 tests, 382 assertions (was 86/338) + 23 smoke
    checks (was 21), including the /timeline.php answer and the bad-filter-is-a-form-
    error check. Live eyeball on the mirror: provision → ingest a failure/success pair
    and a first-ever address → all three flags render (brute force succeeded, failed
    authentication, new source); the eye device was purged afterwards.

- [x] **13. Timeline: per device, graphs on self-hosted d3 (owner request, 2026-12-23)** —
  the owner redirected the timeline slice: it should be **per device**, and the graphs
  should use **self-hosted d3** (no CDN — the CSP is `default-src 'self'` anyway, and a
  pinned local copy is what the deploy ships):
  - Vendor `d3.min.js` **7.9.2** at `public/assets/d3.min.js` (280 KB, sha256
    `912111098EA99503A6F4967361D2BBDC9DBF58CF9C678C8E27E5B02D1A07F0C1`, verified
    identical from jsdelivr and unpkg). NOT under `public/assets/vendor/`: deploy.sh's
    rsync carries `--exclude vendor` at every level and would silently drop it.
  - `timeline.php` becomes per device: `?d=<key>` shows that device's timeline; no
    `d` shows a device picker; unknown `d` is a 404. The cross-device mix is gone.
  - Two charts, server-computed data embedded in the page, rendered by
    `assets/timeline.js` (~70 lines, d3): events per hour of day (the window) and
    events by type. The CSS bars go; the server-rendered event table stays — the
    substance works with JS off, the charts are the shape.
  - `Portal::hourActivity()` gains device scope + an hours window (was days);
    new `Portal::typeCounts()`. Both bounded by retention, `shortcut:` comments kept.
  - Version 0.5.0. Smoke: picker answers, device view answers, d3 is served,
    unknown device 404s.
  - verify: `.\test.ps1` green — 93 tests, 390 assertions (was 92/382) + 25 smoke
    checks (was 23). Verified in Chrome on the mirror: d3 7.9.2 loads from the
    vendored copy, 24 hour bars + 6 labels + 4 type bars render, tooltips carry
    the counts, bar fill picks up the dark-mode CSS variable, flags render
    (brute force succeeded outranks new source, as designed). The eye device was
    purged afterwards.

- [x] **14. Email delivery via PHP mail(), the reference-app way (owner request, 2026-12-23)** —
  owner: use the reference app's PHP mailing (`mail()` + multipart) instead of SMTP.
  Its `EmailService` shape, copied in spirit: `mail()` with a
  `multipart/alternative` body (text + HTML), MIME/From/Reply-To/X-Mailer headers,
  bool return, `error_log` on failure. No SMTP client, no dependency — the host's
  sendmail path delivers.
  - `src/Mailer.php`: transport is a constructor argument (default = reference-shaped
    `mail()` wrapper) so tests assert behavior without a mail server. Recipient is
    `production.admin_email` (the portal's one account); From/Reply-To derive from
    `app.base_url` — no new config keys.
  - `Alerts::open()/resolve()` now send on transition and record the real outcome in
    `alert_deliveries` (`sent` + `failed`/`not_configured`/`sent`) — spec 10: the
    record exists even when delivery fails. Recovery transitions notify too.
  - Bounded retry (spec 10): open alerts with no successful delivery retry up to 5
    times with exponential spacing (5/10/20/40/80 min) on later evaluations.
    Failed *recovery* emails are recorded, not retried — the portal shows the state.
  - Version 0.6.0. Daily digest stays pending (separate feature, not asked for).
  - verify: `.\test.ps1` green — 99 tests, 432 assertions (was 93/390), smoke 25
    unchanged. Live on the mirror: fresh stale device → alert opens → `mail()`
    attempted (the container has no sendmail: exit 127, logged) → the delivery row
    says `sent=0 / failed` with the alert detail — the record tells the truth
    either way; purged afterwards. The mirror's three stale smoke alerts retried
    once each and stopped at the cap, as designed.

- [x] **15. The rest of spec §10: alert rules + daily digest (owner: "fix all", 2026-12-23)** —
  every rule with a data source that exists today gets implemented; the ones without
  a collector are named, not faked:
  - New rules (migration 008 inserts them): `ssh_brute_force` (N failures from one
    source in a window, defaults 5/600 s; resolves when the source goes quiet past
    the window), `unknown_ssh_login` (a success whose source has no earlier sighting
    on that device — the timeline's new-source flag, as an alert; resolves once the
    source is seen again), `disk_space` (latest `disk.free_percent` below warning/
    critical percent, defaults 15/5), `cpu_high` (mean `cpu.util_percent` over the
    duration window above 90 for 300 s), `temperature_high` (latest `hw.temp_celsius`
    above a per-device threshold, default 70), `critical_vulnerability` and
    `high_vulnerability` (open findings of that grade without an alert yet; resolve
    when no open finding remains for the package — a resolved finding is the spec's
    "successful comparable scan confirms absence").
  - Metric names are a convention the collectors must honour, documented in the
    backend README: `cpu.util_percent`, `disk.free_percent`, `hw.temp_celsius`.
    No collector sends them yet — the rules are correct logic waiting for data, and
    the tests seed the samples the way a collector would.
  - Daily digest (spec §10): `src/Digest.php` + `bin/send-digest.php` + a piggyback
    in `Api::handle`, at most one per day (guard: `digest_log` from migration 008).
    Contents: open alerts, resolved since yesterday, open findings by grade.
  - NOT built, named honestly: `container_unhealthy`, `new_privileged_account`,
    `new_listening_port`, `router_port_forward_change` — no collector sends that
    data today (Docker events, useradd, socket inventory, router syslog are phases
    4–5). A rule over empty data would be a lie.
  - Thresholds configurable through an `alerts:` block in `secrets.yml` (spec §17
    defaults built in; `alerts.temperature.devices.<key>` overrides per device).
  - Version 0.7.0.
  - verify: `.\test.ps1` green — 108 tests, 496 assertions (was 99/432), smoke 25
    unchanged; migration 008 applied on the mirror. One test per rule class (open +
    recovery), digest once-per-day guard, digest content.
  - Found while testing: the container has no sendmail, and the piggybacked
    evaluator's alerts made `mail()` warn into PHPUnit ("OK, but there were issues"
    = a failed deploy gate). Fix: `Mailer` skips `mail()` when `sendmail_path` names
    a binary that is not there — the delivery record stays honest, the warning goes.
  - Live on the mirror: five failures from one address + a first-ever login from
    another + a stale device → three alerts (brute force and unknown login carry
    their source in `service_name`), deliveries recorded `failed` (no sendmail here);
    `bin/send-digest.php` ran once and the second invocation on the same day said
    "already ran" — the guard works across processes. Purged afterwards.

- [x] **16. Finding stats: fixable + resolved, landing page and per device (owner request, 2026-12-23)** —
  the owner asked how many of the 14,865 open findings are fixable (same for the 29
  critical), a resolved statistic per device and on the landing page, and proof that
  the open count decreases when findings resolve.
  - `Portal::summary()` gains `open_findings_fixable`, `critical_findings_fixable`
    and `resolved_findings`; the overview cards carry the fixable counts as sub-lines
    (their own `[data-live]` elements — the 30 s poll keeps them fresh too) plus a new
    **resolved findings** card. The device page's scan digest gains the resolved count
    (both the findings and the no-findings branch).
  - "Fixable" = the scanner reported a `fixed_version` — the same line the device page
    and `report.md` already work from; never invented (spec 5.4).
  - "Resolved" = a finding with **no open sighting left**. Findings rows accumulate one
    per scan and every successful scan replaces the previous ones, so a raw resolved-row
    count credits findings that reappeared under a newer scan — production carries
    124,403 such rows today. The new test caught exactly that on its first run (raw 3
    vs true 1); the grouped count is the honest one, per device too.
  - The decrease guarantee: findings still resolve **only** through a successful
    comparable scan (spec §5.4, unchanged — and verified live: every open finding
    carries the newest scan's timestamp). The new test pins that the open count drops
    and the resolved count rises when a scan stops reporting a finding.
  - Production numbers, pulled through the read-only API: 14,865 open (mix
    29 CRITICAL / 854 HIGH / 5,124 MEDIUM / 2,794 LOW / 6,064 UNKNOWN), **0 fixable
    in both the open and the critical count** — Trivy reports no fixed version for any
    of them. The bridge's `.FixedVersion` mapping is correct (checked against the real
    JSON schema; every other field arrives), so this is "no fix published yet", mostly
    December-2026 CVEs on a deb13 image — not a dropped field.
  - Version 0.8.0.
  - verify: `.\test.ps1` green — 129 tests, 633 assertions (2 new), 27 smoke checks;
    rendered against the local mirror end to end (provision → two scans, one resolving →
    cards and digest show the new numbers → purged).

- [x] **17. Fixable-first portal + digestible access timeline (owner request, 2026-12-23)** —
  the owner wants to focus on what they can change, hide what they cannot fix yet,
  and get the access log at a glance while every sudo command stays visible.
  - **Overview** gains **What you can fix**: open findings whose scanner-reported
    `fixed_version` exists — severity, device, package, installed → fixed, advisory —
    most severe first. Findings without a fix hide behind a `<details>` toggle
    (top 100 shown, the count exact). The findings API gains the mirror filter
    `nofix=1` (`fixed_version = ''`); both filters set is an empty answer, never
    a contradiction.
  - **Access timeline** (`/timeline.php`): a one-line **gist** (counts by event
    kind, same window as the charts); a **Command** column — every `sudo.command`
    shows what was run, in full, in the cell's tooltip; back-to-back failed logins
    from one source+user **collapse into one run row** (×N badge, range in the
    tooltip). Collapsing is a reading aid only (`Portal::collapseRuns`, mechanical
    adjacency, failed-auth only): the API and the database keep every event. The
    device page's preview gains the Command column too.
  - **No device-side change needed**: the bridge's jq already captures the sudo
    command (`payload.command`) — verified against production payloads
    (`user=ranger as=root cmd=/usr/local/bin/keepalive.sh`). The device-side
    role is untouched. The honest limit: commands typed inside an interactive root
    shell (`sudo -i`, `su`) are not in sudo's own journal line — capturing those
    would need sudo I/O logs or auditd on the device, a deeper change.
  - Version 0.9.0.
  - verify: `.\test.ps1` green — 131 tests, 645 assertions (+2 tests), 27 smoke
    checks; rendered against the local mirror end to end (4 findings, 6 access
    events incl. a 3-failure run and a sudo command — every page shows the new
    shape → purged). Two real bugs caught on the way: a copy-semantics slip in
    collapseRuns (the new test caught it: the run row never grew) and a 7-char
    event_id in the check script the server's 8-char minimum refused (correctly).

- [x] **18. Alerts become action items: churn fix + fix-gated vulnerability rules (owner report, 2026-12-23)** —
  the owner's alert history and active-alerts table were noise on two counts; both
  were confirmed against production before anything changed.
  - **The churn (`unknown_ssh_login`)**: the rule's open condition is a historical
    fact — "a success with no earlier sighting" — and stays true forever. After a
    recovery, the next evaluation re-derived the same first login and re-opened:
    open → resolve → open at every evaluation, mailing each time. On the edge
    device that was five alerts from 10.0.0.27 in two hours — the owner's own
    desktop (31 logins, all under one account). Fix: a source is alerted on **once** (`hasAlerted`, any
    status); a returning address is known, not news. A genuinely new source still
    alerts.
  - **The noise (vulnerability rules)**: an alert is an action item, and a finding
    without a known fix is not yet one (owner decision; a deliberate deviation from
    the spec's "new finding on a successful scan" table). The rules open only while
    the package has an open finding **with a fix** — the alert names the upgrade
    ("CVE-X on pkg (installed Y -> fixed Z)"), appears the moment a fix is
    published, and resolves when the upgrade lands and a successful scan confirms
    it (spec 5.4/10). No-fix findings stay visible where they belong: the findings
    view and the daily digest.
  - **The migration**: the deploy's piggybacked evaluation closed all 137 open
    alerts in one pass (`{"opened":0,"resolved":137}`): the 136 pre-gating vuln
    alerts closed **silently** (their detail names no upgrade — mailing 137
    "recovered!" at once would be noise of a different kind), the login alert's
    recovery notified normally. A package that becomes fixable re-opens its alert,
    fix named, on the next evaluation. Production verified: 0 open alerts; findings
    untouched (14,865 open / 0 fixable / 29 critical / 3,252 resolved).
  - **A pre-existing flake, fixed on the way**: the digest piggyback (2% of API
    requests) raced DigestTest — a piggybacked digest claimed the day mid-test and
    the deploy gate caught it. The piggyback is now `app.piggyback.enabled`
    (default on; the test suite turns it off). Deterministic suite, no more
    2%-per-run coin flips.
  - Version 0.10.0.
  - verify: `.\test.ps1` green — 134 tests, 670 assertions (+3), 27 smoke checks;
    deploy gate green; production: 137 → 0 open alerts, churn stopped, version
    0.10.0 served.

- [x] **19. Device page: most valuable first (owner request, 2026-12-23)** —
  the per-device page reordered by operator value: what is wrong right now, then
  what needs patching, then what happened, then the context.
  - **Alerts move up**: `Portal::device()` orders open alerts first in the payload
    (resolved history after); the page renders the section right after the identity
    cards, and the header gains an **N open alerts** badge beside the status. A new
    test pins it (`testDevicePayloadLeadsWithOpenAlerts`): a resolved alert opened
    later must not bury the open one — plain chronology did exactly that.
  - **Scan digest leads with fixable** — the number that turns into work:
    fixable · open CVEs · packages · resolved.
  - **Access timeline** keeps its preview (every row) and gains a link to the full
    per-device timeline (filters + charts).
  - **Services**: the dead "Last check" column (always empty, duplicating "Checked
    at") is gone; failing checks lead the table, ties keep the name order.
  - Version 0.11.0.
  - verify: `.\test.ps1` green — 135 tests, 675 assertions (+1), 27 smoke checks;
    rendered against the local mirror end to end (online device, 2 open alerts,
    brute-force events, a fixable CRITICAL, a failing docker check — header badge,
    section order, digest and service order all confirmed → purged).

- [x] **20. CI, demo page, and 1.0.0 (owner request, 2026-12-23)** —
  - **CI** (`.github/workflows/ci.yml`): the owner's own test command on the
    runner — a throwaway `secrets.yml` from the sample (random keys, never real
    ones), the mirror built from the repo, then `./test.sh`: the full PHPUnit
    suite inside the PHP 8.5 container + the HTTP smoke through Apache. The
    "concrete backend" the tests need is the mirror itself, ephemeral per run.
  - **Demo page** (`.github/workflows/demo.yml` + `.github/scripts/seed-demo.sh`):
    boot the mirror, seed three devices shaped like a real fleet (healthy / the
    full story — a fixable CRITICAL, a no-fix HIGH, a resolved MEDIUM, a brute
    force, a failing service / registered-never-seen), run the evaluator so the
    alerts are real, sign in through `dev-login.php`, capture the signed-in
    pages with their assets, rewrite the site's absolute paths to file paths,
    and deploy to GitHub Pages. Refreshed on every push to main. The snapshot
    keeps the client-side parts working (findings search/sort, the d3 charts);
    dashboard.js's poll 404s quietly. Pages source must be "GitHub Actions".
  - **The scripts' executable bit**: `run.sh`/`test.sh`/`deploy.sh` were
    committed 100644; the runner (and any Linux dev) invokes them directly.
    Now 100755.
  - **1.0.0**: the first stable tag. The changelog is backfilled 0.1.0 → 1.0.0
    from progress.md and the commit contents (0.3.0–0.7.0 rode one commit; each
    entry is that milestone, not a per-commit diff).
  - verify: `.\test.ps1` green — 135 tests, 675 assertions, 27 smoke checks;
    both workflows parse (symfony/yaml in the mirror); the seeder passes
    `bash -n` and ran byte-for-byte against the mirror under Git bash (three
    devices, the evaluator opened the expected alerts, the snapshot pages carry
    the rewritten links → demo + diag devices purged).

- [x] **21. Anonymisation pass (owner request, 2026-12-23)** —
  the demo page and the project must not point at the real setup: the fleet
  examples, the demo seeder, and the incident notes carried real device keys,
  usernames, LAN IPs, local paths, and the hosting provider's name. All
  renamed to a consistent fictional fleet (Griffin / Behemoth / Chimera /
  Sphinx; user `ranger`; `keepalive.sh`; 10.0.0.x hosts; "the reference app";
  "the hosting provider"; the device-side role instead of its local path).
  Verified: a repo-wide grep for the old tokens comes back clean (the vendored
  d3 and .gitignore's dbnavigator.xml are false positives); the seeder re-ran
  byte-for-byte against the mirror and the captured pages carry only
  fictional names (purged after).
  - Limits, stated honestly: git **history** still carries the old strings
    (a rewrite is filter-repo + force-push — a separate decision); the repo's
    own name and the Pages URL carry the account handle; the LICENSE names
    the copyright holder, as licenses do.
  - Version 1.0.1 — the owner's call on 2026-12-23: history stays as pushed,
    the pass ships as a release.

## Known leftovers (deliberate, not bugs)

- `secrets.yml` still carries `production.api_key`, `nickname_salt`, `entry_hash_salt` and a
  stale database block from the copy-paste origin — Spire's code reads none of them
  (the salts were re-randomised on 2026-12-22 anyway; only `encryption_key` is actually used,
  for session-CSRF HMACs). Clean the file when you rewrite it for your server.
- `network_events` table exists but nothing ingests it yet (phase-5 router relay will).
- Alert delivery rows are recorded `sent=0 / not_configured` — SMTP wiring is spec phase 6.

## After this slice (spec phases, not built yet)

- Python `homelab-agent` package + systemd units (spec §11) — until then the Pis report via
  the cron/Ansible bridge in `docs/pi-integration.md`.
- Email alert delivery + daily digest (spec §10).
- Patch dashboard UI + acknowledge/accept-risk workflow (spec §9); finding statuses
  `open|resolved` only for now.
- Full unified timeline (the per-device access timeline with suspicion flags
  landed 2026-12-23; cross-device view and the rest of phase 4 still pending),
  network/router telemetry, Pi-hole/Docker-specific collectors,
  Wazuh PoC decision (spec phases 4–6).
- `apidocs/openapi.json` + route-parity test (the reference's `OpenApiTest` pattern) once
  the API surface stabilises.