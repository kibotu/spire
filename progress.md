# Spire — progress tracker

**Rule: update this file before starting each step.** Mark `[x]` only when the step's verify command actually passed.

Status: backend phase 1–2 slice complete and verified locally (secure ingestion foundation +
heartbeats/service checks + alerts + minimal portal + deploy tooling).
Later phases (agent package, patch dashboard UI, email delivery, Wazuh, router telemetry)
are tracked at the bottom.

## Steps

- [x] **0. Read spec + reference project** — `spec/spec.md`, `E:\repositories\PingPongMap\backend`
  (run/test/deploy pattern, docker mirror, secrets.yml-as-source-of-truth, migrations, smoke tests).
  - verify: reference scripts and layout understood; port plan set (Spire local: web **18081**, db **33082**).
- [x] **1. Repo skeleton** — `backend/composer.json`, `phpunit.xml`, `.gitignore`,
  `docker-compose.yml` (with `name: spire` — see incident below), `docker/Dockerfile`,
  `docker/initdb/01-test-db.sql`.
  - verify: `docker compose up -d --wait` → both containers healthy.
  - **Incident (fixed):** both projects' compose dirs are named `backend`, so the first Spire
    `up` collided with PingPongMap's stack (same project name → same containers, same
    `backend_dbdata` volume → `Access denied for user 'spire'`). Fixed by pinning
    `name: spire` in the compose file (own containers `spire-*`, own volume `spire_dbdata`)
    and rebuilding + restarting PingPongMap's stack in its own folder — its data volume was
    never touched and its health endpoint answers again (401 without key = its normal).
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
    GET confirmed `spire.kibotu.net` still serves the hosting provider's placeholder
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
  - **Incident 5 (resolved 2026-12-22): every URL on spire.kibotu.net returned 403**
    ("Server unable to read htaccess file"). The leading suspect was file modes — lftp
    uploads everything 750 — but a live `chmod -R 755` probe changed nothing (kasserver
    appears to ignore remote chmod), and the site came up healthy on its own (domain was
    freshly created; most likely propagation finished, or a re-run server-side). Live
    state confirmed: `/api/v1/health` 200 (`v0.1.0`, production), portal root 302 to
    sign-in, login page 200, admin hash set. The web layer runs as the account user, so
    owner-only files are readable; the deploy scripts keep the `chmod -R 755 public/`
    lines anyway (no-op on kasserver, correct on hosts that honour chmod and run Apache
    as a different user). Two probe lessons: never `ls` a remote path that may not exist
    (this lftp/kasserver pair hangs on it — two probes died that way), and
    `net:connect-timeout` is not a valid setting in this lftp build.
  - **Incident 6 (fixed): the first migrate on the fresh remote database 500'd.** The
    migrate route audited *before* running migrations, but `audit_log` is created by
    migration 001 — on a fresh database the audit INSERT hit a missing table. (The 500,
    rather than the 503 the front controller answers for a dead connection, also proved
    the `d0497527` database itself was reachable.) Fix: audit after `run()`, plus a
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
      the secrets.yml block had PingPongMap-era "off" values). Covered by `AuthTiersTest`.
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
  account configured. `database.*` (`d0497527`) verified working — the migrations ran
  on it. `ftp.*` verified: `w022a951` is Spire's *own* account (correction to an
  earlier note: `pingpong.kibotu.net` is not on it — nothing there needed replacing).
- [ ] **11. First commit** — the repo has no commits yet; `git add` + commit when happy
  (not automated on purpose). `vendor/` and `build/` are gitignored; `secrets.yml` is
  gitignored by both the root and backend ignore files.

## Known leftovers (deliberate, not bugs)

- `secrets.yml` still carries `production.api_key`, `nickname_salt`, `entry_hash_salt` and a
  `d0497527` database block from the copy-paste origin — Spire's code reads none of them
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
- Unified timeline, network/router telemetry, Pi-hole/Docker-specific collectors,
  Wazuh PoC decision (spec phases 4–6).
- `apidocs/openapi.json` + route-parity test (the reference's `OpenApiTest` pattern) once
  the API surface stabilises.