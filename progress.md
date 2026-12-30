# Progress

**Rule: update this file before starting a step. `[x]` only once its check has passed.**

Goal: open the portal and know in seconds whether every device is **patched**,
**running** and **showing no signs of intrusion**, with the action items first.

History before this overhaul lives in git and [CHANGELOG.md](CHANGELOG.md).

## Decisions

| Topic | Decision |
|---|---|
| Collectors | Live here, in `agent/`: generic, tested, one source. Provisioning tools install a pinned version |
| Automation | Ansible uses its own account, so people and automation are told apart |
| Immediate mail | Security concerns, device or service down, disk nearly full. The rest waits for the digest |
| Evaluation | Any device's heartbeat triggers it, at most once a minute. Cron is optional and covers the case where every device goes silent at once |
| Security alerts | Stay open until acknowledged. They never resolve themselves |
| "Up to date" | No pending updates and no pending reboot, per the package manager. CVEs without a fix are one quiet line, not an alarm |
| Wording | "No signs of intrusion", never "safe": a rooted device can lie |
| Git history | Stays as pushed. Current files carry no real identifiers |

## Steps

- [x] **0. Baseline**: 136 tests and the smoke test green before any change.
- [x] **1. Agent: access events**. Move the journal transform into `agent/` and close the gaps:
      interactive sudo, wrong sudo passwords, denied sudo, account changes. Only trust lines whose
      journal metadata proves the sender. Label automation instead of dropping it. Redact secrets in commands.
  - check: fixture test covers each gap, including a forged login that must not count.
- [x] **2. Agent: updates, services, listeners, metrics**. Pending updates, last update, last full upgrade,
      reboot needed, failed units, listening ports, disk, temperature, load.
  - check: fixture tests, plus a run in a clean Debian container.
- [x] **3. Backend: ingestion and schema** for the new reports. Trivy findings are one row each now, not one per scan.
  - check: PHPUnit for validation, idempotency and older agents still being accepted.
- [x] **4. Backend: alerts**. Heartbeat-driven evaluation, acknowledge, the alert gaps, mail policy.
  - check: a repeat login no longer closes its own alert; a success after one failure still alerts.
- [x] **5. Backend: read model**. Verdicts, action items, activity grouped by actor, uptime.
  - check: PHPUnit for each verdict, including "unknown" when data is missing or old.
- [x] **6. UI**. Home, Activity, Updates, Device, Devices. Timeline graph, search and filters, day/night theme.
  - check: smoke test, plus screenshots at phone and desktop width in both themes.
- [x] **7. Ansible project**. Install the agent from here, add the automation account, remove duplicates and leftovers.
  - check: against a throwaway Pi: bootstrap and site run twice, the second time nothing changes. A live run needs the owner's vault password.
- [x] **8. Docs and cleanup** in both projects: README, changelog, demo seeder, unused files.
  - check: a clean checkout on Linux goes from nothing to green tests and a demo with Docker alone; no real identifiers in tracked files here.
- [x] **9. Final pass**: upgrade from 1.0.1 with 238,000 finding rows (2.3 s), full suite on MariaDB and MySQL, the documented install on a fresh machine.

- [x] **10. Setup that's hard to get wrong**, after the first real rollout. Both READMEs split into
      set up once and everyday use. Agent install without git. All deploy tools named. The Ansible project
      gets a `pis` command instead of long docker lines, and can print its public key again.
  - check: the `pis` commands on a clean copy against a stand-in Pi, including the failures from the rollout;
    the agent download on a bare Debian without git; the full suite here. Not run: a real deploy, a real Pi.

## Schedules feature (2.3.0)

Goal: a **Schedules** tab and a device-page section that answer, per machine: what runs on a
schedule, did it run, when exactly, how long ago, and when is it due again. Every stock
scheduling mechanism is collected: cron files (`/etc/crontab`, `/etc/cron.d`, user crontabs),
the `cron.{hourly,daily,weekly,monthly}` directories, anacron, systemd timers, `at` jobs and a
pm2 hint. The agent sends it hourly with the existing updates run — no new timer, no new
install step beyond two new library files.

Decisions:

- **cron cannot say whether a job succeeded.** It logs the start, never the result. Timers can
  (the triggered unit's own state). So cron and anacron entries show *when* they last ran and
  the result stays unknown — never "ok". A timer's result is the triggered unit's exit state.
- **Next run is computed on the server** from the schedule spec, in the device's own timezone
  (`devices.timezone`, taken from `/etc/timezone`). Timers and `at` carry the exact moments the
  machine itself reports. "Unknown" is never shown as a time.
- **The agent never sends what it cannot prove.** It sends only whole reports; a partially
  failed collection skips the send, so a bad read never wipes the table.
- pm2 gets a hint (which processes it keeps alive), not a parse of its internal cron.

Steps:

- [x] **A. Agent: the schedules collector**. `lib/schedules.jq` plus the shared `lib/redact.jq`
      (moved out of `events.jq` so both reports redact the same way). Collects all the sources
      above, matches last-run evidence from the journal (CRON, anacron) with `/var/log/syslog`
      beside it, redacts commands. Hourly, inside the existing `updates` run; `show schedules`
      for debugging.
  - check: `tests/schedules.sh` fixture test green, `events.sh`, `delivery.sh`, `updates.sh`
    still green, shellcheck clean. **Done 2026-12-29**: all four test scripts green in a
    Debian 13 container, shellcheck clean. The formats were checked against a real machine
    first (cron, anacron, at, systemd 257): anacron logs backticks and `terminated (exit
    status: N)`, `systemctl show` prints properties in no particular order, cron skips
    dotted names in `cron.d`, and a successful oneshot loses its `ExecMainStartTimestamp` -
    so timer results come from the journal's `Finished`/`Failed` lines, the way the update
    report already reads them.
- [x] **B. Backend: schema, ingestion, read model**. Migration 013: `{p}schedules` (one row per
      job per device, replace semantics like containers) and `devices.timezone`.
      `POST /schedules` validates strictly. `Schedules` class: the read queries and the cron
      expression to next-run computation, in the device's timezone.
  - check: PHPUnit for validation, replacement, late deliveries, the parser, and the device read.
    **Done 2026-12-29**: 11 new tests (parser at fixed moments incl. DST, replace, late
    delivery, refusals, worst-first order), full suite 162 tests green. One rule needed its
    own validator: `next_run_at` is allowed ahead (a year at most), `last_run_at` never.
- [x] **C. UI: the Schedules tab and the device section**. Worst first: failed last, then never
      ran, then the oldest run. Filter box, exact time in the tooltip, human "ago" and "in".
  - check: the smoke test covers the new page; checked at phone and desktop width, both themes.
    **Done 2026-12-29**: tab + device section share one renderer; columns ordered so a phone's
    first screenful answers "did it run" (Result before the times); screenshots read at
    1440/390 px in light and dark, no overflow, no console errors.
- [x] **D. Docs, version, demo**. READMEs, CHANGELOG, `seed-demo.php`, `snapshot-demo.sh`,
      version 2.3.0 in `agent/VERSION` and `src/Api.php`.
  - check: the full suite green, the demo renders with schedules.
    **Done 2026-12-29**: both READMEs, CHANGELOG under Unreleased, the main README's everyday
    table, demo data for all four devices, demo snapshots and the smoke test cover the tab.
    `./test.ps1`: 162 tests and the whole smoke green.
- [x] **E. Ansible (e:/pis)**: bump the pin to 2.3.0 once the tag exists, README schedule table,
      progress entry.
  - check: syntax check; the pin only works after `v2.3.0` is tagged in this repo.
    **Done 2026-12-29**: pin bumped, README line added, log entry written; `site.yml` and
    `bootstrap.yml` syntax checks green through the `pis` toolbox. Nothing deployed, and the
    role clones `v2.3.0`, so the tag has to exist before the next run.

## Next, by the owner

1. Done 2026-12-29: committed, pushed and tagged `v2.3.0`; the backend is deployed (migration
   013 applied, health serves 2.3.0); all four Pis run agent 2.3.0 and navi's schedules are
   in production.
2. The navi scan-timer failure has its fix (thirty-minute scan, fixable-first clip) and
   ships as 2.4.1, but is not deployed yet. After the deploy and an agent update on navi,
   check `sudo journalctl -u spire-agent@scan -e` there.
   Done 2026-12-30: the fix ships in every release since 2.4.1 and navi's scans run. But
   `.\pis scan` fails on the other three Pis for a new reason — no space in the unit's
   private tmpfs — see step Q below.
3. The pin bump in e:/pis is in the working tree, uncommitted (this repo commits on request).
   The other three Pis send their schedules on their hourly tick.
4. Sortable columns and filters on the Schedules tab (step F below) are done and verified but
   also uncommitted, like the rest of this list.
5. The 2.6.1 scan-space fix (step Q) sits uncommitted in the working tree: commit it, tag
   `v2.6.1`, push the tag — the Pis install from the tag. Then `.\pis run` updates the four
   agents and `.\pis scan` should finish on all of them. The pin in e:/pis is bumped in its
   working tree too.

- [x] **F. Schedules tab: sortable columns and filters**. Every header sorts (aria-sort,
      stable, arrows in the CSS); the filter bar holds device, kind and the row's answer —
      failed last / future schedules / past runs — beside the search box. Worst-first stays
      the arriving order; sorting is something you choose.
  - check: smoke seeds a schedule and greps for both controls; the browser exercised the
    sorts (ascending, descending, aria-sort), every filter, the search and the no-matches
    line; screenshots at 1440 and 390 px, light and dark. **Done 2026-12-29**: suite and
    smoke green (162 tests), behaviour checked live.
- [x] **G. Demo workflow: re-runs that do not stack artifacts**. Re-running a failed demo
      job uploaded a second `github-pages` artifact into the same run and `deploy-pages`
      refuses duplicates. The job now drops its own earlier artifacts before uploading.
      The first failure was a different story: the artifact API answered an empty list for
      the artifact it had just created — transient, and with the cleanup in place a re-run
      is a valid remedy again.
  - check: a fresh run green, and the demo page serves the sortable table.

## Security and robustness pass

- [x] **H. Agent reports stay inside the server's limits**. New redaction rules for `sshpass -p`,
  `curl -u`/`--user` and `mysql -p <secret>`. Event payload strings are clipped to 1024 JSON
  bytes. Schedule keys are made legal and unique (hashed when changed), and schedule fields are
  clipped to the server's byte limits — one odd pm2 name or a long command no longer rejects the
  whole hourly report.
  - check: `agent/tests/events.sh`, `schedules.sh`, `delivery.sh`, `updates.sh` green.
    **Done 2026-12-29**: all four green.
- [x] **I. Backend limits, retries and atomic writes**. A per-device daily byte budget (16 MiB)
  beside the per-minute and per-hour caps; rate-limit cleanup only touches its own buckets.
  Unapproved listeners capped at 500 per device. Event payloads must be JSON objects; alert
  text survives non-string payload fields. A failed digest send releases the day for a retry.
  Device rotate, revoke and purge are one transaction each. The write-only `services` table is
  dropped (migration 014).
  - check: `cd backend && .\test.ps1` green, including the new tests.
    **Done 2026-12-29**: 168 tests, 910 assertions, smoke green.
- [x] **J. Deploy verify checks dev-login**. `deploy.sh` and `deploy.ps1` fail unless
  `/dev-login.php` answers 302 to `/login.php?error=disabled` without a session cookie.
  Changelog updated under Unreleased.
  - check: script syntax checks; the verify step itself runs on the next deploy.
    **Done 2026-12-29**: `bash -n` and PowerShell parser clean; header check exercised on
    sample good and bad responses; live check runs on the next deploy.

## After the grill

- [x] **L. Trivy names and the Patched verdict**. Accept the package names Trivy actually
      reports (`libc6:armhf`, `@scope/pkg`, module paths). A failed or stale last scan is
      unknown, never "fully patched". Never-scanned stays optional.
  - check: PHPUnit for the new names, the refused space, a failed scan and a stale scan;
    `.\test.ps1` green.
    **Done 2026-12-29**: 171 tests, 926 assertions, smoke green. Production was not deployed.
- [x] **M. Sign-in**. The login form keeps `?next=`. A production hit on `dev-login.php`
      shows that password-less sign-in is off.
  - check: smoke greps the login page for the hidden `next` field and the disabled message.
    **Done 2026-12-29**: both smoke checks green.

## Scan timer (2.4.1)

- [x] **N. A scan outlasts a slow disk and a big report**. Thirty minutes instead of
      Trivy's default five. A report over the server's 20 000 findings is clipped:
      findings with a fix go first, most severe within each group, then the most severe
      of the rest, and the scan says partial, so nothing left out looks resolved. The
      overview names a partial scan unknown instead of failed.
  - check: `agent/tests/scan.sh` green (11 checks), all four agent scripts and the full
    backend suite green. **Done 2026-12-29**: 171 tests, 928 assertions, smoke green.

## Scan dedup (2.5.0)

- [x] **O. One finding per source package.** Advisories name source packages, so one
      kernel CVE landed on every binary built from it. The scan resolves each package
      to its source name and counts each CVE once per source. The nightly scan is the
      rootfs scan Trivy documents for a host machine, with `--list-all-pkgs` so every
      package is in the report.
  - check: `agent/tests/scan.sh` green (14 checks, three new); events, delivery,
    updates and schedules suites green. **Done 2026-12-29**: tagged v2.5.0.
    Open: the overview's fixable join still matches binary package names, so
    source-named findings no longer match pending kernel updates. Owner decides.

## Board model and scanner version (2.6.0)

- [x] **P. The device page knows the board and the scanner.** The agent reads the device
      tree's model into the heartbeat; the server stores it (`devices.model`, migration
      016) and the device page's About lists it. The Updates section names the Trivy
      version and database behind the last scan.
  - check: HeartbeatTest for storage, keep-what-was-said and the length limit; the smoke
    test greps the device page for both; agent tests still green.
    **Done 2026-12-30**: 172 tests, 937 assertions and the whole smoke green; all five
    agent test scripts green under git bash; shellcheck clean on the CI targets. The page
    was checked at 390 and 1440 px in both themes. Tagged and pushed as v2.6.0. Not run
    on a real Pi: the model line appears once a Pi with the new agent reports. The pin in
    e:/pis is bumped in its working tree, uncommitted, like the last one.

## Scan space on small machines (2.6.1)

- [ ] **Q. The scan fits on a small machine.** The unit's private /tmp is a tmpfs of half
      the RAM; Trivy's database downloads and the scan report outgrew it on every Pi but
      navi, so the scan died with "no space left on device". The agent keeps its temporary
      files on disk, in the state directory.
  - check: the five agent test scripts green; a real Pi with a small tmpfs completes a scan.
    Tests done 2026-12-30: all five green under git bash, shellcheck clean on the CI targets,
    the two versions match. The real-Pi part waits for the tag and the next run.
