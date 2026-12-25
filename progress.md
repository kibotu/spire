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

## Next, by the owner

1. Commit, push and deploy step 10. The new install command works with the existing `v2.0.0` tag.
