# Homelab Observability & Security Platform
## Roadmap and technical implementation specification

**Status:** Proposed architecture  
**Scope:** Four Raspberry Pis initially, with room for additional Linux PCs and services  
**Central platform:** Existing authenticated PHP/MySQL webserver  
**Primary goals:** Reliable service/device heartbeats, vulnerability and patch visibility, and a trustworthy security/network activity timeline.

---

## 1. Executive summary

Build a central, self-hosted portal that answers three questions:

1. **Is the infrastructure healthy?** Device heartbeats, service checks, Docker health, and resource metrics.
2. **What needs patching?** Software inventory, Trivy findings, installed/fixed versions, and remediation history.
3. **What happened?** A searchable, timestamped history of authentication, network, system, application, and container events.

The four initial Raspberry Pi roles are:

| Device | Role | Primary services |
|---|---|---|
| Pi 01 | Hermes | Hermes Agent, Telegram integration |
| Pi 02 | Docker runner | Docker Engine and future containers |
| Pi 03 | Display | MagicMirror / Node.js |
| Pi 04 | DNS | Pi-hole |

Each Pi runs a small outbound-only collector. The central server ingests authenticated reports over HTTPS, stores normalized data in MySQL, evaluates alert rules, and presents the data through the existing PHP/HTML/CSS/JavaScript website.

**Recommended principle:** keep the central portal custom and relatively small; use mature specialist tools for security collection where they materially reduce risk and maintenance. Evaluate Wazuh for host security telemetry rather than attempting to recreate a SIEM.

## 2. Goals and non-goals

### Goals

- Detect missing devices and failed services quickly.
- Monitor host and application health independently.
- Maintain an inventory of devices, services, packages, and container images.
- Run scheduled Trivy scans and show actionable remediation information.
- Record security-relevant events with consistent timestamps and source attribution.
- Collect useful network evidence from the router/firewall, Pi-hole, and hosts.
- Distinguish known-device activity from unknown or suspicious activity without claiming that an IP address proves a person's identity.
- Provide configurable email alerts, deduplication, recovery notifications, and summaries.
- Continue collecting locally during central-server outages and forward queued data later.
- Keep the home network private: devices initiate outbound connections; no inbound port forwarding to the Pis is required.

### Non-goals for the first release

- Full packet capture or deep packet inspection.
- A promise to identify the human behind every connection.
- Remote arbitrary command execution from the portal.
- A general-purpose log analytics platform.
- Replacing the router/firewall.
- Storing every raw access log forever.
- Building a custom SIEM when an established security agent can provide the required telemetry.

## 3. Architecture

```text
                    HOME NETWORK
  ┌──────────────────────────────────────────────────────────┐
  │                                                          │
  │  Pi 01: Hermes       Pi 02: Docker runner                 │
  │  ┌───────────────┐   ┌──────────────────────────────┐     │
  │  │ Hermes        │   │ Docker Engine                │     │
  │  │ Host agent    │   │ Host agent + Docker collector│     │
  │  │ Trivy         │   │ Trivy + container inventory  │     │
  │  └───────┬───────┘   └──────────────┬───────────────┘     │
  │          │                         │                     │
  │  Pi 03: MagicMirror    Pi 04: Pi-hole                      │
  │  ┌───────────────┐   ┌──────────────────────────────┐     │
  │  │ MagicMirror   │   │ Pi-hole                      │     │
  │  │ Host agent    │   │ Host agent + API collector   │     │
  │  │ App checks    │   │ DNS health and query metrics │     │
  │  │ Trivy         │   │ Trivy                        │     │
  │  └───────┬───────┘   └──────────────┬───────────────┘     │
  │          │                         │                     │
  │          └────────────┬────────────┘                     │
  │                       │                                  │
  │   Router/firewall ────┼── syslog / DHCP / firewall logs  │
  └───────────────────────┼──────────────────────────────────┘
                          │ outbound HTTPS / authenticated
                          ▼
              ┌─────────────────────────────┐
              │ Existing remote webserver  │
              │                             │
              │ PHP ingestion API           │
              │ Authentication / validation│
              │ MySQL                       │
              │ Alert evaluator + SMTP      │
              │ PHP dashboard + JS charts   │
              └─────────────────────────────┘

        Optional specialist security backend:
        Wazuh manager/indexer/dashboard, hosted separately
        or on suitable infrastructure; PHP portal remains
        the primary user-facing entry point.
```

### Data flow

1. A local collector gathers host, service, package, container, and security events.
2. Collectors timestamp events in UTC and assign unique event IDs.
3. Reports are sent to the central API over HTTPS using per-device credentials.
4. If the central server is unavailable, collectors persist reports locally and retry with backoff.
5. The API authenticates, validates, rate-limits, and stores accepted data.
6. A scheduled central worker evaluates heartbeat state, thresholds, vulnerability changes, and alert transitions.
7. The portal queries central data and displays device state, findings, and event history.

### Network rule

No inbound connection from the public internet to a Raspberry Pi is required for monitoring. Agents initiate outbound HTTPS. The central portal must never expose MySQL or Docker sockets.

## 4. Device and service model

Treat devices and services as separate entities.

### Device inventory

Each device has:

- Stable generated device ID (not derived solely from hostname or IP).
- Display name and role.
- OS name/version, kernel, architecture, hostname.
- Agent version.
- Primary LAN IP and observed interfaces.
- First-seen and last-seen timestamps.
- Credential status and credential rotation timestamp.
- Tags and notes.
- Enabled/disabled state.

Initial records:

| Device ID (example) | Display name | Role |
|---|---|---|
| `pi-hermes-01` | Hermes Pi | AI/control |
| `pi-docker-01` | Docker runner | Workloads |
| `pi-mirror-01` | MagicMirror Pi | Display |
| `pi-dns-01` | Pi-hole Pi | DNS |

Use generated IDs in production; examples above are labels only.

### Service inventory

A service belongs to a device and has one or more checks.

| Service | Checks |
|---|---|
| Hermes | systemd/process state; application health endpoint if available; Telegram integration status if safely observable |
| Docker Engine | daemon state; API availability locally; container inventory; container health/restarts |
| MagicMirror | systemd/process state; HTTP response; Node.js version; recent application errors |
| Pi-hole | DNS query test; API health; blocking state; upstream resolution; service/process state |

A service is not healthy merely because its process exists. Use functional checks where possible. For example, test DNS resolution through Pi-hole, not just whether `pihole-FTL` is running.

### Generic future container checks

Discover containers locally and report:

- Container ID, name, image, tag, digest.
- Running/stopped/restarting state.
- Health-check state, if configured.
- Restart count and last state transition.
- CPU and memory usage (sampled, not every Docker event).
- Published ports and mount metadata, with secrets/path-sensitive fields excluded.
- Image architecture and creation time.

Do not give the remote portal direct access to the Docker socket. The local collector may use a narrowly scoped local interface. Prefer read-only access where feasible; Docker socket access is effectively root-equivalent and must be treated accordingly.

## 5. Monitoring and collection specification

### 5.1 Heartbeats and availability

- Host heartbeat: every 60 seconds.
- Service checks: every 60 seconds for critical services; slower intervals for low-value checks.
- Central stale threshold: 3 missed intervals (initially 3 minutes).
- Recovery: mark healthy after 2 consecutive successful checks.
- Record check result, latency, error category, collector timestamp, and server receipt timestamp.
- Detect clock drift and flag timestamps that are materially out of sync.
- Do not interpret a missing report as proof of shutdown, and do not claim reachability the server cannot measure (devices report outbound only); label it **stale — no recent heartbeat**.

Suggested checks:

| Check | Initial interval | Failure condition |
|---|---:|---|
| Host heartbeat | 60 sec | No report for 3 min |
| SSH service | 60 sec | Local service check fails |
| Hermes | 60 sec | Process/service or health check fails |
| Docker daemon | 60 sec | Daemon unavailable |
| Container health | 60 sec | Unhealthy or unexpected stopped state |
| MagicMirror HTTP | 60 sec | Expected HTTP response absent |
| Pi-hole DNS | 60 sec | Known test lookup fails |
| Pi-hole API | 2 min | API unavailable or invalid response |
| Disk / RAM / temperature | 60 sec | Configurable threshold exceeded |

Avoid alerting on transient one-sample failures. Use consecutive-failure thresholds and recovery hysteresis.

### 5.2 Host metrics

Collect at a modest interval (60–300 seconds):

- CPU utilization and load average.
- Memory and swap usage.
- Disk capacity and inode usage.
- CPU temperature where supported.
- Network interface byte/packet counters and link state.
- Uptime and boot ID.
- Process/service state for monitored applications.

Store raw samples for a limited period, then roll up. Example retention: 7 days of one-minute samples and 90 days of hourly aggregates. Tune based on MySQL capacity.

### 5.3 Software and version inventory

Collect:

- OS release and kernel.
- Installed package name, version, architecture, and package source where available.
- Runtime versions (Python, Node.js, PHP, etc.) relevant to installed services.
- Docker images, tags, digests, and platform.
- Known application versions where a reliable version source exists.
- Agent and scanner versions.

A version being old is not automatically a vulnerability. Display package updates separately from CVE findings and avoid claiming that a floating Docker tag identifies the exact running image; use immutable digests.

### 5.4 Trivy scanning

Run scans locally on each device, with heavier image scanning focused on the Docker runner.

Recommended scan coverage:

- OS packages and filesystem.
- Application dependency manifests/lockfiles where present.
- Docker images used by running or locally stored containers.
- IaC/configuration files when relevant.
- Secret scanning only with carefully defined scope and safe report handling.

Initial schedule:

- OS/filesystem scan: daily.
- Docker image scan: after image pull/update and daily for images in use.
- Dependency scan: daily or after deployment, depending on change frequency.
- Manual on-demand scan: local administrative action initially; do not add remote arbitrary command execution.

Output JSON in a versioned schema. Normalize findings centrally while retaining the scanner version, database timestamp, target identifier, and report timestamp.

Store per finding:

- Vulnerability ID and aliases.
- Package/component name and installed version.
- Fixed version(s), if known.
- Severity and CVSS data when provided.
- Target device/image/filesystem.
- Primary URL/reference.
- First detected, last detected, and resolved timestamps.
- Scanner and vulnerability database versions.
- Status: open, accepted risk, fixed, not affected, or under review.

**Patch view:** group by device and package; prioritize severity, fix availability, exposure, and whether the vulnerable component is actually in use. Show exact installed and fixed versions when the scanner provides them. Do not invent a fixed version when none is reported.

A vulnerability disappearing from one scan should not immediately be considered fixed if the scan failed or the target was omitted. Require a successful comparable scan before resolving findings.

### 5.5 Security and audit events

Capture high-value events first:

| Event family | Linux/source |
|---|---|
| SSH authentication success/failure | journald, auth log, sshd |
| User sessions | logind, utmp/wtmp where available |
| sudo / privilege escalation | sudo logs; audit framework if required |
| User/group changes | audit rules and system logs |
| Package installation/removal | dpkg/APT logs |
| Service start/stop/failure | systemd journal |
| Docker lifecycle | Docker events |
| Listening ports | periodic socket inventory |
| Important file changes | auditd or Wazuh FIM |
| Agent stopped/disabled | missing heartbeat plus local service state when recovered |
| Pi-hole DNS activity | Pi-hole API/logging, with privacy-aware retention |
| Router/firewall activity | router syslog, firewall events, DHCP lease events |

Do not collect all process executions by default. It can be noisy, expensive, and privacy-sensitive. Start with authentication, privilege escalation, package changes, service changes, Docker changes, and targeted file integrity monitoring.

### 5.6 Network visibility

Use multiple sources because no single source sees everything:

1. **Router/firewall:** inbound/outbound allow/deny events, DHCP leases, port-forwarding changes, VPN peer events if supported.
2. **Host logs:** SSH and local service access, authentication, listening ports, and relevant firewall events.
3. **Pi-hole:** DNS client activity, query counts, blocked domains, and upstream failures.

Ask the router to forward syslog to a suitable collector. If the PHP hosting provider cannot accept syslog directly, run a small relay on the home network or a separate host that forwards normalized events over HTTPS. Do not expose a public syslog port.

DNS logs can reveal browsing habits. Define retention, restrict access, and avoid storing query-level data indefinitely unless there is a clear need.

### 5.7 Identity and attribution

An IP address does not prove who used a device. DHCP addresses can change, NAT can obscure sources, and credentials can be shared or stolen.

Improve attribution with:

- Stable device registry.
- DHCP lease history and MAC address mapping.
- Per-person/per-device VPN identities where possible.
- SSH public-key fingerprints and account names.
- Separate named Linux accounts; avoid shared admin accounts.
- sudo audit records.
- Trusted-device labels maintained by the administrator.

Use event classifications such as:

- Known device / known account.
- Known device / unusual activity.
- Unknown device.
- Failed authentication.
- Successful authentication from an unrecognized source.
- Privileged action requiring review.

Do not label an event “you” solely because it came from a familiar IP address.

## 6. Security architecture

### Device-to-server authentication

- HTTPS only; validate TLS certificates.
- One independent credential per device.
- Store only a strong hash of API tokens centrally.
- Support token rotation and revocation per device.
- Use request size limits, rate limits, and strict schema validation.
- Include event IDs and timestamps; reject malformed or replayed requests where appropriate.
- Never put credentials in command-line arguments or logs.
- Keep device credentials readable only by the agent service account/root.
- Do not allow agents to choose arbitrary database table names, paths, or commands.

For stronger authentication, consider per-device client certificates (mTLS) in a later phase. Do not build a custom cryptographic protocol.

### Dashboard security

- Existing website authentication, with MFA if available.
- Authorization checks on every API and page request.
- Secure, HttpOnly, SameSite cookies.
- CSRF protection for state-changing browser actions.
- Prepared SQL statements.
- Output encoding and Content Security Policy.
- Login rate limiting and session expiry.
- Audit administrative actions.
- Keep the portal and API behind HTTPS.
- Do not expose MySQL, Docker sockets, or internal management ports.

### Hermes and Docker runner boundary

Hermes is a high-value control plane because it is Telegram-accessible and can influence another Pi.

- Do not grant Hermes unrestricted Docker socket access.
- Expose a narrow local operation interface on the Docker runner.
- Allowlist approved operations and images where practical.
- Require explicit approval for destructive or privileged actions.
- Authenticate the Hermes-to-runner channel independently.
- Log every requested and completed operation with actor, target, result, and timestamp.
- Keep monitoring credentials separate from workload-control credentials.

### Tamper resistance and evidence quality

A compromised host may alter its local logs or stop its agent. Central collection reduces, but does not eliminate, this risk.

- Forward important events promptly.
- Keep server receipt timestamps as well as device timestamps.
- Restrict database write access to the ingestion service.
- Back up event data off-host.
- Consider append-only storage or immutable backups for security events.
- Monitor collector gaps and agent restarts.
- Keep time synchronized using NTP.
- Document that absence of an event is not proof that an action did not happen.

## 7. Central PHP application

Suggested layout:

```text
observability/
  public/
    index.php
    login.php
    logout.php
    dashboard/
      index.php
      devices.php
      device.php
      services.php
      security.php
      patches.php
      network.php
      timeline.php
      alerts.php
      settings.php
    api/
      v1/
        heartbeat.php
        metrics.php
        inventory.php
        events.php
        trivy.php
        service-checks.php
  src/
    Auth/
    Api/
    Ingestion/
    Inventory/
    Monitoring/
    Vulnerabilities/
    Events/
    Alerts/
    Mail/
    Database/
  bin/
    evaluate-alerts.php
    rollup-metrics.php
    expire-data.php
  assets/
    css/
    js/
  config/
    config.example.php
```

Keep secrets and production configuration outside the public document root. Use a Composer autoloader and a maintained mail library if needed. Avoid building a framework-sized abstraction layer for a small application.

### API design

Version the API from the start. Suggested endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/heartbeat` | Host heartbeat and agent status |
| POST | `/api/v1/metrics` | Host metric batch |
| POST | `/api/v1/inventory` | OS/package/runtime/container inventory |
| POST | `/api/v1/service-checks` | Service check results |
| POST | `/api/v1/events` | Normalized security/system events |
| POST | `/api/v1/trivy` | Trivy scan metadata and findings |

Use JSON request bodies. Authenticate the device before processing. Return a clear status and accepted/rejected counts. Support idempotency using event IDs and scan IDs.

Do not create a general-purpose remote execution endpoint.

### Example heartbeat payload

```json
{
  "schema_version": 1,
  "device_id": "pi-docker-01",
  "agent_version": "0.1.0",
  "observed_at": "2026-12-22T10:00:00Z",
  "boot_id": "example-boot-id",
  "host": {
    "hostname": "docker-runner",
    "os": "Debian",
    "architecture": "aarch64",
    "uptime_seconds": 86400
  },
  "services": [
    {
      "name": "docker",
      "status": "healthy",
      "check": "daemon",
      "latency_ms": 8
    }
  ]
}
```

Treat this as an illustrative schema, not a final wire contract. Define JSON Schema or equivalent validation and test compatibility before deploying agents.

## 8. MySQL data model

Use migrations and foreign keys. Store timestamps in UTC. Use InnoDB. Use JSON for bounded, genuinely variable metadata, not as a substitute for relational columns used in filtering and joins.

Core tables:

| Table | Important fields / purpose |
|---|---|
| `devices` | Stable ID, name, role, OS, architecture, state |
| `device_credentials` | Device ID, token hash, created/revoked/rotated timestamps |
| `services` | Device ID, service name, check configuration |
| `service_checks` | Status, latency, checked_at, error category |
| `heartbeats` | Device ID, observed_at, received_at, agent version |
| `metric_samples` | Device ID, metric name, value, observed_at |
| `metric_rollups` | Device ID, metric, bucket, aggregates |
| `software_inventory` | Device ID, package/component, version, architecture |
| `container_inventory` | Device ID, container/image identifiers, digest, state |
| `trivy_scans` | Device, target, scanner/db version, scan time, status |
| `trivy_findings` | Scan, vulnerability ID, package, installed/fixed versions, severity |
| `security_events` | Event ID, device, type, severity, observed/received timestamps, source |
| `network_events` | Source/destination, protocol/port, action, source collector |
| `alert_rules` | Rule definition, threshold, enabled state |
| `alerts` | Rule, entity, status, opened/resolved timestamps |
| `alert_deliveries` | Alert, channel, attempted/sent state, result |
| `audit_log` | Portal user, action, target, timestamp |

Add indexes based on actual queries, especially:

- `(device_id, observed_at)`
- `(event_type, observed_at)`
- `(severity, observed_at)`
- `(vulnerability_id, device_id)`
- `(status, checked_at)`
- Unique `event_id`
- Unique scan identity / idempotency key

Avoid one unbounded metrics or event table without a retention and indexing plan. If volume grows, partition or archive based on measured query and storage behavior.

### Retention defaults

Starting point, to be tuned after measuring actual volume:

| Data | Retention |
|---|---:|
| One-minute metric samples | 7 days |
| Hourly metric rollups | 90 days |
| Heartbeat history | 30–90 days |
| Service check history | 30 days |
| Security events | 180 days |
| Authentication events | 180 days |
| Detailed DNS query events | 7–30 days, if retained |
| Vulnerability findings/history | 1 year or longer |
| Software inventory snapshots | 1 year |
| Alert history | 1 year |

Retention is a privacy and storage decision. DNS and network history can be sensitive; keep it no longer than useful. Backups must follow the same access and retention controls.

## 9. Dashboard specification

### Overview

- Device online/stale counts (stale = no heartbeat past the threshold).
- Service health summary.
- Active alerts by severity.
- New critical/high vulnerabilities.
- Recent security events.
- Last successful scan per device.
- Recent device and service state changes.

### Devices

Per-device detail page:

- Host identity, role, OS, architecture, agent version.
- Last heartbeat.
- CPU, memory, disk, temperature, uptime.
- Services and current check results.
- Installed software/runtime versions.
- Container inventory where applicable.
- Latest Trivy scan and findings.
- Recent security events.
- Alert history.

### Security / patch management

- Findings grouped by device, component, and severity.
- Installed version and fixed version.
- Fix available / no known fix.
- First seen, last seen, resolved.
- Scan age and scanner/database age.
- Filters for severity, device, package, and status.
- Acknowledge/accept-risk workflow with reason, owner, and expiry.
- Clear distinction between vulnerability findings and ordinary package updates.

### Network activity

- Connection attempts and firewall decisions where router data is available.
- SSH authentication successes/failures.
- DHCP lease history and device mapping.
- DNS activity from Pi-hole.
- Source/destination, protocol, port, device, and event time.
- Filters by device, IP, event type, and time range.

### Timeline

A unified, chronological event view:

- Authentication and session events.
- sudo and account changes.
- Package changes.
- Service state changes.
- Docker lifecycle events.
- Vulnerability discoveries/resolutions.
- Router/firewall events.
- DNS events where retained.
- Heartbeat gaps and recovery.

Every event should show its source, event time, server receipt time, device, attribution confidence, and relevant metadata. Related-event navigation should make it easy to investigate a sequence.

### Alerts

- Active, acknowledged, and resolved alerts.
- Rule configuration and per-device overrides.
- Email delivery history.
- Alert suppression and deduplication state.
- Recovery notifications.
- Daily digest configuration.

## 10. Alert rules

Initial thresholds; tune after observing normal behavior.

| Alert | Initial rule |
|---|---|
| Device unreachable | No heartbeat for 3 minutes |
| Critical service down | 2 consecutive failed checks |
| Container unhealthy | 2 consecutive unhealthy checks |
| Disk space | Below 15% free; critical below 5% |
| CPU | Above 90% for 5 minutes |
| Temperature | Device-specific safe threshold |
| SSH brute-force pattern | Configurable failed attempts per source/time window |
| Unknown successful SSH login | Immediate high-priority notification |
| New privileged account | Immediate high-priority notification |
| New listening port | Notify on change; severity based on policy |
| Critical vulnerability | New finding on a successful scan |
| High vulnerability | New finding with configurable threshold |
| Vulnerability resolved | Successful comparable scan confirms absence |
| Router port-forward change | Notify if router exposes this event |
| Agent stopped reporting | Heartbeat stale threshold |

Alert behavior:

- Deduplicate repeated triggers.
- Send one notification on transition to active.
- Send recovery notification on transition to resolved.
- Apply cooldowns to noisy rules.
- Keep an alert record even if email delivery fails.
- Retry email delivery with bounded backoff.
- Provide a daily summary rather than sending every low-severity event.

## 11. Agent design

Use a small Python package managed by systemd. Keep collection modules separate and optional.

```text
homelab-agent/
  agent/
    main.py
    config.py
    transport.py
    queue.py
    collectors/
      host.py
      services.py
      packages.py
      docker.py
      trivy.py
      journald.py
      auth.py
      pihole.py
    schemas/
  systemd/
    homelab-agent.service
    homelab-agent.timer
  tests/
```

### Agent responsibilities

- Collect only configured data.
- Run checks with timeouts and bounded resource use.
- Normalize events into a versioned schema.
- Timestamp in UTC and preserve original source timestamps where available.
- Persist unsent batches locally with size and age limits.
- Retry with exponential backoff and jitter.
- Delete queued data only after server acknowledgement.
- Report agent version and collector health.
- Avoid logging secrets, tokens, full URLs with sensitive query parameters, or DNS payloads unnecessarily.

### Deployment

- Dedicated unprivileged service account by default.
- Grant narrowly scoped read permissions for required logs and metrics.
- Use separate, narrowly scoped permissions for Docker access.
- Keep config and credentials root-readable only.
- Pin dependencies and verify release artifacts.
- Support safe agent upgrades and rollback.
- Make the agent restart automatically after failure.
- Include a local health command and diagnostic output.

Do not run the entire agent as root merely because one collector needs additional privileges. Split privileged collection into narrowly scoped helpers or use carefully constrained OS permissions.

### Local queue

SQLite is a good fit for a small durable queue. Define:

- Maximum queue size.
- Maximum event age.
- Batch size.
- Retry policy.
- Duplicate handling.
- Disk-pressure behavior.

On queue overflow, preserve high-priority security events where possible, record a local drop counter, and report data loss after recovery. Never silently claim complete history when events were dropped.

## 12. Specialist tooling decision

### Wazuh

Evaluate Wazuh for:

- Linux security event collection.
- File integrity monitoring.
- Security configuration assessment.
- Package inventory and vulnerability detection.
- Authentication and privilege-related event analysis.

Wazuh has a real infrastructure footprint: manager, indexer, dashboard, and agents. It is not simply a PHP library. Decide where it will run and how the PHP portal will consume its data before committing.

**Recommendation:** run a small proof of concept on one Pi and one suitable manager host. Compare event quality, operational complexity, resource use, and integration effort. If it is too heavy for the available hosting, retain the custom collector for the narrowly scoped events required.

### Trivy

Use Trivy for scheduled scans and actionable vulnerability reports. It complements, rather than replaces, software inventory and host event monitoring.

### Avoid initially

- Prometheus/Grafana/Loki unless metrics/log volume or query needs justify them.
- Full packet capture.
- Multiple overlapping agents collecting the same logs.
- A custom alerting DSL.
- Remote shell/command execution through the portal.

## 13. Implementation roadmap

Prioritize a working, trustworthy vertical slice over building every page first.

### Phase 0 — Discovery and design

**Deliverables**

- Confirm central hosting constraints: PHP version, MySQL version, cron availability, storage, outbound SMTP, TLS, document root.
- Confirm router model and available syslog, DHCP, firewall, and VPN events.
- Confirm Pi OS versions and architectures.
- Confirm how Hermes is installed and what health signal it exposes.
- Confirm MagicMirror service manager and HTTP endpoint.
- Confirm Pi-hole version/API access.
- Confirm Docker Engine version and container architecture.
- Define retention and privacy policy.
- Decide whether Wazuh has a suitable separate manager host.

**Exit criteria:** architecture decisions and initial event/schema contract reviewed.

### Phase 1 — Secure ingestion foundation

**Deliverables**

- PHP application skeleton and database migrations.
- Login/session protection.
- Device registry and per-device credential provisioning.
- Versioned HTTPS API.
- Payload validation, rate limiting, idempotency.
- Central ingestion audit trail.
- Minimal device dashboard.
- Basic SMTP delivery test.

**Tests**

- Valid device accepted.
- Invalid/revoked token rejected.
- One device cannot impersonate another.
- Duplicate event ID does not duplicate records.
- Oversized/malformed payload rejected.
- SQL injection and authorization tests.
- HTTPS enforced.

**Exit criteria:** one test agent can securely report to the central server.

### Phase 2 — Heartbeats and service monitoring

**Deliverables**

- Python agent and systemd deployment.
- Device heartbeat.
- Host metrics.
- systemd/process checks.
- Hermes, MagicMirror, Docker, and Pi-hole health checks.
- Stale-device detection and recovery.
- Local durable queue and retry.
- Device and service pages.

**Tests**

- Stop agent and confirm stale alert.
- Stop a monitored service while host stays online.
- Simulate central-server outage and verify queue replay.
- Reboot a Pi and verify recovery.
- Verify timestamps and duplicate handling.
- Check agent resource usage on actual Pi hardware.

**Exit criteria:** dashboard reliably distinguishes host failure from application failure.

### Phase 3 — Software inventory and Trivy

**Deliverables**

- OS/package inventory.
- Runtime and application version inventory.
- Docker image/tag/digest inventory.
- Trivy scheduled scans.
- Finding normalization and history.
- Patch dashboard with installed/fixed versions.
- New/resolved finding detection.
- High/critical email alerts.

**Tests**

- Seed a known vulnerable test image or fixture.
- Verify finding appears with correct target and package.
- Verify fixed version display when supplied.
- Verify finding resolves only after a successful comparable scan.
- Verify failed/incomplete scan does not clear findings.
- Verify rescanning does not create duplicate findings.

**Exit criteria:** an administrator can identify what to patch, where it runs, and whether a fix is known.

### Phase 4 — Security timeline and host audit

**Deliverables**

- SSH success/failure events.
- User session events.
- sudo and account-change events.
- Package installation/removal events.
- systemd service changes.
- Docker lifecycle events.
- Targeted file integrity monitoring.
- Unified timeline with filtering and event details.

**Tests**

- Perform known SSH success and failure.
- Run a sudo command.
- Install/remove a test package.
- Start/stop a test container.
- Modify a monitored file.
- Verify event source, timestamp, device, and metadata.
- Verify ingestion gaps are visible.

**Exit criteria:** controlled test actions are visible centrally with enough context to investigate them.

### Phase 5 — Network visibility

**Deliverables**

- Router syslog integration or LAN-side relay.
- DHCP lease history.
- Firewall allow/deny events where available.
- Pi-hole API integration.
- DNS activity and privacy-aware retention.
- Known-device registry.
- VPN identity integration if applicable.
- Network timeline filters and correlation.

**Tests**

- Generate a known blocked connection.
- Generate a known allowed connection.
- Renew a DHCP lease.
- Perform DNS lookups and verify client mapping.
- Confirm source IP and device mapping are not incorrectly treated as human identity.
- Verify missing router telemetry is clearly indicated.

**Exit criteria:** the portal can show what network evidence is actually available and where visibility is incomplete.

### Phase 6 — Alerting, hardening, and operations

**Deliverables**

- Configurable rules and thresholds.
- Deduplication, cooldown, and recovery.
- Email retry and delivery history.
- Daily digest.
- Database backup and restore procedure.
- Retention/cleanup jobs.
- Agent credential rotation.
- Security review and operational runbook.
- Wazuh proof-of-concept decision.

**Tests**

- Trigger every critical alert class.
- Verify no repeated email storm.
- Verify recovery notifications.
- Simulate SMTP failure and recovery.
- Restore a backup into a clean test database.
- Revoke a device credential and verify rejection.
- Verify portal access control and audit logging.

**Exit criteria:** the system can be operated, recovered, and maintained without relying on undocumented manual steps.

## 14. Testing strategy

Meaningful tests should cover behavior and failure modes, not just line coverage.

### Automated tests

- Unit tests for payload validation, event normalization, threshold evaluation, finding state transitions, and retention.
- Integration tests against a disposable MySQL database.
- API authentication, authorization, idempotency, and rate-limit tests.
- Schema compatibility tests for each agent payload version.
- Trivy fixture tests using pinned sample reports.
- Alert state-machine tests for active, suppressed, resolved, and retried states.

### Hardware and end-to-end tests

Use one real Pi for the first vertical slice. Test on the actual CPU architecture and OS release.

- Network unavailable.
- Central server unavailable.
- Agent killed/restarted.
- Pi reboot.
- Clock drift.
- Full disk / queue pressure.
- Docker daemon stopped.
- Container unhealthy.
- DNS unavailable.
- Trivy database update failure.
- SMTP unavailable.

### Operational acceptance criteria

- A failed host heartbeat is visible within the configured stale threshold plus processing delay.
- A failed service is distinguishable from a failed host.
- A queued event is eventually delivered once connectivity returns, without duplicate records.
- A known vulnerability fixture appears correctly in the patch view.
- A successful authentication test is visible with its source and account.
- A router event is attributed to the router collector, not falsely to a host.
- Alert transitions produce one notification per configured transition.
- Backup restore is tested, not merely configured.

## 15. Operational runbook

Document these procedures before calling the system production-ready:

- Add a new device.
- Revoke and rotate a device credential.
- Reinstall or upgrade an agent.
- Diagnose missing heartbeats.
- Diagnose failed service checks.
- Force and verify a Trivy scan.
- Acknowledge a vulnerability / accepted risk.
- Investigate an unknown SSH login.
- Investigate a new listening port.
- Handle a suspected compromised Pi.
- Restore central database and configuration.
- Recover a local agent queue.
- Disable a noisy alert rule safely.

For suspected compromise, preserve central evidence first, isolate the affected device at the router/firewall, revoke credentials, and investigate from a trusted machine. Do not rely on the potentially compromised host as the sole source of truth.

## 16. Key risks and decisions

| Risk / uncertainty | Mitigation |
|---|---|
| Shared PHP hosting limitations | Confirm cron, storage, PHP execution limits, outbound SMTP, and API request limits early |
| MySQL growth | Aggregate metrics; bound DNS/log retention; measure indexes and query plans |
| Router log availability | Confirm router model and syslog support before promising network visibility |
| Wazuh resource requirements | Proof of concept on separate suitable host |
| Local log tampering | Central forwarding, receipt timestamps, off-host backups |
| IP identity ambiguity | DHCP/VPN/SSH key/account correlation; confidence labels |
| Trivy false confidence | Track scan success and freshness; do not clear findings on failed scans |
| Agent privilege | Separate collectors and narrowly scoped permissions |
| Sensitive DNS history | Minimize collection, restrict access, short retention |
| Hermes control-plane risk | Narrow runner interface, explicit authorization, audit every operation |

## 17. Initial configuration defaults

These are starting values, not universal truths:

```yaml
agent:
  heartbeat_interval_seconds: 60
  service_check_interval_seconds: 60
  metrics_interval_seconds: 60
  inventory_interval_hours: 24
  trivy_scan_interval_hours: 24

transport:
  protocol: https
  batch_max_events: 250
  retry_initial_seconds: 5
  retry_max_seconds: 900
  queue_max_mb: 100

alerts:
  device_stale_after_seconds: 180
  service_failures_before_alert: 2
  recovery_successes_before_clear: 2
  cpu_percent: 90
  cpu_duration_seconds: 300
  disk_free_percent_warning: 15
  disk_free_percent_critical: 5

retention:
  metric_samples_days: 7
  metric_rollups_days: 90
  security_events_days: 180
  dns_events_days: 14
  vulnerability_history_days: 365
```

Configuration should be validated and versioned. Per-device overrides should be explicit and auditable.

## 18. Recommended build order

The highest-value sequence is:

1. Secure device registration and ingestion API.
2. Heartbeats and service checks.
3. Trivy + software inventory + patch view.
4. SSH, sudo, package, service, and Docker security timeline.
5. Router/firewall and Pi-hole network events.
6. Alert tuning, retention, backups, and hardening.
7. Wazuh integration if the proof of concept demonstrates clear value.

Do not start with a large dashboard or a full SIEM deployment. Get one Pi reporting trustworthy heartbeats and security events first; then add the remaining devices and collectors.

## 19. Open questions to resolve before implementation

1. What router/firewall model is in use, and can it export syslog, DHCP, and firewall events?
2. Is the central PHP/MySQL server a VPS with root access or shared hosting? What PHP/MySQL versions and cron capabilities are available?
3. Which Raspberry Pi models, RAM sizes, OS releases, and CPU architectures are in use?
4. How is Hermes installed, and what supported health/status interface does it expose?
5. Which Pi-hole version is installed?
6. Is remote administration already via VPN, or are SSH ports exposed?
7. Is there a separate always-on machine suitable for a Wazuh manager/indexer, or must the initial design avoid that footprint?

---

## Definition of done

The first production milestone is complete when:

- All four Pis appear in the portal with correct roles.
- Host and critical-service health are independently visible.
- Missing heartbeats and service failures alert and recover correctly.
- Software and container inventory show actual installed versions.
- Trivy findings show affected device/component, installed version, fixed version when known, and history.
- SSH, sudo, package, service, and Docker events appear in a unified timeline.
- Router/DHCP/firewall visibility is integrated where the hardware supports it.
- Events survive temporary network outages through local buffering.
- Device credentials can be rotated and revoked independently.
- Backups and restores are tested.
- The portal is authenticated, HTTPS-only, and does not expose home devices or internal management interfaces publicly.

**Bottom line:** build a small, reliable central control plane in PHP/MySQL; use local agents for collection; use Trivy for vulnerability scanning; and make security events and evidence quality central design concerns. Add Wazuh only if its operational cost is justified by the value of its mature host-security capabilities.
