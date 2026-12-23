<?php
declare(strict_types=1);

namespace Spire;

/**
 * The central alert evaluator (spec section 10): one open alert per rule+device(+service),
 * recovery hysteresis, and a delivery record for every notification attempt — the record exists
 * even when email delivery does not. Run from cron (bin/evaluate-alerts.php); API traffic
 * piggybacks a rare evaluation where hosting has no cron.
 */
final class Alerts
{
    /** Spec 5.1: three missed 60-second intervals. */
    public const STALE_AFTER = 180;
    /** Spec 10: two consecutive failures before an alert. */
    public const FAILURES_BEFORE_ALERT = 2;
    /** Spec 5.1: recovery after two consecutive successes. */
    public const RECOVERY_SUCCESSES = 2;
    /** How many recent checks are inspected per service when counting consecutive results. */
    private const CHECK_WINDOW = 15;
    /** Spec 10: bounded retry — an open alert whose mail never landed gets five attempts. */
    private const MAX_ATTEMPTS = 5;

    public function __construct(private readonly Db $db, private readonly Mailer $mailer, private readonly Config $config) {}

    private int $openedCount = 0;
    private int $resolvedCount = 0;

    /** @return array{opened:int,resolved:int} */
    public function evaluate(?int $now = null): array
    {
        $now ??= time();
        $this->openedCount = 0;
        $this->resolvedCount = 0;
        $rules = [
            fn() => $this->deviceUnreachable($now),
            fn() => $this->serviceDown($now),
            fn() => $this->sshBruteForce($now),
            fn() => $this->unknownLogin($now),
            fn() => $this->diskSpace($now),
            fn() => $this->cpuHigh($now),
            fn() => $this->temperatureHigh($now),
            fn() => $this->vulnerabilityRule('critical_vulnerability', 'CRITICAL', $now),
            fn() => $this->vulnerabilityRule('high_vulnerability', 'HIGH', $now),
            fn() => $this->retryUndelivered($now),
        ];
        foreach ($rules as $rule) {
            // One broken rule must not silence every later rule and retry.
            try {
                $rule();
            } catch (\Throwable $e) {
                error_log((string)$e);
            }
        }
        return ['opened' => $this->openedCount, 'resolved' => $this->resolvedCount];
    }

    /** Device unreachable: seen before, quiet past the stale threshold, no open alert yet. */
    private function deviceUnreachable(int $now): void
    {
        $rule = $this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'device_unreachable' AND enabled = 1");
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $stale = $this->db->all(
            'SELECT id, device_key, last_seen_at FROM {p}devices
             WHERE enabled = 1 AND last_seen_at IS NOT NULL AND last_seen_at < FROM_UNIXTIME(?)',
            [$now - self::STALE_AFTER],
        );
        foreach ($stale as $device) {
            if (!$this->hasOpen($ruleId, (int)$device['id'], '')) {
                if ($this->open($ruleId, (int)$device['id'], '', 'no heartbeat since ' . $device['last_seen_at'] . ' (stale after ' . self::STALE_AFTER . 's)', $now)) {
                    $this->openedCount++;
                }
            }
        }
        // Recovery: two heartbeats received after the alert opened (spec 5.1 hysteresis).
        $open = $this->db->all(
            "SELECT id, device_id, opened_at FROM {p}alerts WHERE rule_id = ? AND status = 'open' AND service_name = ''",
            [$ruleId],
        );
        foreach ($open as $alert) {
            $fresh = (int)$this->db->one(
                'SELECT COUNT(*) n FROM {p}heartbeats WHERE device_id = ? AND received_at > ?',
                [(int)$alert['device_id'], $alert['opened_at']],
            )['n'];
            if ($fresh >= self::RECOVERY_SUCCESSES && $this->resolve((int)$alert['id'], $now)) {
                $this->resolvedCount++;
            }
        }
    }

    /** Service down: the newest consecutive checks of one (device, service) failed. */
    private function serviceDown(int $now): void
    {
        $rule = $this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'service_down' AND enabled = 1");
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        // Newest first, grouped by (device, service); at most CHECK_WINDOW rows per pair are kept.
        $rows = $this->db->all(
            'SELECT device_id, service_name, status FROM {p}service_checks
             WHERE received_at > FROM_UNIXTIME(?)
             ORDER BY device_id, service_name, id DESC',
            [$now - 1800],
        );
        $tails = [];
        foreach ($rows as $row) {
            $pair = $row['device_id'] . '|' . $row['service_name'];
            $tails[$pair] ??= [];
            if (count($tails[$pair]) < self::CHECK_WINDOW) {
                $tails[$pair][] = $row['status'];
            }
        }
        foreach ($tails as $pair => $statuses) {
            [$deviceId, $service] = explode('|', $pair, 2);
            $failures = 0;
            foreach ($statuses as $status) {
                if ($status === 'error') {
                    $failures++;
                } else {
                    break;
                }
            }
            if ($failures >= self::FAILURES_BEFORE_ALERT && !$this->hasOpen($ruleId, (int)$deviceId, $service)) {
                if ($this->open($ruleId, (int)$deviceId, $service, "service '$service' failed $failures consecutive checks", $now)) {
                    $this->openedCount++;
                }
            }
        }
        // Recovery: the RECOVERY_SUCCESSES newest checks of that service are all ok.
        $open = $this->db->all(
            "SELECT id, device_id, service_name FROM {p}alerts WHERE rule_id = ? AND status = 'open' AND service_name <> ''",
            [$ruleId],
        );
        foreach ($open as $alert) {
            $recent = $this->db->all(
                'SELECT status FROM {p}service_checks WHERE device_id = ? AND service_name = ? ORDER BY id DESC LIMIT ' . self::RECOVERY_SUCCESSES,
                [(int)$alert['device_id'], $alert['service_name']],
            );
            $ok = 0;
            foreach ($recent as $row) {
                if ($row['status'] === 'ok') {
                    $ok++;
                }
            }
            if (count($recent) === self::RECOVERY_SUCCESSES && $ok === self::RECOVERY_SUCCESSES && $this->resolve((int)$alert['id'], $now)) {
                $this->resolvedCount++;
            }
        }
    }

    private function hasOpen(int $ruleId, int $deviceId, string $service): bool
    {
        return $this->db->one(
            "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = ? AND status = 'open'",
            [$ruleId, $deviceId, mb_substr($service, 0, 60)],
        ) !== null;
    }

    /** Has this rule already alerted on this entity — open or resolved? */
    private function hasAlerted(int $ruleId, int $deviceId, string $service): bool
    {
        return $this->db->one(
            "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = ?",
            [$ruleId, $deviceId, mb_substr($service, 0, 60)],
        ) !== null;
    }

    private function open(int $ruleId, int $deviceId, string $service, string $detail, int $now): bool
    {
        $service = mb_substr($service, 0, 60);
        $detail = mb_substr($detail, 0, 240);
        $inserted = $this->db->run(
            "INSERT IGNORE INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, FROM_UNIXTIME(?))",
            [$ruleId, $deviceId, $service, $detail, $now],
        );
        if ($inserted === 0) {
            return false; // another evaluator opened this alert first
        }
        $alertId = $this->db->lastId();
        // Spec 10: one notification on the transition to active, and the record
        // of it exists even when delivery fails.
        [$subject, $text, $html] = $this->compose($ruleId, $deviceId, $service, $detail, $now, false);
        $this->deliver($alertId, $subject, $text, $html, $now);
        return true;
    }

    /**
     * Close an open alert. $notify false closes it without a recovery mail —
     * used for the one-time migration close of alerts opened before
     * fix-gating; every other recovery notifies (spec 10).
     */
    private function resolve(int $alertId, int $now, bool $notify = true): bool
    {
        $changed = $this->db->run(
            "UPDATE {p}alerts SET status = 'resolved', resolved_at = FROM_UNIXTIME(?) WHERE id = ? AND status = 'open'",
            [$now, $alertId],
        );
        if ($changed === 0) {
            return false; // another evaluator resolved it first; do not mail twice
        }
        // Spec 10: a recovery notification on the transition to resolved.
        if (!$notify) {
            return true;
        }
        $alert = $this->db->one(
            'SELECT rule_id, device_id, service_name, detail, opened_at FROM {p}alerts WHERE id = ?',
            [$alertId],
        );
        if ($alert !== null) {
            [$subject, $text, $html] = $this->compose(
                (int)$alert['rule_id'],
                $alert['device_id'] === null ? null : (int)$alert['device_id'],
                (string)$alert['service_name'],
                (string)$alert['detail'],
                (string)$alert['opened_at'],
                true,
            );
            $this->deliver($alertId, $subject, $text, $html, $now);
        }
        return true;
    }

    /**
     * The metric names the collectors honour (documented in the backend README).
     * No collector sends them yet; the rules are correct logic waiting for data.
     */
    private const METRIC_CPU = 'cpu.util_percent';
    private const METRIC_DISK = 'disk.free_percent';
    private const METRIC_TEMP = 'hw.temp_celsius';

    /** The enabled rule of that name, or null. */
    private function enabledRule(string $name): ?array
    {
        return $this->db->one('SELECT id FROM {p}alert_rules WHERE name = ? AND enabled = 1', [$name]);
    }

    /** The open alerts of that rule, for the recovery half of each rule. */
    private function openAlerts(int $ruleId): array
    {
        return $this->db->all(
            "SELECT id, device_id, service_name, detail, opened_at FROM {p}alerts WHERE rule_id = ? AND status = 'open'",
            [$ruleId],
        );
    }

    /** The newest sample per device of one metric: device_id => value. */
    private function latestMetric(string $name): array
    {
        $rows = $this->db->all(
            'SELECT m.device_id, m.value FROM {p}metric_samples m
             JOIN (SELECT device_id, MAX(id) AS mid FROM {p}metric_samples WHERE metric_name = ? GROUP BY device_id) t
               ON t.mid = m.id',
            [$name],
        );
        $out = [];
        foreach ($rows as $row) {
            $out[(int)$row['device_id']] = (float)$row['value'];
        }
        return $out;
    }

    /**
     * SSH brute force (spec 10): N failures from one source inside the window.
     * Recovery: the source has gone quiet past the window - the pattern is over.
     */
    private function sshBruteForce(int $now): void
    {
        $rule = $this->enabledRule('ssh_brute_force');
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $failures = (int)$this->config->get('alerts.ssh_brute_force_failures', 5);
        $window = (int)$this->config->get('alerts.ssh_brute_force_window_seconds', 600);
        $rows = $this->db->all(
            "SELECT device_id, JSON_UNQUOTE(JSON_EXTRACT(payload, '\$.src_ip')) AS src, COUNT(*) AS n
             FROM {p}security_events
             WHERE event_type = 'ssh.login_failed'
               AND observed_at > FROM_UNIXTIME(?)
               AND JSON_EXTRACT(payload, '\$.src_ip') IS NOT NULL
             GROUP BY device_id, JSON_UNQUOTE(JSON_EXTRACT(payload, '\$.src_ip'))
             HAVING n >= ?",
            [$now - $window, $failures],
        );
        foreach ($rows as $row) {
            $src = (string)$row['src'];
            if (filter_var($src, FILTER_VALIDATE_IP) === false) {
                continue; // alert keys are real addresses, not arbitrary payload text
            }
            if (!$this->hasOpen($ruleId, (int)$row['device_id'], $src)) {
                if ($this->open($ruleId, (int)$row['device_id'], $src, (int)$row['n'] . " failed logins from $src inside {$window}s", $now)) {
                    $this->openedCount++;
                }
            }
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            $last = $this->db->one(
                "SELECT MAX(observed_at) AS last FROM {p}security_events
                 WHERE device_id = ? AND event_type = 'ssh.login_failed'
                   AND JSON_UNQUOTE(JSON_EXTRACT(payload, '\$.src_ip')) = ?",
                [(int)$alert['device_id'], (string)$alert['service_name']],
            )['last'];
            if ($last !== null && strtotime((string)$last) <= $now - $window && $this->resolve((int)$alert['id'], $now)) {
                $this->resolvedCount++;
            }
        }
    }

    /**
     * Unknown successful SSH login (spec 5.7/10): a success whose source address
     * has no earlier sighting on this device. Recovery: the source is seen again -
     * it is no longer unknown. The timeline flags the same shape; this mails it.
     */
    private function unknownLogin(int $now): void
    {
        $rule = $this->enabledRule('unknown_ssh_login');
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $rows = $this->db->all(
            "SELECT e.device_id, JSON_UNQUOTE(JSON_EXTRACT(e.payload, '\$.src_ip')) AS src
             FROM {p}security_events e
             WHERE e.event_type = 'ssh.login_success'
               AND JSON_EXTRACT(e.payload, '\$.src_ip') IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM {p}security_events p
                    WHERE p.device_id = e.device_id
                      AND JSON_UNQUOTE(JSON_EXTRACT(p.payload, '\$.src_ip')) = JSON_UNQUOTE(JSON_EXTRACT(e.payload, '\$.src_ip'))
                      AND p.observed_at < e.observed_at
               )"
        );
        foreach ($rows as $row) {
            $src = (string)$row['src'];
            if (filter_var($src, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            // Once per source: the query above keeps returning every historical
            // first sighting, and a source that already has an alert — open or
            // resolved — is known, not news. Re-alerting on it churns
            // open → resolve → open at every evaluation, and mails each time.
            if (!$this->hasAlerted($ruleId, (int)$row['device_id'], $src)) {
                if ($this->open($ruleId, (int)$row['device_id'], $src, "first login from $src on this device", $now)) {
                    $this->openedCount++;
                }
            }
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            $again = (int)$this->db->one(
                "SELECT COUNT(*) n FROM {p}security_events
                 WHERE device_id = ?
                   AND JSON_UNQUOTE(JSON_EXTRACT(payload, '\$.src_ip')) = ?
                   AND observed_at > ?",
                [(int)$alert['device_id'], (string)$alert['service_name'], $alert['opened_at']],
            )['n'];
            if ($again > 0 && $this->resolve((int)$alert['id'], $now)) {
                $this->resolvedCount++;
            }
        }
    }

    /**
     * Disk space (spec 10): the newest free-percent sample below the warning
     * threshold; the critical threshold rides in the detail, because one rule has
     * one severity. Recovery: at or above the warning again.
     */
    private function diskSpace(int $now): void
    {
        $rule = $this->enabledRule('disk_space');
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $warn = (int)$this->config->get('alerts.disk_free_warning_percent', 15);
        $crit = (int)$this->config->get('alerts.disk_free_critical_percent', 5);
        foreach ($this->latestMetric(self::METRIC_DISK) as $deviceId => $free) {
            $label = sprintf('disk %.1f%% free (warning below %d%%, critical below %d%%)', $free, $warn, $crit);
            if ($free < $warn) {
                if (!$this->hasOpen($ruleId, $deviceId, '')) {
                    if ($this->open($ruleId, $deviceId, '', $label, $now)) {
                        $this->openedCount++;
                    }
                }
            } elseif ($this->hasOpen($ruleId, $deviceId, '')) {
                $id = $this->db->one(
                    "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = '' AND status = 'open'",
                    [$ruleId, $deviceId],
                )['id'];
                if ($this->resolve((int)$id, $now)) {
                    $this->resolvedCount++;
                }
            }
        }
    }

    /**
     * CPU above the threshold for the whole duration window (spec 10): the mean
     * of the samples inside it. No samples means a collector gap, not a quiet CPU -
     * the alert is left alone (device_unreachable already covers silence).
     */
    private function cpuHigh(int $now): void
    {
        $rule = $this->enabledRule('cpu_high');
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $pct = (int)$this->config->get('alerts.cpu_percent', 90);
        $duration = (int)$this->config->get('alerts.cpu_duration_seconds', 300);
        $rows = $this->db->all(
            'SELECT device_id, AVG(value) AS avg, COUNT(*) AS n FROM {p}metric_samples
             WHERE metric_name = ? AND observed_at > FROM_UNIXTIME(?)
             GROUP BY device_id',
            [self::METRIC_CPU, $now - $duration],
        );
        foreach ($rows as $row) {
            if ((int)$row['n'] === 0) {
                continue;
            }
            $avg = (float)$row['avg'];
            if ($avg > $pct) {
                if (!$this->hasOpen($ruleId, (int)$row['device_id'], '')) {
                    if ($this->open($ruleId, (int)$row['device_id'], '', sprintf('cpu mean %.1f%% over %ds (above %d%%)', $avg, $duration, $pct), $now)) {
                        $this->openedCount++;
                    }
                }
            } elseif ($this->hasOpen($ruleId, (int)$row['device_id'], '')) {
                $id = $this->db->one(
                    "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = '' AND status = 'open'",
                    [$ruleId, (int)$row['device_id']],
                )['id'];
                if ($this->resolve((int)$id, $now)) {
                    $this->resolvedCount++;
                }
            }
        }
    }

    /**
     * Temperature above the device's ceiling (spec 5.1: device-specific; the
     * default is the global one, `alerts.temperature.devices.<key>` overrides).
     */
    private function temperatureHigh(int $now): void
    {
        $rule = $this->enabledRule('temperature_high');
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $default = (int)$this->config->get('alerts.temperature_celsius', 70);
        $keys = [];
        foreach ($this->db->all('SELECT id, device_key FROM {p}devices') as $row) {
            $keys[(int)$row['id']] = (string)$row['device_key'];
        }
        foreach ($this->latestMetric(self::METRIC_TEMP) as $deviceId => $temp) {
            $ceiling = (int)$this->config->get('alerts.temperature.devices.' . ($keys[$deviceId] ?? '*'), $default);
            $label = sprintf('temperature %.1f°C above ceiling %d°C', $temp, $ceiling);
            if ($temp > $ceiling) {
                if (!$this->hasOpen($ruleId, $deviceId, '')) {
                    if ($this->open($ruleId, $deviceId, '', $label, $now)) {
                        $this->openedCount++;
                    }
                }
            } elseif ($this->hasOpen($ruleId, $deviceId, '')) {
                $id = $this->db->one(
                    "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = '' AND status = 'open'",
                    [$ruleId, $deviceId],
                )['id'];
                if ($this->resolve((int)$id, $now)) {
                    $this->resolvedCount++;
                }
            }
        }
    }

    /**
     * One vulnerability rule. An alert exists only while the package has an open
     * finding of that grade *with a known fix* (owner decision 2026-12-23): an
     * alert is an action item, and a finding without a fix is not yet one - it
     * stays visible in the findings view and the daily digest instead. The alert
     * appears the moment a fix is published, and resolves when the upgrade lands
     * and a successful scan confirms it (spec 5.4/10).
     */
    private function vulnerabilityRule(string $ruleName, string $severity, int $now): void
    {
        $rule = $this->enabledRule($ruleName);
        if ($rule === null) {
            return;
        }
        $ruleId = (int)$rule['id'];
        $rows = $this->db->all(
            "SELECT device_id, package_name, installed_version, fixed_version, vulnerability_id
             FROM {p}trivy_findings WHERE status = 'open' AND severity = ? AND fixed_version <> ''",
            [$severity],
        );
        foreach ($rows as $row) {
            $package = mb_substr((string)$row['package_name'], 0, 60); // alerts.service_name is 60 wide
            $detail = sprintf('%s on %s (installed %s -> fixed %s)', (string)$row['vulnerability_id'], $package, (string)$row['installed_version'], (string)$row['fixed_version']);
            if (!$this->hasOpen($ruleId, (int)$row['device_id'], $package)) {
                if ($this->open($ruleId, (int)$row['device_id'], $package, $detail, $now)) {
                    $this->openedCount++;
                }
            }
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            // Stale = opened before fix-gating, so its detail names no upgrade.
            $stale = !str_contains((string)$alert['detail'], '-> fixed');
            $left = (int)$this->db->one(
                "SELECT COUNT(*) n FROM {p}trivy_findings
                 WHERE device_id = ? AND package_name = ? AND severity = ? AND status = 'open' AND fixed_version <> ''",
                [(int)$alert['device_id'], (string)$alert['service_name'], $severity],
            )['n'];
            if ($left !== 0 && !$stale) {
                continue; // still actionable, detail still names the upgrade
            }
            // A genuine recovery mails. A stale pre-gating alert closes
            // silently — and the open loop re-opens it, fix named, on the
            // next evaluation. Mailing 137 "recovered!" at once would be
            // noise of a different kind.
            if ($this->resolve((int)$alert['id'], $now, !$stale)) {
                $this->resolvedCount++;
            }
        }
    }

    /**
     * Spec 10: bounded retry. An open alert whose mail never landed is retried on
     * later evaluations with exponential spacing (5, 10, 20, 40, 80 minutes), at
     * most five attempts. A failed *recovery* email is recorded, not retried — the
     * portal shows the state, and the spec's retry is about the open notification.
     */
    private function retryUndelivered(int $now): void
    {
        if (!$this->mailer->canSend()) {
            return;
        }
        $rows = $this->db->all(
            "SELECT a.id, a.rule_id, a.device_id, a.service_name, a.detail, a.opened_at,
                (SELECT COUNT(*) FROM {p}alert_deliveries d WHERE d.alert_id = a.id) AS attempts,
                (SELECT MAX(d.attempted_at) FROM {p}alert_deliveries d WHERE d.alert_id = a.id) AS last_attempt
             FROM {p}alerts a
             WHERE a.status = 'open'
               AND NOT EXISTS (SELECT 1 FROM {p}alert_deliveries d2 WHERE d2.alert_id = a.id AND d2.sent = 1)"
        );
        foreach ($rows as $row) {
            $attempts = (int)$row['attempts'];
            if ($attempts >= self::MAX_ATTEMPTS) {
                continue;
            }
            // The backoff doubles each attempt: 5, 10, 20, 40, 80 minutes.
            $wait = 300 * (2 ** ($attempts - 1));
            if (strtotime((string)$row['last_attempt']) > $now - $wait) {
                continue;
            }
            [$subject, $text, $html] = $this->compose(
                (int)$row['rule_id'],
                $row['device_id'] === null ? null : (int)$row['device_id'],
                (string)$row['service_name'],
                (string)$row['detail'],
                (string)$row['opened_at'],
                false,
            );
            $this->deliver((int)$row['id'], $subject, $text, $html, $now);
        }
    }

    /**
     * Subject and bodies for one notification. Device names are admin-typed free
     * text: newlines in them would be header injection, so every interpolated
     * field is flattened first. The HTML part reuses the text, escaped — small is
     * the point (spec 7: no framework-sized abstraction).
     * @return array{0: string, 1: string, 2: string} subject, text, html
     */
    private function compose(int $ruleId, ?int $deviceId, string $service, string $detail, int|string $openedAt, bool $recovery): array
    {
        $rule = $this->db->one('SELECT name, severity FROM {p}alert_rules WHERE id = ?', [$ruleId]);
        $device = $deviceId === null ? null : $this->db->one('SELECT device_key, name FROM {p}devices WHERE id = ?', [$deviceId]);
        $flat = static fn(string $s): string => preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s) ?? $s;
        $ruleName = $flat((string)($rule['name'] ?? 'alert'));
        $severity = $flat((string)($rule['severity'] ?? ''));
        $deviceName = $flat((string)($device['name'] ?? ''));
        $deviceKey = $flat((string)($device['device_key'] ?? ''));
        $service = $flat($service);
        $where = $service === '' ? trim($deviceName) : $deviceName . '/' . $service;
        $where = $flat($where) ?: 'device';

        $subject = ($recovery ? '[Spire] recovered: ' : '[Spire] ') . $ruleName . ' - ' . $where;
        $opened = $openedAt === '' ? '(unknown)' : (string)$openedAt . ' UTC';
        $text = trim(
            'Spire alert' . ($recovery ? ' (recovered)' : '') . "\n\n"
            . 'Rule:     ' . $ruleName . ($severity !== '' ? ' (' . $severity . ')' : '') . "\n"
            . 'Device:   ' . trim($deviceName . ($deviceKey !== '' ? ' (' . $deviceKey . ')' : '')) . "\n"
            . ($service !== '' ? 'Service:  ' . $service . "\n" : '')
            . 'Detail:   ' . $flat($detail) . "\n"
            . 'Opened:   ' . $opened . "\n"
            . ($deviceId !== null ? 'Portal:   ' . rtrim((string)$this->base(), '/') . '/device.php?d=' . urlencode($deviceKey) . "\n" : '')
            . "\n"
            . 'Evidence, not a verdict: absence of an event is not proof that nothing happened (spec 6).'
        );
        // src/ has no e() helper (that lives in public/_layout.php): escape here.
        $esc = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        return [mb_substr($subject, 0, 120), $text, '<p><b>' . $esc($subject) . '</b></p><p>' . nl2br($esc($text)) . '</p>'];
    }

    /** The portal's own URL, for the link in the mail. */
    private function base(): string
    {
        return (string)$this->config->get('app.base_url', '');
    }

    /** Send and record: the delivery row exists whatever mail() said (spec 10). */
    private function deliver(int $alertId, string $subject, string $text, string $html, int $now): void
    {
        $sent = $this->mailer->send($subject, $text, $html);
        $this->db->run(
            'INSERT INTO {p}alert_deliveries (alert_id, channel, sent, result, attempted_at)
             VALUES (?, \'email\', ?, ?, FROM_UNIXTIME(?))',
            [$alertId, $sent ? 1 : 0, $sent ? 'sent' : ($this->mailer->canSend() ? 'failed' : 'not_configured'), $now],
        );
    }
}