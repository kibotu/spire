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

    public function __construct(private readonly Db $db) {}

    private int $openedCount = 0;
    private int $resolvedCount = 0;

    /** @return array{opened:int,resolved:int} */
    public function evaluate(?int $now = null): array
    {
        $now ??= time();
        $this->openedCount = 0;
        $this->resolvedCount = 0;
        $this->deviceUnreachable($now);
        $this->serviceDown($now);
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
                $this->open($ruleId, (int)$device['id'], '', 'no heartbeat since ' . $device['last_seen_at'] . ' (stale after ' . self::STALE_AFTER . 's)', $now);
                $this->openedCount++;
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
            if ($fresh >= self::RECOVERY_SUCCESSES) {
                $this->resolve((int)$alert['id'], $now);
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
                $this->open($ruleId, (int)$deviceId, $service, "service '$service' failed $failures consecutive checks", $now);
                $this->openedCount++;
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
            if (count($recent) === self::RECOVERY_SUCCESSES && $ok === self::RECOVERY_SUCCESSES) {
                $this->resolve((int)$alert['id'], $now);
                $this->resolvedCount++;
            }
        }
    }

    private function hasOpen(int $ruleId, int $deviceId, string $service): bool
    {
        return $this->db->one(
            "SELECT id FROM {p}alerts WHERE rule_id = ? AND device_id = ? AND service_name = ? AND status = 'open'",
            [$ruleId, $deviceId, $service],
        ) !== null;
    }

    private function open(int $ruleId, int $deviceId, string $service, string $detail, int $now): void
    {
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, FROM_UNIXTIME(?))",
            [$ruleId, $deviceId, $service, mb_substr($detail, 0, 240), $now],
        );
        $alertId = $this->db->lastId();
        // shortcut: no SMTP wiring yet (spec phase 6) — mail() lands here; the record keeps the trail either way.
        $this->db->run(
            "INSERT INTO {p}alert_deliveries (alert_id, channel, sent, result) VALUES (?, 'email', 0, 'not_configured')",
            [$alertId],
        );
    }

    private function resolve(int $alertId, int $now): void
    {
        $this->db->run(
            "UPDATE {p}alerts SET status = 'resolved', resolved_at = FROM_UNIXTIME(?) WHERE id = ? AND status = 'open'",
            [$now, $alertId],
        );
    }
}