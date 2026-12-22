<?php
declare(strict_types=1);

namespace Spire;

/** Read-side queries for the portal pages and the dashboard's live polling. Writes belong to Api/Ingestion/Alerts. */
final class Portal
{
    public const STALE_AFTER = 180; // same threshold the evaluator uses

    public function __construct(private readonly Db $db) {}

    /** @return array<string,mixed> payload for GET /admin/summary and the overview page */
    public function summary(): array
    {
        $counts = $this->db->one(
            'SELECT COUNT(*) total,
                SUM(last_seen_at > DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) online,
                SUM(last_seen_at IS NOT NULL AND last_seen_at <= DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) unreachable
             FROM {p}devices WHERE enabled = 1'
        ) ?? ['total' => 0, 'online' => 0, 'unreachable' => 0];
        return [
            'version' => Api::VERSION,
            'generated_at' => gmdate('Y-m-d H:i:s'),
            'devices' => [
                'total' => (int)$counts['total'],
                'online' => (int)$counts['online'],
                'unreachable' => (int)$counts['unreachable'],
            ],
            'open_alerts' => (int)$this->db->one("SELECT COUNT(*) n FROM {p}alerts WHERE status = 'open'")['n'],
            'open_findings' => (int)$this->db->one("SELECT COUNT(*) n FROM {p}trivy_findings WHERE status = 'open'")['n'],
            'critical_findings' => (int)$this->db->one("SELECT COUNT(*) n FROM {p}trivy_findings WHERE status = 'open' AND severity = 'CRITICAL'")['n'],
            'items' => $this->devices(),
            'alerts' => $this->openAlerts(),
            'events' => $this->events(15),
        ];
    }

    /** @return list<array<string,mixed>> devices with their live state; removed devices are excluded */
    public function devices(): array
    {
        return $this->db->all(
            'SELECT d.device_key, d.name, d.role, d.hostname, d.os, d.architecture, d.agent_version, d.enabled,
                d.first_seen_at, d.last_seen_at,
                (d.last_seen_at > DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) AS online,
                (SELECT COUNT(*) FROM {p}service_checks sc WHERE sc.device_id = d.id AND sc.status = \'error\'
                    AND sc.received_at > DATE_SUB(NOW(), INTERVAL 300 SECOND)) AS failing_checks
             FROM {p}devices d WHERE d.enabled = 1 ORDER BY d.device_key'
        );
    }

    /** @return list<array<string,mixed>> */
    public function openAlerts(int $limit = 20): array
    {
        return $this->db->all(
            "SELECT a.id, r.name AS rule, r.severity, a.device_id, d.device_key, d.name AS device_name, a.service_name, a.detail, a.opened_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             WHERE a.status = 'open'
             ORDER BY a.opened_at DESC LIMIT " . max(1, min($limit, 100)),
        );
    }

    /** @return list<array<string,mixed>> */
    public function alerts(int $limit = 50): array
    {
        return $this->db->all(
            'SELECT a.id, r.name AS rule, d.device_key, d.name AS device_name, a.service_name, a.status, a.detail, a.opened_at, a.resolved_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             ORDER BY a.opened_at DESC LIMIT ' . max(1, min($limit, 200)),
        );
    }

    /** @return list<array<string,mixed>> */
    public function events(int $limit = 20, ?string $deviceKey = null): array
    {
        $sql = 'SELECT e.event_id, e.event_type, e.severity, e.source, e.payload, e.observed_at, e.received_at, d.device_key, d.name AS device_name
                FROM {p}security_events e
                JOIN {p}devices d ON d.id = e.device_id';
        $params = [];
        if ($deviceKey !== null) {
            $sql .= ' WHERE d.device_key = ?';
            $params[] = $deviceKey;
        }
        return $this->db->all($sql . ' ORDER BY e.observed_at DESC, e.id DESC LIMIT ' . max(1, min($limit, 200)), $params);
    }

    /** Everything the per-device page shows, or null for an unknown key. @return array<string,mixed>|null */
    public function device(string $deviceKey): ?array
    {
        $device = $this->db->one('SELECT * FROM {p}devices WHERE device_key = ?', [$deviceKey]);
        if ($device === null) {
            return null;
        }
        $id = (int)$device['id'];
        return $device + [
            'online' => (bool)$device['enabled'] && $device['last_seen_at'] !== null && strtotime((string)$device['last_seen_at']) > time() - self::STALE_AFTER,
            'heartbeats' => $this->db->all(
                'SELECT observed_at, received_at, agent_version, boot_id FROM {p}heartbeats WHERE device_id = ? ORDER BY observed_at DESC LIMIT 10',
                [$id],
            ),
            'services' => $this->db->all(
                'SELECT s.name, s.enabled,
                    (SELECT sc.status FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_status,
                    (SELECT sc.checked_at FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_checked_at,
                    (SELECT sc.latency_ms FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_latency_ms
                 FROM {p}services s WHERE s.device_id = ? ORDER BY s.name',
                [$id],
            ),
            'metrics' => $this->db->all(
                'SELECT metric_name, value, observed_at FROM {p}metric_samples WHERE device_id = ? ORDER BY observed_at DESC, id DESC LIMIT 60',
                [$id],
            ),
            'containers' => $this->db->all(
                'SELECT container_id, name, image, tag, digest, state, health, restart_count, observed_at FROM {p}container_inventory WHERE device_id = ? ORDER BY name',
                [$id],
            ),
            'software_count' => (int)$this->db->one('SELECT COUNT(*) n FROM {p}software_inventory WHERE device_id = ? AND package_name NOT LIKE \'runtime:%\'', [$id])['n'],
            'last_scan' => $this->db->one(
                'SELECT scan_id, target, scanner_version, db_version, status, started_at, finished_at FROM {p}trivy_scans WHERE device_id = ? ORDER BY id DESC LIMIT 1',
                [$id],
            ),
            'open_findings' => $this->db->all(
                "SELECT vulnerability_id, package_name, installed_version, fixed_version, severity, cvss, url, first_seen_at, last_seen_at
                 FROM {p}trivy_findings WHERE device_id = ? AND status = 'open'
                 ORDER BY FIELD(severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), package_name LIMIT 100",
                [$id],
            ),
            'events' => $this->events(20, $deviceKey),
            'alerts' => $this->db->all(
                'SELECT r.name AS rule, a.service_name, a.status, a.detail, a.opened_at, a.resolved_at
                 FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id
                 WHERE a.device_id = ? ORDER BY a.opened_at DESC LIMIT 20',
                [$id],
            ),
        ];
    }
}