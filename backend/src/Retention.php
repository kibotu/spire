<?php
declare(strict_types=1);

namespace Spire;

/**
 * Retention (spec sections 8 and 17). The defaults below are the spec's starting values;
 * a `retention:` block in secrets.yml overrides any of them. Open findings and open alerts
 * are never deleted — they are work, not history.
 */
final class Retention
{
    public const DEFAULTS = [
        'metric_samples_days' => 7,
        'metric_rollups_days' => 90,
        'heartbeat_days' => 60,
        'service_check_days' => 30,
        'security_event_days' => 180,
        'network_event_days' => 14,
        'vulnerability_history_days' => 365,
        'alert_history_days' => 365,
        'audit_log_days' => 30,
    ];

    public function __construct(private readonly Db $db, private readonly Config $config) {}

    /** @return array<string,int> rows deleted per table */
    public function expire(): array
    {
        $deleted = [];
        $jobs = [
            // table => [age column, retention key, extra condition]
            'metric_samples' => ['observed_at', 'metric_samples_days', ''],
            'metric_rollups' => ['bucket', 'metric_rollups_days', ''],
            'heartbeats' => ['received_at', 'heartbeat_days', ''],
            'service_checks' => ['received_at', 'service_check_days', ''],
            'security_events' => ['received_at', 'security_event_days', ''],
            'network_events' => ['received_at', 'network_event_days', ''],
            'trivy_findings' => ['first_seen_at', 'vulnerability_history_days', " AND status = 'resolved'"],
            'alerts' => ['opened_at', 'alert_history_days', " AND status = 'resolved'"],
            // Failed logins are noise anyone can generate; the rest of the trail is evidence.
            'audit_log' => ['at', 'audit_log_days', " AND action = 'login.failed'"],
        ];
        foreach ($jobs as $table => [$column, $key, $extra]) {
            $days = max(1, (int)$this->config->get("retention.$key", self::DEFAULTS[$key]));
            $deleted[$table] = $this->db->run(
                "DELETE FROM {p}{$table} WHERE $column < DATE_SUB(NOW(), INTERVAL ? DAY)$extra",
                [$days],
            );
        }
        // Scans are history too, but keep any scan that still owns an open finding
        // (FK cascade would delete it); trivy_findings retention handles the rest.
        $days = max(1, (int)$this->config->get('retention.vulnerability_history_days', self::DEFAULTS['vulnerability_history_days']));
        $deleted['trivy_scans'] = $this->db->run(
            "DELETE s FROM {p}trivy_scans s
             LEFT JOIN {p}trivy_findings f ON f.scan_id = s.id AND f.status = 'open'
             WHERE s.started_at < DATE_SUB(NOW(), INTERVAL ? DAY) AND f.id IS NULL",
            [$days],
        );
        return $deleted;
    }
}