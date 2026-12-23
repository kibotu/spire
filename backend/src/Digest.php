<?php
declare(strict_types=1);

namespace Spire;

/**
 * The daily summary (spec 10: "a daily summary rather than sending every
 * low-severity event"). One per day, whenever it runs: cron is the intended
 * path (bin/send-digest.php), the piggyback in Api::handle the fallback.
 * The guard is a row in digest_log - sent-on-date, so a second run the same
 * day is a no-op no matter how often traffic touches the server.
 */
final class Digest
{
    public function __construct(
        private readonly Db $db,
        private readonly Mailer $mailer,
        private readonly Config $config,
    ) {}

    /** @return bool|null null when today's digest already ran; else whether mail landed */
    public function maybe(?int $now = null): ?bool
    {
        $today = gmdate('Y-m-d', $now ?? time());
        // Claim the day before doing anything: a concurrent run gets 0 rows and returns.
        if ($this->db->run('INSERT IGNORE INTO {p}digest_log (sent_on) VALUES (?)', [$today]) === 0) {
            return null;
        }
        $open = $this->db->all(
            "SELECT r.name AS rule, d.device_key, d.name AS device_name, a.service_name, a.detail, a.opened_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             WHERE a.status = 'open'
             ORDER BY a.opened_at"
        );
        $resolved = $this->db->all(
            "SELECT r.name AS rule, d.device_key, d.name AS device_name, a.service_name, a.resolved_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             WHERE a.status = 'resolved' AND a.resolved_at > DATE_SUB(CURDATE(), INTERVAL 1 DAY)
             ORDER BY a.resolved_at"
        );
        $findings = $this->db->one(
            "SELECT COUNT(*) AS total,
                SUM(severity = 'CRITICAL') AS critical,
                SUM(severity = 'HIGH') AS high
             FROM {p}trivy_findings WHERE status = 'open'"
        ) ?? ['total' => 0, 'critical' => 0, 'high' => 0];

        $flat = static fn(string $s): string => preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s) ?? $s;
        $label = static fn(array $a): string => $flat((string)$a['rule'])
            . ($a['service_name'] !== '' ? ' / ' . $flat((string)$a['service_name']) : '')
            . ' on ' . $flat((string)($a['device_name'] ?: ($a['device_key'] ?? '?')));
        $openLines = array_map(static fn(array $a): string => $label($a) . ': ' . $flat((string)$a['detail']), $open);
        $resolvedLines = array_map(static fn(array $a): string => $label($a) . ' (recovered ' . $flat((string)$a['resolved_at']) . ')', $resolved);

        $text = trim(
            "Spire daily digest - {$today} UTC\n\n"
            . 'Open alerts (' . count($open) . "):\n"
            . ($openLines === [] ? "  none\n" : implode("\n", array_map(static fn(string $l): string => '  - ' . $l, $openLines)) . "\n")
            . "\n"
            . 'Resolved since yesterday (' . count($resolved) . "):\n"
            . ($resolvedLines === [] ? "  none\n" : implode("\n", array_map(static fn(string $l): string => '  - ' . $l, $resolvedLines)) . "\n")
            . "\n"
            . 'Open findings: ' . (int)$findings['total']
            . ' (CRITICAL ' . (int)$findings['critical'] . ', HIGH ' . (int)$findings['high'] . ")\n\n"
            . 'Evidence, not a verdict: absence of an event is not proof that nothing happened (spec 6).'
        );
        $subject = 'Spire daily digest ' . $today;
        $esc = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $html = '<p><b>' . $esc($subject) . '</b></p><p>' . nl2br($esc($text)) . '</p>';

        // The row was claimed above; the sent flag records whether mail landed.
        // The alert records themselves live in alerts/audit - this is a guard.
        $sent = $this->mailer->send($subject, $text, $html);
        $this->db->run(
            'UPDATE {p}digest_log SET sent = ?, open_alerts = ?, resolved_alerts = ?, open_findings = ? WHERE sent_on = ?',
            [$sent ? 1 : 0, count($open), count($resolved), (int)$findings['total'], $today],
        );
        return $sent;
    }
}
