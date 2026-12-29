<?php
declare(strict_types=1);

namespace Spire;

/**
 * The daily mail with everything that could wait. It is only sent when there is
 * something to say, plus once a week when there is not: a monitoring system that
 * never writes looks exactly like one that is broken.
 */
final class Digest
{
    public function __construct(
        private readonly Db $db,
        private readonly Mailer $mailer,
        private readonly Config $config,
    ) {}

    /** @return bool|null null when it is not time yet or today is done; else whether mail landed */
    public function maybe(?int $now = null): ?bool
    {
        $now ??= time();
        if ((int)gmdate('G', $now) < (int)$this->config->get('digest.hour_utc', 6)) {
            return null;
        }
        $today = gmdate('Y-m-d', $now);
        // Claim the day before doing anything: a concurrent run gets 0 rows and returns.
        if ($this->db->run('INSERT IGNORE INTO {p}digest_log (sent_on) VALUES (?)', [$today]) === 0) {
            return null;
        }
        $fleet = (new Overview($this->db))->fleet();
        $resolved = $this->db->all(
            "SELECT r.name AS rule, a.service_name, d.name AS device_name FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id LEFT JOIN {p}devices d ON d.id = a.device_id
             WHERE a.status = 'resolved' AND a.acknowledged_at IS NULL AND r.enabled = 1 AND a.resolved_at > FROM_UNIXTIME(?) ORDER BY a.resolved_at",
            [$now - 86_400],
        );
        $weekly = gmdate('N', $now) === '1';
        if ($fleet['actions'] === [] && $resolved === [] && !$weekly) {
            return false;
        }

        $flat = static fn(mixed $s): string => trim(preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string)$s) ?? '');
        $lines = array_map(static fn(array $v): string => '  ' . $flat($v['text']) . ($v['detail'] !== '' ? ' (' . $flat($v['detail']) . ')' : ''), array_values($fleet['verdicts']));
        if ($fleet['actions'] !== []) {
            array_push($lines, '', 'To do:');
            foreach ($fleet['actions'] as $a) {
                $lines[] = '  - ' . $flat($a['device_name']) . ': ' . $flat($a['title']) . ', ' . $flat($a['detail']);
            }
        }
        if ($resolved !== []) {
            array_push($lines, '', 'Over since yesterday:');
            foreach ($resolved as $a) {
                $lines[] = '  - ' . $flat($a['device_name']) . ': ' . $flat(Alerts::RULES[$a['rule']]['title'] ?? $a['rule']) . ($a['service_name'] !== '' ? ' (' . $flat($a['service_name']) . ')' : '');
            }
        }
        $url = rtrim((string)$this->config->get('app.base_url', ''), '/') . '/';
        $n = count($fleet['actions']);
        $subject = '[Spire] ' . ($n === 0 ? 'All quiet' : Overview::count($n, 'thing') . ' to look at');
        $body = implode("\n", $lines);
        $html = '<p>' . nl2br(htmlspecialchars($body, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')) . '</p><p><a href="' . htmlspecialchars($url, ENT_QUOTES) . '">Open Spire</a></p>';

        $sent = $this->mailer->send($subject, "$body\n\n$url", $html);
        if (!$sent) {
            // Release the claim so the next run may try again.
            $this->db->run('DELETE FROM {p}digest_log WHERE sent_on = ?', [$today]);
            return false;
        }
        $this->db->run('UPDATE {p}digest_log SET sent = 1, open_alerts = ?, resolved_alerts = ? WHERE sent_on = ?', [$n, count($resolved), $today]);
        return true;
    }
}
