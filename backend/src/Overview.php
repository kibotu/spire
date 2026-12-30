<?php
declare(strict_types=1);

namespace Spire;

/**
 * Answers the three questions, for one device or all of them: is it patched, is it
 * running, is there any sign of an intruder? Every answer has one of four states:
 *
 *   ok       checked recently, and fine
 *   todo     something to do, no hurry
 *   bad      needs you now
 *   unknown  no recent data; never shown as ok
 */
final class Overview
{
    private const RANK = ['ok' => 0, 'unknown' => 1, 'todo' => 2, 'bad' => 3];
    /** The agent reports hourly; a day without a report means nobody is looking. */
    private const UPDATES_STALE = 93_600;
    /** Package lists older than this cannot prove that nothing is pending. */
    private const INDEX_STALE = 259_200;
    /** Scans run nightly; two days without a good one cannot prove the box is patched. */
    private const SCAN_STALE = 172_800;
    /** Days of availability on a device card. */
    public const DAYS = 30;

    public function __construct(private readonly Db $db) {}

    /** @return array<string,mixed> GET /admin/summary and the home page */
    public function fleet(): array
    {
        $devices = $this->devices();
        $actions = array_merge([], ...array_column($devices, 'actions'));
        usort($actions, static fn(array $a, array $b): int => [self::RANK[$b['state']], $b['since']] <=> [self::RANK[$a['state']], $a['since']]);
        return [
            'version' => Api::VERSION,
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'verdicts' => self::verdicts($devices),
            'actions' => $actions,
            'devices' => $devices,
        ];
    }

    /** The numbers above the timeline on the home page. @return array<string, int|float|null> */
    public function stats(int $hours): array
    {
        $row = $this->db->one(
            "SELECT SUM(event_type = 'ssh.login_success') AS logins, COUNT(DISTINCT IF(event_type = 'ssh.login_success', actor, NULL)) AS people,
                SUM(event_type = 'ssh.login_failed') AS failed, COUNT(DISTINCT IF(event_type = 'ssh.login_failed', src_ip, NULL)) AS sources,
                SUM(event_type = 'sudo.command') AS sudo, SUM(event_type = 'sudo.denied') AS refused
             FROM {p}security_events e JOIN {p}devices d ON d.id = e.device_id AND d.enabled = 1
             WHERE observed_at > DATE_SUB(NOW(), INTERVAL ? HOUR)",
            [$hours],
        ) ?? [];
        $percents = array_filter(array_map(static fn(array $d): ?float => $d['availability']['percent'], $this->devices()), static fn(?float $p): bool => $p !== null);
        return array_map('intval', $row) + ['availability' => $percents === [] ? null : floor(10 * array_sum($percents) / count($percents)) / 10];
    }

    /** @return array<string,mixed>|null the card of one device plus everything its page lists */
    public function device(string $key): ?array
    {
        $device = $this->devices($key)[0] ?? null;
        if ($device === null) {
            return null;
        }
        $id = $device['id'];
        return $device + [
            'verdicts' => self::verdicts([$device]),
            'pending' => $this->db->all('SELECT package_name, installed, available, security, first_seen_at FROM {p}pending_updates WHERE device_id = ? ORDER BY security DESC, package_name', [$id]),
            'listeners' => $this->db->all(
                'SELECT proto, port, process, first_seen_at, approved_at FROM {p}listeners l WHERE device_id = ?
                   AND last_seen_at = (SELECT MAX(last_seen_at) FROM {p}listeners WHERE device_id = l.device_id) ORDER BY port, proto',
                [$id],
            ),
            'containers' => $this->db->all('SELECT name, image, tag, state, health, restart_count FROM {p}container_inventory WHERE device_id = ? ORDER BY name', [$id]),
            'schedules' => (new Schedules($this->db))->all($device['device_key']),
            'metrics' => $this->metricHistory($id),
            'alerts' => $this->alerts(50, $id),
            'last_scan' => $this->db->one('SELECT status, scanner_version, db_version, started_at, finished_at FROM {p}trivy_scans WHERE device_id = ? ORDER BY id DESC LIMIT 1', [$id]),
        ];
    }

    /** @return list<array<string,mixed>> alert history, open ones first */
    public function alerts(int $limit = 50, ?int $deviceId = null): array
    {
        $rows = $this->db->all(
            'SELECT a.id, r.name AS rule, r.severity, d.device_key, d.name AS device_name, a.service_name AS subject, a.status, a.detail,
                a.opened_at, a.resolved_at, a.acknowledged_at
             FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id LEFT JOIN {p}devices d ON d.id = a.device_id'
            . ($deviceId === null ? '' : ' WHERE a.device_id = ' . $deviceId)
            . " ORDER BY (a.status = 'open') DESC, a.opened_at DESC, a.id DESC LIMIT " . max(1, min($limit, 200)),
        );
        return array_map(static fn(array $a): array => $a + ['title' => Alerts::RULES[$a['rule']]['title'] ?? $a['rule']], $rows);
    }

    /**
     * The headline for each question: the worst state wins, and unknown counts against ok.
     * @param list<array<string,mixed>> $devices
     * @return array<string, array{state: string, text: string, detail: string}>
     */
    public static function verdicts(array $devices): array
    {
        $good = ['patched' => 'Everything is patched', 'running' => 'Everything is running', 'access' => 'No signs of intrusion'];
        $out = [];
        foreach ($good as $question => $fine) {
            $states = array_map(static fn(array $d): string => $d[$question]['state'], $devices);
            $n = array_count_values($states) + ['ok' => 0, 'todo' => 0, 'bad' => 0, 'unknown' => 0];
            $open = $n['todo'] + $n['bad'];
            $state = $devices === [] ? 'unknown' : array_reduce($states, static fn(string $a, string $b): string => self::RANK[$b] > self::RANK[$a] ? $b : $a, 'ok');
            $devicesText = static fn(int $k): string => $k === 1 ? '1 device' : "$k devices";
            // One device can say exactly what is going on; a fleet can only count.
            $text = match (true) {
                $devices === [] => 'No devices yet',
                $state === 'ok' => $fine,
                count($devices) === 1 => $devices[0][$question]['text'],
                $state === 'unknown' => 'Not sure about ' . $devicesText($n['unknown']),
                $question === 'patched' => $devicesText($open) . ($open === 1 ? ' has updates to install' : ' have updates to install'),
                $question === 'running' => $devicesText($open) . ($open === 1 ? ' needs help' : ' need help'),
                default => 'Look at ' . $devicesText($open),
            };
            $detail = $devices === [] || count($devices) === 1 ? ($devices[0][$question]['detail'] ?? '')
                : "{$n['ok']} of " . count($devices) . ' fine' . ($n['unknown'] > 0 ? ", {$n['unknown']} unknown" : '');
            $out[$question] = ['state' => $state, 'text' => $text, 'detail' => $detail];
        }
        return $out;
    }

    /** @return list<array<string,mixed>> */
    private function devices(?string $key = null): array
    {
        $rows = $this->db->all(
            'SELECT d.id, d.device_key, d.name, d.role, d.hostname, d.os, d.os_version, d.kernel, d.architecture, d.model, d.agent_version, d.enabled,
                d.first_seen_at, d.last_seen_at, d.booted_at,
                (d.last_seen_at > DATE_SUB(NOW(), INTERVAL ' . Alerts::STALE_AFTER . ' SECOND)) AS online,
                TIMESTAMPDIFF(SECOND, d.booted_at, NOW()) AS uptime,
                u.manager, u.index_at, u.last_upgrade_at, u.last_full_upgrade_at, u.last_run_at, u.reboot_required, u.observed_at AS updates_at,
                TIMESTAMPDIFF(SECOND, u.observed_at, NOW()) AS updates_age, TIMESTAMPDIFF(SECOND, u.index_at, NOW()) AS index_age,
                (SELECT COUNT(*) FROM {p}pending_updates p WHERE p.device_id = d.id) AS pending_count,
                (SELECT COUNT(*) FROM {p}pending_updates p WHERE p.device_id = d.id AND p.security = 1) AS pending_security,
                EXISTS (SELECT 1 FROM {p}security_events e WHERE e.device_id = d.id) AS has_log,
                (SELECT s.status FROM {p}trivy_scans s WHERE s.device_id = d.id ORDER BY s.id DESC LIMIT 1) AS last_scan_status,
                (SELECT TIMESTAMPDIFF(SECOND, COALESCE(s.finished_at, s.started_at), NOW()) FROM {p}trivy_scans s WHERE s.device_id = d.id ORDER BY s.id DESC LIMIT 1) AS last_scan_age
             FROM {p}devices d LEFT JOIN {p}update_status u ON u.device_id = d.id
             WHERE ' . ($key === null ? 'd.enabled = 1' : 'd.device_key = ?') . ' ORDER BY d.name, d.id',
            $key === null ? [] : [$key],
        );
        if ($rows === []) {
            return [];
        }
        $only = $key === null ? '' : ' AND device_id = ' . (int)$rows[0]['id'];
        $alerts = $services = $metrics = $containers = $days = [];
        foreach ($this->db->all(
            "SELECT a.id, a.device_id, a.service_name AS subject, a.detail, a.opened_at, r.name AS rule, r.severity
             FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id WHERE a.status = 'open'$only ORDER BY a.opened_at DESC"
        ) as $a) {
            $alerts[$a['device_id']][] = $a;
        }
        foreach ($this->db->all(
            "SELECT c.device_id, c.service_name AS name, c.status, c.checked_at FROM {p}service_checks c
             JOIN (SELECT MAX(id) AS id FROM {p}service_checks WHERE received_at > DATE_SUB(NOW(), INTERVAL 1 DAY)$only GROUP BY device_id, service_name) t ON t.id = c.id
             ORDER BY c.status = 'ok', c.service_name"
        ) as $s) {
            $services[$s['device_id']][] = $s;
        }
        foreach ($this->db->all("SELECT device_id, metric_name, value FROM {p}metric_samples WHERE observed_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)$only ORDER BY observed_at") as $m) {
            $metrics[$m['device_id']][$m['metric_name']] = (float)$m['value'];
        }
        foreach ($this->db->all("SELECT device_id, name FROM {p}container_inventory WHERE (health = 'unhealthy' OR state IN ('restarting', 'dead'))$only ORDER BY name") as $c) {
            $containers[$c['device_id']][] = $c['name'];
        }
        // Five-minute slices with at least one heartbeat, per day.
        foreach ($this->db->all(
            'SELECT device_id, DATE(observed_at) AS day, COUNT(DISTINCT FLOOR(UNIX_TIMESTAMP(observed_at) / 300)) AS n FROM {p}heartbeats
             WHERE observed_at >= DATE_SUB(CURDATE(), INTERVAL ' . (self::DAYS - 1) . " DAY)$only GROUP BY device_id, DATE(observed_at)"
        ) as $h) {
            $days[$h['device_id']][$h['day']] = (int)$h['n'];
        }
        $cves = $this->vulnerabilities($only);

        return array_map(function (array $d) use ($alerts, $services, $metrics, $containers, $days, $cves): array {
            $id = (int)$d['id'];
            $d['id'] = $id;
            $d['online'] = (bool)$d['enabled'] && (bool)$d['online'];
            $d['services'] = $services[$id] ?? [];
            $d['now'] = $metrics[$id] ?? [];
            $d['unhealthy_containers'] = $containers[$id] ?? [];
            $d['cves'] = $cves[$id] ?? ['scanned' => false, 'fixable' => 0, 'waiting' => 0];
            $d['availability'] = self::availability($d['first_seen_at'], $days[$id] ?? []);
            $open = $alerts[$id] ?? [];
            $d['patched'] = self::patched($d);
            $d['running'] = self::running($d, $open);
            $d['access'] = self::access($d, $open);
            $d['actions'] = (bool)$d['enabled'] ? self::actions($d, $open) : [];
            return $d;
        }, $rows);
    }

    /**
     * Open vulnerabilities, split by what you can do. "fixable" means the update that fixes
     * it is waiting to be installed; everything else is up to the distribution.
     * @return array<int, array{scanned: bool, fixable: int, waiting: int}>
     */
    private function vulnerabilities(string $only): array
    {
        $rows = $this->db->all(
            "SELECT f.device_id, COUNT(*) AS n, SUM(" . self::ACTIONABLE . ") AS fixable
             FROM {p}trivy_findings f
             LEFT JOIN {p}update_status u ON u.device_id = f.device_id
             LEFT JOIN {p}pending_updates p ON p.device_id = f.device_id AND p.package_name = f.package_name
             WHERE f.status = 'open'" . str_replace('device_id', 'f.device_id', $only) . ' GROUP BY f.device_id'
        );
        $out = [];
        foreach ($this->db->all('SELECT DISTINCT device_id FROM {p}trivy_scans WHERE status = \'ok\'' . $only) as $s) {
            $out[(int)$s['device_id']] = ['scanned' => true, 'fixable' => 0, 'waiting' => 0];
        }
        foreach ($rows as $r) {
            $out[(int)$r['device_id']] = ['scanned' => true, 'fixable' => (int)$r['fixable'], 'waiting' => (int)$r['n'] - (int)$r['fixable']];
        }
        return $out;
    }

    /** Agents that do not report updates yet leave only the scanner's word that a fix exists. */
    public const ACTIONABLE = "(f.fixed_version <> '' AND (p.package_name IS NOT NULL OR u.device_id IS NULL))";

    /** @return array{state: string, text: string, detail: string} */
    private static function patched(array $d): array
    {
        $answer = static fn(string $state, string $text, string $detail = ''): array => compact('state', 'text', 'detail');
        $pending = (int)$d['pending_count'];
        $security = (int)$d['pending_security'];
        if ($d['updates_at'] === null) {
            return $d['cves']['fixable'] > 0
                ? $answer('todo', $d['cves']['fixable'] . ' known vulnerabilities have a fix', 'The agent does not report updates yet')
                : $answer('unknown', 'No update report yet', 'Install or update the agent to see this');
        }
        return match (true) {
            $pending > 0 => $answer('todo', self::count($pending, 'update') . ' to install', $security > 0 ? "$security for security" : 'None for security'),
            (int)$d['updates_age'] > self::UPDATES_STALE => $answer('unknown', 'Not checked lately', 'The last update report is over a day old'),
            $d['index_at'] === null || (int)$d['index_age'] > self::INDEX_STALE => $answer('unknown', 'Package lists are outdated', 'The device cannot reach its package sources'),
            (int)$d['reboot_required'] === 1 => $answer('todo', 'Reboot to finish updating', 'Everything is installed'),
            ($d['last_scan_status'] ?? null) === 'partial'
                => $answer('unknown', 'The last vulnerability scan is partial', 'A partial scan cannot say the device is patched'),
            ($d['last_scan_status'] ?? null) !== null && $d['last_scan_status'] !== 'ok'
                => $answer('unknown', 'The last vulnerability scan failed', 'A failed scan cannot say the device is patched'),
            ($d['last_scan_status'] ?? null) === 'ok' && (int)$d['last_scan_age'] > self::SCAN_STALE
                => $answer('unknown', 'Not scanned lately', 'The last good vulnerability scan is over two days old'),
            default => $answer('ok', 'Fully patched', 'Every available update is installed'),
        };
    }

    /** @return array{state: string, text: string, detail: string} */
    private static function running(array $d, array $alerts): array
    {
        $answer = static fn(string $state, string $text, string $detail = ''): array => compact('state', 'text', 'detail');
        $down = array_values(array_filter($d['services'], static fn(array $s): bool => $s['status'] === 'error'));
        $strain = array_values(array_filter($alerts, static fn(array $a): bool => in_array($a['rule'], ['disk_space', 'cpu_high', 'temperature_high'], true)));
        $names = implode(', ', array_slice(array_column($down, 'name'), 0, 3));
        return match (true) {
            !(bool)$d['enabled'] => $answer('unknown', 'Removed', 'This device no longer reports'),
            $d['last_seen_at'] === null => $answer('unknown', 'Waiting for the first report', ''),
            !$d['online'] => $answer('bad', 'Silent', 'No heartbeat'),
            $down !== [] => $answer('bad', self::count(count($down), 'service') . ' down', $names),
            $strain !== [] => $answer('todo', Alerts::RULES[$strain[0]['rule']]['title'], (string)$strain[0]['detail']),
            $d['unhealthy_containers'] !== [] => $answer('todo', self::count(count($d['unhealthy_containers']), 'container') . ' unhealthy', implode(', ', array_slice($d['unhealthy_containers'], 0, 3))),
            default => $answer('ok', 'Running', $d['uptime'] === null ? '' : 'Up for ' . self::duration((int)$d['uptime'])),
        };
    }

    /** @return array{state: string, text: string, detail: string} */
    private static function access(array $d, array $alerts): array
    {
        $answer = static fn(string $state, string $text, string $detail = ''): array => compact('state', 'text', 'detail');
        $open = array_values(array_filter($alerts, static fn(array $a): bool => (Alerts::RULES[$a['rule']]['security'] ?? false) || $a['rule'] === 'ssh_brute_force'));
        $critical = array_values(array_filter($open, static fn(array $a): bool => $a['severity'] === 'critical'));
        $first = $critical[0] ?? $open[0] ?? null;
        return match (true) {
            $first !== null => $answer($critical !== [] ? 'bad' : 'todo', Alerts::RULES[$first['rule']]['title'], count($open) > 1 ? 'and ' . (count($open) - 1) . ' more' : (string)$first['subject']),
            !(bool)$d['has_log'] => $answer('unknown', 'No access log yet', ''),
            !$d['online'] => $answer('unknown', 'No current access log', 'The device is silent'),
            default => $answer('ok', 'No signs of intrusion', ''),
        };
    }

    /**
     * What to do about it, most urgent first. Alerts come first, then what the reports imply.
     * @return list<array<string,mixed>>
     */
    private static function actions(array $d, array $alerts): array
    {
        $out = [];
        $add = static function (string $state, string $title, string $detail, string $advice, ?string $since, ?int $alertId = null, string $anchor = '') use (&$out, $d): void {
            $out[] = compact('state', 'title', 'detail', 'advice', 'anchor') + [
                'since' => (string)$since, 'alert_id' => $alertId, 'device_key' => $d['device_key'], 'device_name' => $d['name'],
            ];
        };
        foreach ($alerts as $a) {
            $rule = Alerts::RULES[$a['rule']] ?? null;
            if ($rule !== null) {
                $add($a['severity'] === 'critical' || $a['rule'] === 'service_down' ? 'bad' : 'todo', $rule['title'], (string)$a['detail'], $rule['advice'],
                    $a['opened_at'], $rule['security'] ? (int)$a['id'] : null, $rule['security'] ? 'activity' : 'health');
            }
        }
        $n = (int)$d['pending_count'];
        if ($n > 0) {
            $fixes = $d['cves']['fixable'] > 0 ? ', fixing ' . self::count($d['cves']['fixable'], 'known vulnerability', 'known vulnerabilities') : '';
            $add('todo', self::count($n, 'update') . ' to install', ((int)$d['pending_security'] > 0 ? $d['pending_security'] . ' for security' : 'none for security') . $fixes,
                $d['manager'] === 'apt' ? 'sudo apt update && sudo apt full-upgrade' : '', $d['updates_at'], null, 'updates');
        } elseif ((int)$d['reboot_required'] === 1) {
            $add('todo', 'Reboot to finish updating', 'new versions are installed but not running yet', 'sudo reboot', $d['updates_at'], null, 'updates');
        } elseif ($d['updates_at'] === null && $d['cves']['fixable'] > 0) {
            $add('todo', $d['patched']['text'], 'update the packages on the device', '', $d['last_seen_at'], null, 'updates');
        } elseif ($d['patched']['state'] === 'unknown' && $d['online']) {
            $add('unknown', $d['patched']['text'], $d['patched']['detail'], '', $d['updates_at'] ?? $d['last_seen_at'], null, 'updates');
        }
        if ($d['unhealthy_containers'] !== []) {
            $add('todo', self::count(count($d['unhealthy_containers']), 'container') . ' unhealthy', implode(', ', $d['unhealthy_containers']), 'Look at "docker ps" and "docker logs".', $d['last_seen_at'], null, 'health');
        }
        return $out;
    }

    /**
     * @param array<string,int> $byDay slices with a heartbeat per day
     * @return array{percent: ?float, days: list<array{day: string, percent: ?float}>} null: not monitored yet
     */
    private static function availability(?string $firstSeen, array $byDay): array
    {
        $now = time();
        $start = $firstSeen === null ? $now : (int)strtotime($firstSeen . ' UTC');
        $days = [];
        $seen = $possible = 0;
        for ($i = self::DAYS - 1; $i >= 0; $i--) {
            $day = gmdate('Y-m-d', $now - $i * 86_400);
            $from = max($start, (int)strtotime("$day 00:00:00 UTC"));
            $to = min($now, (int)strtotime("$day 00:00:00 UTC") + 86_400);
            $slices = intdiv($to - $from, 300);
            if ($slices < 1) {
                $days[] = ['day' => $day, 'percent' => null];
                continue;
            }
            $n = min($slices, $byDay[$day] ?? 0);
            $seen += $n;
            $possible += $slices;
            $days[] = ['day' => $day, 'percent' => round(100 * $n / $slices, 1)];
        }
        return ['percent' => $possible === 0 ? null : floor(1000 * $seen / $possible) / 10, 'days' => $days];
    }

    /** The last day in ten-minute steps, per metric: what the small charts draw. @return array<string, list<array{0: int, 1: float}>> */
    private function metricHistory(int $deviceId): array
    {
        $out = [];
        foreach ($this->db->all(
            'SELECT metric_name, FLOOR(UNIX_TIMESTAMP(observed_at) / 600) * 600 AS t, AVG(value) AS v FROM {p}metric_samples
             WHERE device_id = ? AND observed_at > DATE_SUB(NOW(), INTERVAL 1 DAY) GROUP BY metric_name, t ORDER BY metric_name, t',
            [$deviceId],
        ) as $row) {
            $out[$row['metric_name']][] = [(int)$row['t'], round((float)$row['v'], 1)];
        }
        return $out;
    }

    public static function count(int $n, string $one, ?string $many = null): string
    {
        return $n . ' ' . ($n === 1 ? $one : ($many ?? $one . 's'));
    }

    public static function duration(int $seconds): string
    {
        return match (true) {
            $seconds < 3600 => self::count(max(1, intdiv($seconds, 60)), 'minute'),
            $seconds < 172_800 => self::count(intdiv($seconds, 3600), 'hour'),
            default => self::count(intdiv($seconds, 86_400), 'day'),
        };
    }
}
