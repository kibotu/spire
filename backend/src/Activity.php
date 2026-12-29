<?php
declare(strict_types=1);

namespace Spire;

/**
 * Who did what: turns raw events into sentences, and groups them by the person,
 * the automation, the device or the stranger behind them.
 */
final class Activity
{
    /** Kinds of event and the event types behind them. */
    public const KINDS = [
        'login' => ['label' => 'Logins', 'types' => ['ssh.%', 'session.%']],
        'admin' => ['label' => 'Admin commands', 'types' => ['sudo.%', 'su.%']],
        'account' => ['label' => 'Accounts', 'types' => ['account.%']],
        'service' => ['label' => 'Services', 'types' => ['service.%']],
        'other' => ['label' => 'Other', 'types' => []],
    ];
    public const MAX_HOURS = 4320;
    /** Enough for a busy month; beyond that the page says so and asks for a filter. */
    private const MAX_EVENTS = 5000;
    /** Columns of the timeline graph. */
    private const SLOTS = 120;
    /** Calm to alarming. */
    private const TONES = ['quiet' => 0, 'normal' => 1, 'warn' => 2, 'bad' => 3];

    public function __construct(private readonly Db $db, private readonly Config $config) {}

    /**
     * @param array<string,mixed> $query device, who, kind, src, q, hours, attention=1
     * @return array{hours: int, total: int, shown: int, groups: list<array<string,mixed>>, events: list<array<string,mixed>>, marks: list<array<string,mixed>>, from: int, to: int}
     */
    public function feed(array $query, string $lanes = 'kind'): array
    {
        [$where, $params, $hours] = $this->filters($query);
        $rows = $this->db->all(
            "SELECT e.id, e.event_type, e.severity, e.actor, e.src_ip, e.payload, e.observed_at, UNIX_TIMESTAMP(e.observed_at) AS ts,
                d.device_key, d.name AS device_name
             FROM {p}security_events e JOIN {p}devices d ON d.id = e.device_id
             WHERE $where ORDER BY e.observed_at DESC, e.id DESC LIMIT " . self::MAX_EVENTS,
            $params,
        );
        $sqlTotal = count($rows) < self::MAX_EVENTS ? count($rows)
            : (int)$this->db->one("SELECT COUNT(*) n FROM {p}security_events e JOIN {p}devices d ON d.id = e.device_id WHERE $where", $params)['n'];

        $familiar = $this->familiarSources();
        $alarms = $this->alarmingLogins($hours);
        $robots = array_map('strval', (array)$this->config->get('access.automation_users', ['ansible']));
        $who = trim((string)($query['who'] ?? ''));
        $attention = ($query['attention'] ?? '') === '1';
        $events = [];
        foreach ($rows as $row) {
            $event = self::describe($row + ['alarm' => $alarms[$row['id']] ?? null], $familiar, $robots);
            if (($who === '' || $event['actor']['key'] === $who) && (!$attention || self::TONES[$event['tone']] >= self::TONES['warn'])) {
                $events[] = $event;
            }
        }
        $to = time();
        $from = $to - $hours * 3600;
        // SQL cannot count what only PHP filters out; say how many matched instead.
        $total = $who !== '' || $attention ? count($events) : $sqlTotal;
        return [
            'hours' => $hours, 'total' => $total, 'shown' => count($events), 'truncated' => $sqlTotal > count($rows),
            'groups' => self::group($events), 'events' => $events,
            'marks' => self::marks($events, $from, $to, $lanes), 'from' => $from, 'to' => $to,
        ];
    }

    /**
     * One event as a sentence. Pure: everything it needs is passed in.
     * @param array<string,mixed> $row an event joined with its device; alarm: null, 'guessed' or 'new'
     * @param array<string,int> $familiar "user|address" => first successful login
     * @param list<string> $robots accounts that belong to automation
     * @return array<string,mixed> kind, tone, text, code (a command, if any), note, actor, ts, device_*
     */
    public static function describe(array $row, array $familiar = [], array $robots = []): array
    {
        $p = is_array($row['payload']) ? $row['payload'] : (json_decode((string)$row['payload'], true) ?: []);
        $get = static fn(string $k): string => is_scalar($p[$k] ?? null) ? (string)$p[$k] : '';
        $user = $get('user');
        $src = $get('src_ip');
        $unit = preg_replace('/\.service$/', '', $get('unit')) ?: 'a service';
        $as = $get('as_user') === '' || $get('as_user') === 'root' ? 'root' : $get('as_user');
        $robot = in_array($user, $robots, true);
        $task = str_contains($get('command'), 'BECOME-SUCCESS-');
        $command = $task ? '' : (preg_replace('#^/(usr/)?(local/)?s?bin/#', '', $get('command')) ?? '');

        [$tone, $text, $code] = match ((string)$row['event_type']) {
            'ssh.login_success' => [$user === 'root' ? 'warn' : 'normal', "logged in from $src" . ($get('method') === 'password' ? ' with a password' : ''), ''],
            'ssh.login_failed' => ['warn', 'failed to log in' . ($user !== '' ? " as $user" : ''), ''],
            'session.opened' => ['normal', 'opened a session' . ($get('method') === 'console' ? ' at the console' : ''), ''],
            'session.closed' => ['quiet', 'logged out', ''],
            'sudo.command' => ['normal', $task ? 'ran an Ansible task as ' . $as : "ran as $as", $command],
            'sudo.login_failed' => ['warn', 'got the sudo password wrong', $command],
            'sudo.denied' => [$row['severity'] === 'critical' ? 'bad' : 'warn', 'was refused sudo', $command],
            'su.session' => ['normal', "became $as", ''],
            'su.failed' => ['warn', "failed to become $as", ''],
            'account.created' => [match ($row['severity']) { 'critical' => 'bad', 'notice' => 'quiet', default => 'warn' },
                "account $user was created" . ($get('uid') === '0' ? ' with root rights' : ''), ''],
            'account.deleted' => ['warn', "account $user was deleted", ''],
            'account.group_added' => [$row['severity'] === 'critical' ? 'bad' : 'normal', "$user joined the group " . $get('group'), ''],
            'account.password_changed' => ['warn', "the password of $user changed", ''],
            // The link was down, not the service: worth showing, not worth worrying.
            'service.failed' => [$get('cause') === 'network' ? 'normal' : 'warn', "$unit failed" . ($get('cause') === 'network' ? ' because the network was down' : ''), ''],
            'service.changed' => ['quiet', "$unit " . ($get('state') ?: 'changed'), ''],
            'log.spoofed' => ['bad', 'forged a log line that pretends to be ' . ($get('claims') ?: 'a system service'), ''],
            'agent.gap' => ['warn', 'lost part of its access log', ''],
            default => [match ($row['severity']) { 'critical' => 'bad', 'warning', 'error' => 'warn', default => 'normal' }, (string)$row['event_type'], ''],
        };
        if (($p['verified'] ?? null) === false) {
            $text .= ' (sender not verified)';
        }

        $note = $get('reason');
        if (($row['alarm'] ?? null) !== null) {
            [$tone, $note] = $row['alarm'] === 'guessed' ? ['bad', 'right after many failed attempts'] : ['warn', 'first login from this address'];
        }
        if ($robot && $tone === 'normal') {
            $tone = 'quiet'; // automation doing its job is routine
        }

        // Whoever fails to log in from a strange place is a stranger, whatever name they typed.
        $type = (string)$row['event_type'];
        $actor = match (true) {
            $type === 'ssh.login_failed' && ($familiar["$user|$src"] ?? PHP_INT_MAX) >= (int)$row['ts'] => ['key' => "from:$src", 'name' => 'Someone at ' . ($src ?: 'an unknown address'), 'type' => 'stranger'],
            $user === '' || str_starts_with($type, 'account.') || str_starts_with($type, 'service.') || $type === 'agent.gap'
                => ['key' => 'system:' . $row['device_key'], 'name' => (string)$row['device_name'], 'type' => 'system'],
            default => ['key' => "user:$user", 'name' => $user, 'type' => $robot ? 'automation' : 'person'],
        };
        return [
            'id' => (int)($row['id'] ?? 0), 'type' => $type, 'kind' => self::kind($type), 'tone' => $tone, 'text' => $text, 'code' => $code,
            'note' => $note, 'user' => $user, 'src' => $src, 'actor' => $actor, 'ts' => (int)$row['ts'],
            'device_key' => (string)$row['device_key'], 'device_name' => (string)$row['device_name'],
        ];
    }

    /**
     * One entry per actor, worst first; repeated actions become one line with a count.
     * Strangers share one entry with a line per address: a busy night brings hundreds of them.
     * @param list<array<string,mixed>> $events newest first
     * @return list<array<string,mixed>>
     */
    public static function group(array $events): array
    {
        $groups = [];
        foreach ($events as $e) {
            $stranger = $e['actor']['type'] === 'stranger';
            if ($stranger) {
                $tried = $e['user'];
                $e = ['text' => 'failed to log in from ' . ($e['src'] ?: 'an unknown address'), 'actor' => ['key' => 'strangers', 'name' => 'Strangers', 'type' => 'stranger']] + $e;
            }
            $g = &$groups[$e['actor']['key']];
            $g ??= $e['actor'] + ['count' => 0, 'last' => $e['ts'], 'tone' => 'quiet', 'devices' => [], 'lines' => []];
            $g['count']++;
            $g['devices'][$e['device_key']] = $e['device_name'];
            $g['tone'] = self::worse($g['tone'], $e['tone']);
            $line = &$g['lines'][$e['text'] . "\0" . $e['code'] . "\0" . $e['tone']];
            $line ??= ['text' => $e['text'], 'code' => $e['code'], 'note' => $e['note'], 'tone' => $e['tone'], 'kind' => $e['kind'], 'count' => 0, 'last' => $e['ts'], 'first' => $e['ts'], 'devices' => []];
            $line['count']++;
            $line['first'] = $e['ts'];
            $line['devices'][$e['device_key']] = $e['device_name'];
            if ($stranger && $tried !== '' && !in_array($tried, $line['names'] ?? [], true)) {
                $line['names'][] = $tried;
                $n = count($line['names']);
                $line['note'] = 'as ' . implode(', ', array_slice($line['names'], 0, 6)) . ($n > 6 ? ' and ' . ($n - 6) . ' more names' : '');
            }
            unset($g, $line);
        }
        $rank = ['person' => 0, 'stranger' => 1, 'automation' => 2, 'system' => 3];
        $sort = static fn(array $a, array $b): int => [self::attention($b['tone']), $b['last']] <=> [self::attention($a['tone']), $a['last']];
        foreach ($groups as &$group) {
            $group['lines'] = array_values($group['lines']);
            usort($group['lines'], $sort);
        }
        unset($group);
        $groups = array_values($groups);
        usort($groups, static fn(array $a, array $b): int => [self::attention($b['tone']), $rank[$a['type']], $b['last']] <=> [self::attention($a['tone']), $rank[$b['type']], $a['last']]);
        return $groups;
    }

    /**
     * Dots for the timeline graph: events of one lane, tone and time slot become one dot,
     * so a thousand failed logins draw as fast as ten.
     * @param list<array<string,mixed>> $events
     * @return list<array{t: int, lane: string, tone: string, n: int, label: string}>
     */
    public static function marks(array $events, int $from, int $to, string $lanes = 'kind'): array
    {
        $slot = max(60, intdiv($to - $from, self::SLOTS));
        $marks = [];
        foreach ($events as $e) {
            $lane = $lanes === 'device' ? $e['device_name'] : self::KINDS[$e['kind']]['label'];
            $m = &$marks[intdiv($e['ts'], $slot) . "\0$lane\0" . $e['tone']];
            $m ??= ['t' => $e['ts'], 'lane' => $lane, 'tone' => $e['tone'], 'n' => 0,
                'label' => trim($e['actor']['name'] . ': ' . $e['text'] . ' ' . mb_strimwidth($e['code'], 0, 80, '…'))];
            $m['n']++;
            unset($m);
        }
        return array_values($marks);
    }

    private static function kind(string $type): string
    {
        foreach (self::KINDS as $kind => $def) {
            foreach ($def['types'] as $pattern) {
                if (str_starts_with($type, rtrim($pattern, '%'))) {
                    return $kind;
                }
            }
        }
        return 'other';
    }

    private static function worse(string $a, string $b): string
    {
        return self::TONES[$b] > self::TONES[$a] ? $b : $a;
    }

    private static function attention(string $tone): int
    {
        return max(self::TONES[$tone], self::TONES['normal']);
    }

    /** Logins the alert rules would report, by event id. @return array<int, 'guessed'|'new'> */
    private function alarmingLogins(int $hours): array
    {
        $guessed = Alerts::guessedLogin($this->config);
        $rows = $this->db->all(
            "SELECT e.id, $guessed AS guessed FROM {p}security_events e JOIN {p}devices d ON d.id = e.device_id
             WHERE e.event_type = 'ssh.login_success' AND e.observed_at > DATE_SUB(NOW(), INTERVAL ? HOUR) AND ($guessed OR " . Alerts::NEW_ADDRESS . ')',
            [$hours],
        );
        return array_map(static fn(mixed $g): string => (int)$g === 1 ? 'guessed' : 'new', array_column($rows, 'guessed', 'id'));
    }

    /** @return array<string,int> */
    private function familiarSources(): array
    {
        $out = [];
        foreach ($this->db->all("SELECT actor, src_ip, UNIX_TIMESTAMP(MIN(observed_at)) AS first FROM {p}security_events WHERE event_type = 'ssh.login_success' AND src_ip IS NOT NULL GROUP BY actor, src_ip") as $row) {
            $out[$row['actor'] . '|' . $row['src_ip']] = (int)$row['first'];
        }
        return $out;
    }

    /** @return array{0: string, 1: list<mixed>, 2: int} */
    private function filters(array $query): array
    {
        $where = [];
        $params = [];
        $device = trim((string)($query['device'] ?? ''));
        if ($device !== '') {
            if ($this->db->one('SELECT id FROM {p}devices WHERE device_key = ?', [$device]) === null) {
                throw new HttpError(404, 'not_found', 'No such device.');
            }
            $where[] = 'd.device_key = ?';
            $params[] = $device;
        }
        $kind = trim((string)($query['kind'] ?? ''));
        if ($kind !== '') {
            if (!isset(self::KINDS[$kind])) {
                throw new HttpError(422, 'validation_failed', '"kind" must be one of: ' . implode(', ', array_keys(self::KINDS)) . '.');
            }
            $types = self::KINDS[$kind]['types'] ?: array_merge(...array_column(self::KINDS, 'types'));
            $likes = implode(' OR ', array_fill(0, count($types), 'e.event_type LIKE ?'));
            $where[] = $kind === 'other' ? "NOT ($likes)" : "($likes)";
            array_push($params, ...$types);
        }
        $src = trim((string)($query['src'] ?? ''));
        if ($src !== '') {
            if (filter_var($src, FILTER_VALIDATE_IP) === false) {
                throw new HttpError(422, 'validation_failed', '"src" must be an IP address.');
            }
            $where[] = 'e.src_ip = ?';
            $params[] = $src;
        }
        $q = mb_substr(trim((string)($query['q'] ?? '')), 0, 100);
        if ($q !== '') {
            $like = '%' . addcslashes($q, '\\%_') . '%';
            $where[] = '(e.payload LIKE ? OR e.event_type LIKE ? OR d.name LIKE ?)';
            array_push($params, $like, $like, $like);
        }
        $hours = (int)($query['hours'] ?? 168);
        if ($hours < 1 || $hours > self::MAX_HOURS) {
            throw new HttpError(422, 'validation_failed', '"hours" must be between 1 and ' . self::MAX_HOURS . '.');
        }
        $where[] = 'e.observed_at > DATE_SUB(NOW(), INTERVAL ? HOUR)';
        $params[] = $hours;
        return [implode(' AND ', $where), $params, $hours];
    }
}
