<?php
declare(strict_types=1);

namespace Spire;

/**
 * Decides what deserves your attention. Two kinds of alert:
 *
 *  - State (a silent device, a failed service, a full disk) opens when the state is
 *    bad and closes by itself when it is good again.
 *  - Security (an unknown login, a refused sudo, a new port) opens on evidence and
 *    closes only when a person acknowledges it. More of the same activity never
 *    closes it: an intruder's second login must not clear the first.
 *
 * Every device's heartbeat triggers an evaluation, at most once a minute (Api::handle).
 */
final class Alerts
{
    /** Three missed one-minute heartbeats. */
    public const STALE_AFTER = 180;
    public const FAILURES_BEFORE_ALERT = 2;
    public const RECOVERY_SUCCESSES = 2;
    private const CHECK_WINDOW = 15;
    /** An alert whose mail never landed gets five attempts, further and further apart. */
    private const MAX_ATTEMPTS = 5;
    /** Evidence older than this was looked at by an earlier evaluation. */
    private const EVIDENCE_WINDOW = 86_400;

    /**
     * What each rule is called, what to do about it, and whether a person has to close it.
     * @var array<string, array{title: string, advice: string, security: bool}>
     */
    public const RULES = [
        'device_unreachable' => ['title' => 'Device is silent', 'advice' => 'Check its power and network. If it is up, run "spire-agent status" on it.', 'security' => false],
        'service_down' => ['title' => 'Service is down', 'advice' => 'Look at "systemctl status" and "journalctl -u" for this unit.', 'security' => false],
        'disk_space' => ['title' => 'Disk is nearly full', 'advice' => 'Find the big ones with "du -xh / | sort -h | tail -30".', 'security' => false],
        'cpu_high' => ['title' => 'Processor is busy', 'advice' => 'See what is running with "top".', 'security' => false],
        'temperature_high' => ['title' => 'Running hot', 'advice' => 'Check the airflow and the fan.', 'security' => false],
        'evidence_gap' => ['title' => 'Part of the access log is missing', 'advice' => 'Usually a long outage. The device still has the full log: "journalctl --since".', 'security' => true],
        'ssh_brute_force' => ['title' => 'Someone is guessing passwords', 'advice' => 'Key-only ssh makes this harmless. If this device should not be reachable from there, close the port.', 'security' => false],
        'unknown_ssh_login' => ['title' => 'Login from a new address', 'advice' => 'Was that you? If not, take the device off the network and replace its keys.', 'security' => true],
        'login_after_failures' => ['title' => 'Login after many failed attempts', 'advice' => 'This is what a guessed password looks like. If it was not you, take the device off the network now.', 'security' => true],
        'new_sudo_user' => ['title' => 'Someone used sudo for the first time', 'advice' => 'Should this account have admin rights? If not, remove it from the sudo group.', 'security' => true],
        'sudo_denied' => ['title' => 'Refused admin rights', 'advice' => 'An account without the right to do so tried to become root. Ask its owner, or lock it.', 'security' => true],
        'account_change' => ['title' => 'Accounts or admin groups changed', 'advice' => 'Did you set this up? If not, treat the device as compromised.', 'security' => true],
        'forged_log' => ['title' => 'Someone forged a log entry', 'advice' => 'A program pretended to be ssh or sudo. There is rarely an innocent reason for that.', 'security' => true],
        'unexpected_listener' => ['title' => 'New open port', 'advice' => 'Did you install something? If not, find the program with "sudo ss -tulpn".', 'security' => true],
    ];

    private int $openedCount = 0;
    private int $resolvedCount = 0;

    public function __construct(private readonly Db $db, private readonly Mailer $mailer, private readonly Config $config) {}

    /** @return array{opened:int,resolved:int} */
    public function evaluate(?int $now = null): array
    {
        $now ??= time();
        $this->openedCount = 0;
        $this->resolvedCount = 0;
        $rules = [
            'device_unreachable' => $this->deviceUnreachable(...),
            'service_down' => $this->serviceDown(...),
            'disk_space' => $this->diskSpace(...),
            'cpu_high' => $this->cpuHigh(...),
            'temperature_high' => $this->temperatureHigh(...),
            'ssh_brute_force' => $this->sshBruteForce(...),
            'unknown_ssh_login' => $this->unknownLogin(...),
            'login_after_failures' => $this->loginAfterFailures(...),
            'new_sudo_user' => $this->newSudoUser(...),
            'sudo_denied' => $this->sudoDenied(...),
            'account_change' => $this->accountChange(...),
            'forged_log' => $this->forgedLog(...),
            'unexpected_listener' => $this->unexpectedListener(...),
            'evidence_gap' => $this->evidenceGap(...),
        ];
        $enabled = array_column($this->db->all('SELECT id, name FROM {p}alert_rules WHERE enabled = 1'), 'id', 'name');
        foreach ($rules as $name => $rule) {
            if (!isset($enabled[$name])) {
                continue;
            }
            // One broken rule must not silence the others.
            try {
                $rule((int)$enabled[$name], $now);
            } catch (\Throwable $e) {
                error_log("alert rule $name: $e");
            }
        }
        try {
            $this->retryUndelivered($now);
        } catch (\Throwable $e) {
            error_log((string)$e);
        }
        return ['opened' => $this->openedCount, 'resolved' => $this->resolvedCount];
    }

    /**
     * "I know about this." Closes a security alert for good and remembers the answer:
     * the same address, user or port is familiar from now on.
     */
    public function acknowledge(int $alertId, ?int $now = null): bool
    {
        $now ??= time();
        $alert = $this->db->one(
            "SELECT a.device_id, a.service_name, r.name AS rule FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id
             WHERE a.id = ? AND a.status = 'open'",
            [$alertId],
        );
        if ($alert === null) {
            return false;
        }
        if (!(self::RULES[$alert['rule']]['security'] ?? false)) {
            throw new HttpError(409, 'not_acknowledgeable', 'This alert closes by itself once the problem is gone.');
        }
        return $this->db->transaction(function () use ($alertId, $alert, $now): bool {
            if ($alert['rule'] === 'unexpected_listener') {
                $this->db->run(
                    'UPDATE {p}listeners SET approved_at = FROM_UNIXTIME(?)
                     WHERE device_id = ? AND approved_at IS NULL AND ' . self::LISTENER_KEY . ' = ?',
                    [$now, (int)$alert['device_id'], $alert['service_name']],
                );
            }
            return $this->db->run(
                "UPDATE {p}alerts SET status = 'resolved', resolved_at = FROM_UNIXTIME(?), acknowledged_at = FROM_UNIXTIME(?)
                 WHERE id = ? AND status = 'open'",
                [$now, $now, $alertId],
            ) === 1;
        });
    }

    // ---- state ------------------------------------------------------------------------

    private function deviceUnreachable(int $ruleId, int $now): void
    {
        $stale = $this->db->all(
            'SELECT id, last_seen_at FROM {p}devices WHERE enabled = 1 AND last_seen_at < FROM_UNIXTIME(?)',
            [$now - self::STALE_AFTER],
        );
        foreach ($stale as $device) {
            $this->open($ruleId, (int)$device['id'], '', 'no heartbeat since ' . $device['last_seen_at'] . ' UTC', $now);
        }
        // One lucky packet is not a recovery: wait for two.
        foreach ($this->openAlerts($ruleId) as $alert) {
            $fresh = (int)$this->db->one(
                'SELECT COUNT(*) n FROM {p}heartbeats WHERE device_id = ? AND received_at > ?',
                [(int)$alert['device_id'], $alert['opened_at']],
            )['n'];
            if ($fresh >= self::RECOVERY_SUCCESSES) {
                $this->resolve((int)$alert['id'], $now);
            }
        }
    }

    private function serviceDown(int $ruleId, int $now): void
    {
        // Newest first; the leading run of failures is what counts.
        $rows = $this->db->all(
            'SELECT device_id, service_name, status FROM {p}service_checks
             WHERE received_at > FROM_UNIXTIME(?) ORDER BY id DESC',
            [$now - 1800],
        );
        $tails = [];
        foreach ($rows as $row) {
            $tail = &$tails[(int)$row['device_id']][(string)$row['service_name']];
            if (count($tail ?? []) < self::CHECK_WINDOW) {
                $tail[] = $row['status'];
            }
            unset($tail);
        }
        foreach ($tails as $deviceId => $services) {
            foreach ($services as $service => $statuses) {
                $firstOk = array_search('ok', $statuses, true);
                $failures = $firstOk === false ? count($statuses) : $firstOk;
                if ($failures >= self::FAILURES_BEFORE_ALERT) {
                    $this->open($ruleId, $deviceId, (string)$service, "$service is not running", $now);
                }
            }
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            $tail = $tails[(int)$alert['device_id']][(string)$alert['service_name']] ?? null;
            if ($tail !== null && array_slice($tail, 0, self::RECOVERY_SUCCESSES) === array_fill(0, self::RECOVERY_SUCCESSES, 'ok')) {
                $this->resolve((int)$alert['id'], $now);
            } elseif ($tail === null && isset($tails[(int)$alert['device_id']])) {
                // The device still reports, but not this service: it is no longer watched.
                $this->resolve((int)$alert['id'], $now, false);
            }
        }
    }

    private function diskSpace(int $ruleId, int $now): void
    {
        $warn = (int)$this->config->get('alerts.disk_free_warning_percent', 15);
        foreach ($this->latestMetric('disk.free_percent', $now) as $deviceId => $free) {
            $this->state($ruleId, $deviceId, $free < $warn, sprintf('%.1f%% free, the limit is %d%%', $free, $warn), $now);
        }
    }

    /** The mean over the whole window: a short spike is what a processor is for. */
    private function cpuHigh(int $ruleId, int $now): void
    {
        $limit = (int)$this->config->get('alerts.cpu_percent', 90);
        $seconds = (int)$this->config->get('alerts.cpu_duration_seconds', 300);
        $rows = $this->db->all(
            "SELECT device_id, AVG(value) AS mean FROM {p}metric_samples
             WHERE metric_name = 'cpu.util_percent' AND observed_at > FROM_UNIXTIME(?) GROUP BY device_id",
            [$now - $seconds],
        );
        foreach ($rows as $row) {
            $this->state($ruleId, (int)$row['device_id'], $row['mean'] > $limit, sprintf('%.0f%% busy for %d minutes', $row['mean'], intdiv($seconds, 60)), $now);
        }
    }

    private function temperatureHigh(int $ruleId, int $now): void
    {
        $default = (int)$this->config->get('alerts.temperature_celsius', 70);
        $keys = array_column($this->db->all('SELECT id, device_key FROM {p}devices'), 'device_key', 'id');
        foreach ($this->latestMetric('hw.temp_celsius', $now) as $deviceId => $temp) {
            $limit = (int)$this->config->get('alerts.temperature.devices.' . ($keys[$deviceId] ?? ''), $default);
            $this->state($ruleId, $deviceId, $temp > $limit, sprintf('%.1f°C, the limit is %d°C', $temp, $limit), $now);
        }
    }

    /** Over when the source has been quiet for a whole window. */
    private function sshBruteForce(int $ruleId, int $now): void
    {
        $failures = (int)$this->config->get('alerts.ssh_brute_force_failures', 5);
        $window = (int)$this->config->get('alerts.ssh_brute_force_window_seconds', 600);
        $rows = $this->db->all(
            "SELECT device_id, src_ip, COUNT(*) AS n FROM {p}security_events
             WHERE event_type = 'ssh.login_failed' AND observed_at > FROM_UNIXTIME(?) AND src_ip IS NOT NULL
             GROUP BY device_id, src_ip",
            [$now - $window],
        );
        $active = [];
        foreach ($rows as $row) {
            $active[$row['device_id'] . '|' . $row['src_ip']] = true;
            if ((int)$row['n'] >= $failures && self::isAddress($row['src_ip'])) {
                $this->open($ruleId, (int)$row['device_id'], (string)$row['src_ip'], $row['n'] . ' failed logins from ' . $row['src_ip'] . ' in ' . intdiv($window, 60) . ' minutes', $now);
            }
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            if (!isset($active[$alert['device_id'] . '|' . $alert['service_name']])) {
                $this->resolve((int)$alert['id'], $now, false);
            }
        }
    }

    // ---- security -----------------------------------------------------------------------

    /** SQL on e: a login right after many failures from the same address. Shared with Activity. */
    public static function guessedLogin(Config $config): string
    {
        return "(e.event_type = 'ssh.login_success' AND (
                 SELECT COUNT(*) FROM {p}security_events f
                 WHERE f.device_id = e.device_id AND f.event_type = 'ssh.login_failed' AND f.src_ip = e.src_ip
                   AND f.observed_at BETWEEN DATE_SUB(e.observed_at, INTERVAL 1 HOUR) AND e.observed_at) >= " . (int)$config->get('alerts.ssh_brute_force_failures', 5) . ')';
    }

    /**
     * SQL on e and d: the first login from this address. Only earlier *successes* make an address
     * familiar, and root counts on its own: a known laptop is still news when it logs in as root.
     */
    public const NEW_ADDRESS = "(e.event_type = 'ssh.login_success' AND " . self::NOT_BASELINE . "
             AND NOT EXISTS (
                 SELECT 1 FROM {p}security_events p
                 WHERE p.device_id = e.device_id AND p.event_type = 'ssh.login_success' AND p.src_ip = e.src_ip
                   AND (e.actor <> 'root' OR p.actor = 'root')
                   AND (p.observed_at < e.observed_at OR (p.observed_at = e.observed_at AND p.id < e.id))))";

    private function unknownLogin(int $ruleId, int $now): void
    {
        // A guessed login has its own, louder alert. One break-in, one thing to do.
        $this->evidence(
            $ruleId,
            $now,
            self::NEW_ADDRESS . ' AND NOT ' . self::guessedLogin($this->config),
            "IF(e.actor = 'root', CONCAT('root@', e.src_ip), e.src_ip)",
            static fn(array $e): ?string => self::isAddress($e['src_ip'])
                ? "{$e['actor']} logged in from {$e['src_ip']}, never seen on this device before" : null,
        );
    }

    private function loginAfterFailures(int $ruleId, int $now): void
    {
        $failures = (int)$this->config->get('alerts.ssh_brute_force_failures', 5);
        $this->evidence(
            $ruleId,
            $now,
            self::guessedLogin($this->config),
            'e.src_ip',
            static fn(array $e): ?string => self::isAddress($e['src_ip'])
                ? "{$e['actor']} got in from {$e['src_ip']} after at least $failures failed attempts" : null,
        );
    }

    private function newSudoUser(int $ruleId, int $now): void
    {
        $this->evidence(
            $ruleId,
            $now,
            "e.event_type = 'sudo.command' AND e.actor <> 'root' AND " . self::NOT_BASELINE . "
             AND NOT EXISTS (
                 SELECT 1 FROM {p}security_events p
                 WHERE p.device_id = e.device_id AND p.event_type = 'sudo.command' AND p.actor = e.actor
                   AND (p.observed_at < e.observed_at OR (p.observed_at = e.observed_at AND p.id < e.id)))",
            'e.actor',
            static fn(array $e): string => "{$e['actor']} ran " . self::command($e),
        );
    }

    /** Not in sudoers, or three wrong passwords in a row. One typo is just a typo. */
    private function sudoDenied(int $ruleId, int $now): void
    {
        $this->evidence(
            $ruleId,
            $now,
            "((e.event_type = 'sudo.denied' AND e.severity = 'critical')
              OR (e.event_type = 'sudo.login_failed' AND JSON_VALUE(e.payload, '\$.attempts') >= 3))",
            'e.actor',
            static fn(array $e): string => "{$e['actor']} tried to run " . self::command($e)
                . ($e['event_type'] === 'sudo.denied' ? ' (not allowed to use sudo)' : ' (three wrong passwords)'),
        );
    }

    private function accountChange(int $ruleId, int $now): void
    {
        $this->evidence(
            $ruleId,
            $now,
            "((e.event_type = 'account.created' AND e.severity IN ('warning', 'critical'))
              OR (e.event_type = 'account.group_added' AND e.severity = 'critical'))",
            'e.actor',
            static fn(array $e): string => $e['event_type'] === 'account.created'
                ? "new account {$e['actor']}" . (self::text($e['payload']['uid'] ?? null) === '0' ? ' with full root rights (UID 0)' : '')
                : "{$e['actor']} joined the group " . self::text($e['payload']['group'] ?? null, '?'),
        );
    }

    private function forgedLog(int $ruleId, int $now): void
    {
        $this->evidence($ruleId, $now, "e.event_type = 'log.spoofed'", 'e.actor',
            static fn(array $e): string => "{$e['actor']} wrote a line that pretends to be " . self::text($e['payload']['claims'] ?? null, 'a system service'));
    }

    private function evidenceGap(int $ruleId, int $now): void
    {
        $this->evidence($ruleId, $now, "e.event_type = 'agent.gap'", "''",
            static fn(array $e): string => 'lost ' . self::text($e['payload']['batches'] ?? null, 'some') . ' batches: ' . self::text($e['payload']['reason'] ?? null, 'unknown reason'));
    }

    /** The alert key of a listener, "tcp/8080 nginx". */
    private const LISTENER_KEY = "LEFT(CONCAT(proto, '/', port, ' ', process), 60)";

    private function unexpectedListener(int $ruleId, int $now): void
    {
        $rows = $this->db->all('SELECT device_id, proto, port, process, ' . self::LISTENER_KEY . ' AS subject FROM {p}listeners WHERE approved_at IS NULL');
        foreach ($rows as $row) {
            $this->open($ruleId, (int)$row['device_id'], (string)$row['subject'], "{$row['process']} now answers on {$row['proto']} port {$row['port']}", $now);
        }
    }

    // ---- the machinery --------------------------------------------------------------------

    /** What happens in a device's first hour is you setting it up, and becomes its normal state. */
    private const NOT_BASELINE = '(d.first_seen_at IS NULL OR e.observed_at > DATE_ADD(d.first_seen_at, INTERVAL 1 HOUR))';

    /**
     * Opens one alert per device and subject for recent events that match, unless one is
     * open already or a person has closed one since the event arrived.
     * @param string $where trusted SQL on e (event) and d (device); never contains input
     * @param string $subject trusted SQL for who or what the alert is about
     * @param callable(array<string,mixed>): ?string $describe null skips the event
     */
    private function evidence(int $ruleId, int $now, string $where, string $subject, callable $describe): void
    {
        $rows = $this->db->all(
            "SELECT e.device_id, e.event_type, COALESCE(e.actor, '?') AS actor, e.src_ip, e.payload, LEFT(COALESCE($subject, ''), 60) AS subject
             FROM {p}security_events e
             JOIN {p}devices d ON d.id = e.device_id AND d.enabled = 1
             WHERE e.received_at > FROM_UNIXTIME(?) AND $where
               AND NOT EXISTS (
                   SELECT 1 FROM {p}alerts a
                   WHERE a.rule_id = ? AND a.device_id = e.device_id AND a.service_name = LEFT(COALESCE($subject, ''), 60)
                     AND (a.status = 'open' OR a.resolved_at >= e.received_at))
             ORDER BY e.id LIMIT 200",
            [$now - self::EVIDENCE_WINDOW, $ruleId],
        );
        foreach ($rows as $row) {
            $decoded = is_string($row['payload']) ? json_decode($row['payload'], true) : null;
            $row['payload'] = is_array($decoded) ? $decoded : [];
            $detail = $describe($row);
            if ($detail !== null) {
                $this->open($ruleId, (int)$row['device_id'], (string)$row['subject'], $detail, $now);
            }
        }
    }

    /** Payload values are whatever the device sent: only scalars become text. */
    private static function text(mixed $v, string $fallback = ''): string
    {
        return is_scalar($v) && (string)$v !== '' ? (string)$v : $fallback;
    }

    private static function command(array $event): string
    {
        return '"' . mb_strimwidth(self::text($event['payload']['command'] ?? null, 'a command'), 0, 120, '…') . '"';
    }

    /** Payload text never becomes an alert subject unless it really is an address. */
    private static function isAddress(mixed $v): bool
    {
        return filter_var($v, FILTER_VALIDATE_IP) !== false;
    }

    private function state(int $ruleId, int $deviceId, bool $bad, string $detail, int $now): void
    {
        if ($bad) {
            $this->open($ruleId, $deviceId, '', $detail, $now);
            return;
        }
        foreach ($this->openAlerts($ruleId) as $alert) {
            if ((int)$alert['device_id'] === $deviceId) {
                $this->resolve((int)$alert['id'], $now);
            }
        }
    }

    /** The newest sample per device of the last hour. No sample means no opinion. @return array<int,float> */
    private function latestMetric(string $name, int $now): array
    {
        $rows = $this->db->all(
            'SELECT device_id, value FROM {p}metric_samples WHERE metric_name = ? AND observed_at > FROM_UNIXTIME(?) ORDER BY observed_at, id',
            [$name, $now - 3600],
        );
        return array_map('floatval', array_column($rows, 'value', 'device_id'));
    }

    /** @return list<array<string,mixed>> */
    private function openAlerts(int $ruleId): array
    {
        return $this->db->all("SELECT id, device_id, service_name, opened_at FROM {p}alerts WHERE rule_id = ? AND status = 'open'", [$ruleId]);
    }

    /** Opens an alert and mails it once. Already open: nothing happens (unique key uq_alert_open). */
    private function open(int $ruleId, int $deviceId, string $subject, string $detail, int $now): void
    {
        $inserted = $this->db->run(
            "INSERT IGNORE INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, FROM_UNIXTIME(?))",
            [$ruleId, $deviceId, mb_substr($subject, 0, 60), mb_substr($detail, 0, 240), $now],
        );
        if ($inserted === 1) {
            $this->openedCount++;
            $this->notify($this->db->lastId(), false, $now);
        }
    }

    private function resolve(int $alertId, int $now, bool $notify = true): void
    {
        $changed = $this->db->run(
            "UPDATE {p}alerts SET status = 'resolved', resolved_at = FROM_UNIXTIME(?) WHERE id = ? AND status = 'open'",
            [$now, $alertId],
        );
        if ($changed === 1) {
            $this->resolvedCount++;
            if ($notify) {
                $this->notify($alertId, true, $now);
            }
        }
    }

    /** Sends the mail and records the attempt, whatever came of it. */
    private function notify(int $alertId, bool $recovery, int $now): void
    {
        $alert = $this->db->one(
            'SELECT a.device_id, a.service_name, a.detail, a.opened_at, r.id AS rule_id, r.name AS rule, r.severity, r.notify, r.cooldown_seconds,
                d.name AS device_name, d.device_key
             FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id LEFT JOIN {p}devices d ON d.id = a.device_id WHERE a.id = ?',
            [$alertId],
        );
        if ($alert === null || $alert['notify'] !== 'now') {
            return; // the daily digest has it
        }
        $muted = !$recovery && (int)$alert['cooldown_seconds'] > 0 && $this->db->one(
            'SELECT 1 FROM {p}alert_deliveries x JOIN {p}alerts b ON b.id = x.alert_id
             WHERE b.rule_id = ? AND b.device_id = ? AND x.sent = 1 AND x.attempted_at > FROM_UNIXTIME(?) LIMIT 1',
            [(int)$alert['rule_id'], (int)$alert['device_id'], $now - (int)$alert['cooldown_seconds']],
        ) !== null;
        $sent = !$muted && $this->mailer->send(...$this->compose($alert, $recovery));
        $this->db->run(
            "INSERT INTO {p}alert_deliveries (alert_id, channel, sent, result, attempted_at) VALUES (?, 'email', ?, ?, FROM_UNIXTIME(?))",
            [$alertId, $sent ? 1 : 0, $muted ? 'muted' : ($sent ? 'sent' : ($this->mailer->canSend() ? 'failed' : 'not_configured')), $now],
        );
    }

    /** Waits 5, 10, 20, 40 minutes between attempts. A lost recovery mail is not retried. */
    private function retryUndelivered(int $now): void
    {
        if (!$this->mailer->canSend()) {
            return;
        }
        $rows = $this->db->all(
            "SELECT a.id, COUNT(d.id) AS attempts, UNIX_TIMESTAMP(MAX(d.attempted_at)) AS last_attempt
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id AND r.notify = 'now'
             LEFT JOIN {p}alert_deliveries d ON d.alert_id = a.id
             WHERE a.status = 'open'
             GROUP BY a.id
             HAVING COALESCE(SUM(d.sent = 1 OR d.result = 'muted'), 0) = 0 AND attempts < " . self::MAX_ATTEMPTS,
        );
        foreach ($rows as $row) {
            $attempts = (int)$row['attempts'];
            if ($attempts === 0 || (int)$row['last_attempt'] <= $now - 300 * 2 ** ($attempts - 1)) {
                $this->notify((int)$row['id'], false, $now);
            }
        }
    }

    /**
     * Device names and log text end up in a mail header, so control characters go first.
     * @return array{0: string, 1: string, 2: string} subject, text, html
     */
    private function compose(array $alert, bool $recovery): array
    {
        $flat = static fn(mixed $s): string => trim(preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string)$s) ?? '');
        $rule = self::RULES[$alert['rule']] ?? ['title' => $flat($alert['rule']), 'advice' => '', 'security' => false];
        $device = $flat($alert['device_name']) ?: 'device';
        $about = $flat($alert['service_name']);
        $url = rtrim((string)$this->config->get('app.base_url', ''), '/') . '/device.php?d=' . urlencode((string)$alert['device_key']);

        $subject = mb_substr('[Spire] ' . ($recovery ? 'Recovered: ' : '') . "$device: {$rule['title']}" . ($about !== '' ? " ($about)" : ''), 0, 120);
        $lines = $recovery
            ? ["Good news: this is over.", '', "{$rule['title']} on $device" . ($about !== '' ? " ($about)" : ''), 'It started at ' . $alert['opened_at'] . ' UTC.']
            : [
                "{$rule['title']} on $device",
                '',
                $flat($alert['detail']),
                '',
                'What to do: ' . $rule['advice'],
                ...($rule['security'] ? ['If you know about this, acknowledge it in the portal. It stays open until then.'] : []),
            ];
        $text = implode("\n", [...$lines, '', $url]);
        $esc = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        return [$subject, $text, '<p>' . nl2br($esc(implode("\n", $lines))) . '</p><p><a href="' . $esc($url) . '">Open in Spire</a></p>'];
    }
}
