<?php
declare(strict_types=1);

namespace Spire;

/**
 * Device ingestion: everything a device may tell us. Every payload is validated strictly,
 * writes are idempotent (event IDs, scan IDs, (device, observed_at) keys), and each device is
 * rate-limited. Nothing here runs anything on the device — reporting only, never remote execution.
 */
final class Ingestion
{
    public const SCHEMA_VERSION = 1;
    /** Seconds into the future tolerated before a timestamp is refused (broken clock or replay). */
    public const MAX_FUTURE_SKEW = 120;
    /** Request bytes one device may send per UTC day; a flood hits this long before storage does. */
    public const MAX_BYTES_PER_DAY = 16_777_216;
    private const MAX_METRICS = 500;
    private const MAX_EVENTS = 250;
    private const MAX_CHECKS = 50;
    private const MAX_PACKAGES = 2000;
    private const MAX_CONTAINERS = 200;
    private const MAX_RUNTIMES = 50;
    private const MAX_LISTENERS = 200;
    /** Unapproved rows only matter until someone looks; a churning service must not grow them forever. */
    private const MAX_UNAPPROVED_LISTENERS = 500;
    private const MAX_SCHEDULES = 200;
    private const SCHEDULE_KINDS = ['cron', 'anacron', 'timer', 'at', 'pm2'];
    /** Linux hands out ports from here on by itself (net.ipv4.ip_local_port_range). */
    private const EPHEMERAL_PORT = 32768;
    /** Real machines ship thousands of findings: one Pi reported 11,566 on 2026-12-22. */
    private const MAX_FINDINGS = 20000;
    private const MAX_PAYLOAD_BYTES = 16_384;
    private const MAX_LATENCY_MS = 600_000;
    private const ERROR_CATEGORIES = ['connection', 'timeout', 'http', 'auth', 'resource', 'other'];
    private const SEVERITIES = ['info', 'notice', 'warning', 'error', 'critical'];
    /** Trivy's four grades plus UNKNOWN — findings its DB cannot classify (869 of them on that same Pi).
     *  Shown as-is; inventing a grade would be worse. */
    private const TRIVY_SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'];

    public function __construct(
        private readonly Db $db,
        private readonly Devices $devices,
        private readonly int $perMinute = 120,
        private readonly int $perHour = 2000,
        private readonly int $perDay = self::MAX_BYTES_PER_DAY,
    ) {}

    public function heartbeat(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $host = $body['host'] ?? null;
        if ($host !== null && !is_array($host)) {
            throw new HttpError(422, 'validation_failed', '"host" must be an object.');
        }
        $host = is_array($host) ? $host : [];
        $identity = [
            'hostname' => $this->string($host['hostname'] ?? null, 120, 'host.hostname'),
            'os' => $this->string($host['os'] ?? null, 40, 'host.os'),
            'os_version' => $this->string($host['os_version'] ?? null, 40, 'host.os_version'),
            'kernel' => $this->string($host['kernel'] ?? null, 40, 'host.kernel'),
            'architecture' => $this->string($host['architecture'] ?? null, 20, 'host.architecture'),
            'model' => $this->string($host['model'] ?? null, 80, 'host.model'),
            'boot_id' => $this->string($body['boot_id'] ?? null, 64, 'boot_id'),
            'agent_version' => $this->string($body['agent_version'] ?? null, 20, 'agent_version'),
        ];
        // Service checks riding along in the heartbeat are recorded like the dedicated endpoint.
        $services = $body['services'] ?? null;
        if ($services !== null && (!is_array($services) || count($services) > self::MAX_CHECKS)) {
            throw new HttpError(422, 'validation_failed', '"services" must be a list of at most ' . self::MAX_CHECKS . ' checks.');
        }
        $uptime = $host['uptime_seconds'] ?? null;
        if ($uptime !== null && (!is_int($uptime) || $uptime < 0 || $uptime > 3_000_000_000)) {
            throw new HttpError(422, 'validation_failed', '"host.uptime_seconds" must be a non-negative integer.');
        }
        $inserted = $this->db->transaction(function () use ($deviceId, $observedAt, $identity, $services, $uptime): int {
            $inserted = $this->db->run(
                'INSERT IGNORE INTO {p}heartbeats (device_id, observed_at, received_at, agent_version, boot_id) VALUES (?, ?, NOW(), ?, ?)',
                [$deviceId, $observedAt, $identity['agent_version'], $identity['boot_id']],
            );
            $this->devices->touch($deviceId, $identity);
            if ($uptime !== null) {
                $this->db->run('UPDATE {p}devices SET booted_at = DATE_SUB(?, INTERVAL ? SECOND) WHERE id = ?', [$observedAt, $uptime, $deviceId]);
            }
            foreach ($services ?? [] as $check) {
                if (!is_array($check)) {
                    throw new HttpError(422, 'validation_failed', 'Every embedded service check must be an object.');
                }
                $this->recordCheck($deviceId, $this->name($check['name'] ?? null, 60, 'services.name'), $this->checkStatus($check['status'] ?? null), $this->latency($check['latency_ms'] ?? null), $this->category($check['error_category'] ?? null), $observedAt);
            }
            return $inserted;
        });
        return new Response(200, ['status' => 'accepted', 'duplicates' => $inserted === 0 ? 1 : 0]);
    }

    public function metrics(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['metrics'] ?? null;
        if (!is_array($list) || $list === [] || count($list) > self::MAX_METRICS) {
            throw new HttpError(422, 'validation_failed', '"metrics" must be a non-empty list of at most ' . self::MAX_METRICS . ' samples.');
        }
        $inserted = $this->db->transaction(function () use ($list, $deviceId, $observedAt): int {
            $inserted = 0;
            foreach ($list as $sample) {
                if (!is_array($sample)) {
                    throw new HttpError(422, 'validation_failed', 'Every metric sample must be an object.');
                }
                $name = $sample['name'] ?? null;
                if (!is_string($name) || !preg_match('/^[a-z0-9_.:-]{1,64}$/', $name)) {
                    throw new HttpError(422, 'validation_failed', '"name" must match [a-z0-9_.:-], 1-64 characters.');
                }
                $value = $sample['value'] ?? null;
                if ((!is_int($value) && !is_float($value)) || !is_finite((float)$value)) {
                    throw new HttpError(422, 'validation_failed', '"value" must be a finite number.');
                }
                $inserted += $this->db->run(
                    'INSERT IGNORE INTO {p}metric_samples (device_id, metric_name, value, observed_at) VALUES (?, ?, ?, ?)',
                    [$deviceId, $name, $value, $observedAt],
                );
            }
            return $inserted;
        });
        return new Response(200, ['status' => 'accepted', 'accepted' => $inserted, 'duplicates' => count($list) - $inserted]);
    }

    public function inventory(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        [$packages, $containers, $runtimes] = $this->db->transaction(function () use ($body, $deviceId, $observedAt): array {
            $packages = $body['packages'] ?? [];
            if (!is_array($packages) || count($packages) > self::MAX_PACKAGES) {
                throw new HttpError(422, 'validation_failed', '"packages" must be a list of at most ' . self::MAX_PACKAGES . ' entries.');
            }
            foreach ($packages as $package) {
                if (!is_array($package)) {
                    throw new HttpError(422, 'validation_failed', 'Every package must be an object.');
                }
                $name = $package['name'] ?? null;
                if (!is_string($name) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$/', $name)) {
                    throw new HttpError(422, 'validation_failed', '"name" must be 1-80 characters of [A-Za-z0-9._+-].');
                }
                $version = $this->string($package['version'] ?? null, 40, 'packages.version');
                $arch = $this->string($package['architecture'] ?? null, 20, 'packages.architecture');
                $source = $this->string($package['source'] ?? 'dpkg', 30, 'packages.source');
                $this->db->run(
                    'INSERT INTO {p}software_inventory (device_id, package_name, version, architecture, source, collected_at)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE version = ?, architecture = ?, source = ?, collected_at = ?',
                    [$deviceId, $name, $version, $arch, $source, $observedAt, $version, $arch, $source, $observedAt],
                );
            }

            $containers = $body['containers'] ?? [];
            if (!is_array($containers) || count($containers) > self::MAX_CONTAINERS) {
                throw new HttpError(422, 'validation_failed', '"containers" must be a list of at most ' . self::MAX_CONTAINERS . ' entries.');
            }
            foreach ($containers as $container) {
                if (!is_array($container)) {
                    throw new HttpError(422, 'validation_failed', 'Every container must be an object.');
                }
                $id = $this->string($container['id'] ?? null, 64, 'containers.id');
                if ($id === '') {
                    throw new HttpError(422, 'validation_failed', '"containers.id" is required.');
                }
                $state = $container['state'] ?? null;
                if (!in_array($state, ['created', 'running', 'paused', 'restarting', 'exited', 'dead'], true)) {
                    throw new HttpError(422, 'validation_failed', '"state" must be created, running, paused, restarting, exited or dead.');
                }
                $health = $container['health'] ?? null;
                if ($health !== null && !in_array($health, ['starting', 'healthy', 'unhealthy'], true)) {
                    throw new HttpError(422, 'validation_failed', '"health" must be starting, healthy or unhealthy.');
                }
                $restarts = $container['restart_count'] ?? 0;
                if (!is_int($restarts) || $restarts < 0 || $restarts > 1_000_000) {
                    throw new HttpError(422, 'validation_failed', '"restart_count" must be an integer between 0 and 1000000.');
                }
                $name = $this->string($container['name'] ?? null, 120, 'containers.name');
                $image = $this->string($container['image'] ?? null, 160, 'containers.image');
                $tag = $this->string($container['tag'] ?? null, 80, 'containers.tag');
                $digest = $this->string($container['digest'] ?? null, 80, 'containers.digest');
                // A floating tag never identifies the running image; the digest is what counts.
                $this->db->run(
                    'INSERT INTO {p}container_inventory (device_id, container_id, name, image, tag, digest, state, health, restart_count, observed_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE name = ?, image = ?, tag = ?, digest = ?, state = ?, health = ?, restart_count = ?, observed_at = ?',
                    [$deviceId, $id, $name, $image, $tag, $digest, $state, $health, $restarts, $observedAt,
                     $name, $image, $tag, $digest, $state, $health, $restarts, $observedAt],
                );
            }

            // The list is complete, so a container that is not in it is gone.
            if (isset($body['containers'])) {
                $this->db->run('DELETE FROM {p}container_inventory WHERE device_id = ? AND observed_at < ?', [$deviceId, $observedAt]);
            }

            $runtimes = $body['runtimes'] ?? [];
            if (!is_array($runtimes) || count($runtimes) > self::MAX_RUNTIMES) {
                throw new HttpError(422, 'validation_failed', '"runtimes" must be a list of at most ' . self::MAX_RUNTIMES . ' entries.');
            }
            foreach ($runtimes as $runtime) {
                if (!is_array($runtime)) {
                    throw new HttpError(422, 'validation_failed', 'Every runtime must be an object.');
                }
                $name = $runtime['name'] ?? null;
                if (!is_string($name) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$/', $name)) {
                    throw new HttpError(422, 'validation_failed', 'Runtime "name" must be 1-80 characters of [A-Za-z0-9._+-].');
                }
                $version = $this->string($runtime['version'] ?? null, 40, 'runtimes.version');
                $this->db->run(
                    'INSERT INTO {p}software_inventory (device_id, package_name, version, architecture, source, collected_at)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE version = ?, architecture = ?, source = ?, collected_at = ?',
                    [$deviceId, 'runtime:' . $name, $version, '', 'runtime', $observedAt,
                     $version, '', 'runtime', $observedAt],
                );
            }
            return [$packages, $containers, $runtimes];
        });
        return new Response(200, [
            'status' => 'accepted',
            'packages' => count($packages),
            'containers' => count($containers),
            'runtimes' => count($runtimes),
        ]);
    }

    /** What the package manager could install right now, and when it last did. Replaces the previous report. */
    public function updates(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['packages'] ?? null;
        if (!is_array($list) || count($list) > self::MAX_PACKAGES) {
            throw new HttpError(422, 'validation_failed', '"packages" must be a list of at most ' . self::MAX_PACKAGES . ' entries (empty when nothing is pending).');
        }
        $reboot = $body['reboot_required'] ?? false;
        if (!is_bool($reboot)) {
            throw new HttpError(422, 'validation_failed', '"reboot_required" must be true or false.');
        }
        $status = [
            $this->string($body['manager'] ?? null, 20, 'manager'),
            $this->time($body['index_at'] ?? null, 'index_at'),
            $this->time($body['last_upgrade_at'] ?? null, 'last_upgrade_at'),
            $this->time($body['last_full_upgrade_at'] ?? null, 'last_full_upgrade_at'),
            $this->time($body['last_run_at'] ?? null, 'last_run_at'),
            $reboot ? 1 : 0,
            $observedAt,
        ];
        $packages = [];
        foreach ($list as $package) {
            $name = is_array($package) ? ($package['name'] ?? null) : null;
            // apt names a foreign architecture with the package: libc6:armhf.
            if (!is_string($name) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._+:@\/-]{0,119}$/', $name)) {
                throw new HttpError(422, 'validation_failed', '"packages.name" must be 1-120 characters of [A-Za-z0-9._+:@/-].');
            }
            if (!is_bool($package['security'] ?? false)) {
                throw new HttpError(422, 'validation_failed', '"packages.security" must be true or false.');
            }
            $packages[$name] = [
                $this->string($package['installed'] ?? null, 40, 'packages.installed'),
                $this->string($package['available'] ?? null, 40, 'packages.available'),
                ($package['security'] ?? false) ? 1 : 0,
            ];
        }

        $this->db->transaction(function () use ($deviceId, $observedAt, $status, $packages): void {
            $current = $this->db->one('SELECT observed_at FROM {p}update_status WHERE device_id = ? FOR UPDATE', [$deviceId]);
            if ($current !== null && (string)$current['observed_at'] > $observedAt) {
                return; // a late delivery must not bring back updates that are already installed
            }
            $this->db->run(
                'REPLACE INTO {p}update_status (device_id, manager, index_at, last_upgrade_at, last_full_upgrade_at, last_run_at, reboot_required, observed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [$deviceId, ...$status],
            );
            $since = array_column($this->db->all('SELECT package_name, first_seen_at FROM {p}pending_updates WHERE device_id = ?', [$deviceId]), 'first_seen_at', 'package_name');
            $this->db->run('DELETE FROM {p}pending_updates WHERE device_id = ?', [$deviceId]);
            foreach ($packages as $name => $row) {
                $this->db->run(
                    'INSERT INTO {p}pending_updates (device_id, package_name, installed, available, security, first_seen_at) VALUES (?, ?, ?, ?, ?, ?)',
                    [$deviceId, $name, ...$row, $since[$name] ?? $observedAt],
                );
            }
        });
        return new Response(200, ['status' => 'accepted', 'packages' => count($packages)]);
    }

    /**
     * Ports the device answers on. The first report is taken as the normal state;
     * anything new after that waits for approval (rule unexpected_listener).
     */
    public function listeners(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['listeners'] ?? null;
        if (!is_array($list) || count($list) > self::MAX_LISTENERS) {
            throw new HttpError(422, 'validation_failed', '"listeners" must be a list of at most ' . self::MAX_LISTENERS . ' entries.');
        }
        $rows = [];
        foreach ($list as $listener) {
            if (!is_array($listener) || !in_array($listener['proto'] ?? null, ['tcp', 'udp'], true)) {
                throw new HttpError(422, 'validation_failed', '"listeners.proto" must be tcp or udp.');
            }
            $port = $listener['port'] ?? null;
            if (!is_int($port) || $port < 1 || $port > 65535) {
                throw new HttpError(422, 'validation_failed', '"listeners.port" must be an integer between 1 and 65535.');
            }
            $rows[] = [$listener['proto'], $port, $this->string($listener['process'] ?? 'unknown', 60, 'listeners.process') ?: 'unknown'];
        }

        $this->db->transaction(function () use ($deviceId, $observedAt, $rows): void {
            $known = $this->db->all('SELECT proto, port, process FROM {p}listeners WHERE device_id = ? AND approved_at IS NOT NULL FOR UPDATE', [$deviceId]);
            $first = $known === [] && $this->db->one('SELECT port FROM {p}listeners WHERE device_id = ? LIMIT 1', [$deviceId]) === null;
            // Some services pick a random high port at every start. Once one of
            // those is approved, the next number is the same service, not news.
            $roaming = [];
            foreach ($known as $row) {
                if ((int)$row['port'] >= self::EPHEMERAL_PORT) {
                    $roaming[$row['proto'] . '|' . $row['process']] = true;
                }
            }
            foreach ($rows as [$proto, $port, $process]) {
                $fine = $first || ($port >= self::EPHEMERAL_PORT && isset($roaming["$proto|$process"]));
                $this->db->run(
                    'INSERT INTO {p}listeners (device_id, proto, port, process, first_seen_at, last_seen_at, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE last_seen_at = GREATEST(last_seen_at, VALUES(last_seen_at))',
                    [$deviceId, $proto, $port, $process, $observedAt, $observedAt, $fine ? $observedAt : null],
                );
            }
            $this->db->run(
                'DELETE l FROM {p}listeners l
                 LEFT JOIN (
                     SELECT proto, port, process FROM {p}listeners
                     WHERE device_id = ? AND approved_at IS NULL
                     ORDER BY last_seen_at DESC, proto, port, process LIMIT ' . self::MAX_UNAPPROVED_LISTENERS . '
                 ) keep ON keep.proto = l.proto AND keep.port = l.port AND keep.process = l.process
                 WHERE l.device_id = ? AND l.approved_at IS NULL AND keep.proto IS NULL',
                [$deviceId, $deviceId],
            );
        });
        return new Response(200, ['status' => 'accepted', 'listeners' => count($rows)]);
    }

    /**
     * What runs on a schedule. The report replaces the device's list, like
     * containers and updates do: a job missing from the newest report is gone.
     */
    public function schedules(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['schedules'] ?? null;
        if (!is_array($list) || count($list) > self::MAX_SCHEDULES) {
            throw new HttpError(422, 'validation_failed', '"schedules" must be a list of at most ' . self::MAX_SCHEDULES . ' entries (empty when the device has none).');
        }
        // The portal works out "next run" in the device's own timezone. An
        // unknown name falls back to UTC rather than refusing the whole report.
        $timezone = is_string($body['timezone'] ?? null) ? $body['timezone'] : '';
        $timezone = in_array($timezone, \DateTimeZone::listIdentifiers(), true) ? $timezone : 'UTC';

        $rows = [];
        foreach ($list as $entry) {
            if (!is_array($entry)) {
                throw new HttpError(422, 'validation_failed', 'Every schedule must be an object.');
            }
            $key = $entry['key'] ?? null;
            if (!is_string($key) || !preg_match('#^[A-Za-z0-9._:@/-]{1,160}$#', $key)) {
                throw new HttpError(422, 'validation_failed', '"key" must be 1-160 characters of [A-Za-z0-9._:@/-].');
            }
            $kind = $entry['kind'] ?? null;
            if (!in_array($kind, self::SCHEDULE_KINDS, true)) {
                throw new HttpError(422, 'validation_failed', '"kind" must be cron, anacron, timer, at or pm2.');
            }
            $result = $entry['last_result'] ?? null;
            if ($result !== null && !in_array($result, ['ok', 'error'], true)) {
                throw new HttpError(422, 'validation_failed', '"last_result" must be ok, error or null.');
            }
            // A key reported twice in one list collapses to its last entry.
            $rows[$key] = [
                $kind,
                $this->string($entry['source'] ?? null, 160, 'schedules.source'),
                $this->string($entry['schedule'] ?? null, 80, 'schedules.schedule'),
                $this->string($entry['command'] ?? null, 500, 'schedules.command'),
                $this->string($entry['run_as'] ?? null, 60, 'schedules.run_as'),
                $this->timeAhead($entry['next_run_at'] ?? null, 'schedules.next_run_at'),
                $this->time($entry['last_run_at'] ?? null, 'schedules.last_run_at'),
                $result,
            ];
        }

        $this->db->transaction(function () use ($deviceId, $observedAt, $timezone, $rows): void {
            $current = $this->db->one('SELECT observed_at FROM {p}schedules WHERE device_id = ? ORDER BY observed_at DESC LIMIT 1 FOR UPDATE', [$deviceId]);
            if ($current !== null && (string)$current['observed_at'] > $observedAt) {
                return; // a late delivery must not bring back jobs that are already gone
            }
            $this->db->run('UPDATE {p}devices SET timezone = ? WHERE id = ?', [$timezone, $deviceId]);
            foreach ($rows as $key => $row) {
                $this->db->run(
                    'INSERT INTO {p}schedules (device_id, schedule_key, kind, source, schedule, command, run_as, next_run_at, last_run_at, last_result, first_seen_at, observed_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE kind = VALUES(kind), source = VALUES(source), schedule = VALUES(schedule), command = VALUES(command),
                         run_as = VALUES(run_as), next_run_at = VALUES(next_run_at), last_run_at = VALUES(last_run_at), last_result = VALUES(last_result), observed_at = VALUES(observed_at)',
                    [$deviceId, $key, ...$row, $observedAt, $observedAt],
                );
            }
            // The list is complete: rows this report did not carry are gone.
            $this->db->run('DELETE FROM {p}schedules WHERE device_id = ? AND observed_at < ?', [$deviceId, $observedAt]);
        });
        return new Response(200, ['status' => 'accepted', 'schedules' => count($rows)]);
    }

    public function serviceChecks(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['checks'] ?? null;
        if (!is_array($list) || $list === [] || count($list) > self::MAX_CHECKS) {
            throw new HttpError(422, 'validation_failed', '"checks" must be a non-empty list of at most ' . self::MAX_CHECKS . ' checks.');
        }
        $this->db->transaction(function () use ($list, $deviceId, $observedAt): void {
            foreach ($list as $check) {
                if (!is_array($check)) {
                    throw new HttpError(422, 'validation_failed', 'Every check must be an object.');
                }
                $this->recordCheck(
                    $deviceId,
                    $this->name($check['service'] ?? null, 60, 'checks.service'),
                    $this->checkStatus($check['status'] ?? null),
                    $this->latency($check['latency_ms'] ?? null),
                    $this->category($check['error_category'] ?? null),
                    $observedAt,
                );
            }
        });
        return new Response(200, ['status' => 'accepted', 'checks' => count($list)]);
    }

    public function events(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $list = $body['events'] ?? null;
        if (!is_array($list) || $list === [] || count($list) > self::MAX_EVENTS) {
            throw new HttpError(422, 'validation_failed', '"events" must be a non-empty list of at most ' . self::MAX_EVENTS . ' events.');
        }
        $inserted = $this->db->transaction(function () use ($list, $deviceId, $observedAt): int {
            $inserted = 0;
            foreach ($list as $event) {
                if (!is_array($event)) {
                    throw new HttpError(422, 'validation_failed', 'Every event must be an object.');
                }
                $eventId = $event['event_id'] ?? null;
                if (!is_string($eventId) || !preg_match('/^[A-Za-z0-9._:-]{8,64}$/', $eventId)) {
                    throw new HttpError(422, 'validation_failed', '"event_id" must be 8-64 characters of [A-Za-z0-9._:-].');
                }
                $type = $event['event_type'] ?? null;
                if (!is_string($type) || !preg_match('/^[a-z0-9_.:-]{1,64}$/', $type)) {
                    throw new HttpError(422, 'validation_failed', '"event_type" must match [a-z0-9_.:-], 1-64 characters.');
                }
                $severity = $event['severity'] ?? 'info';
                if (!in_array($severity, self::SEVERITIES, true)) {
                    throw new HttpError(422, 'validation_failed', '"severity" must be info, notice, warning, error or critical.');
                }
                $payload = $event['payload'] ?? null;
                // The schema says object; anything else breaks readers that look up keys by name.
                if ($payload !== null && (!is_array($payload) || ($payload !== [] && array_is_list($payload)))) {
                    throw new HttpError(422, 'validation_failed', '"payload" must be a JSON object.');
                }
                $json = $payload === null ? null : json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                if ($json !== null && (strlen($json) > self::MAX_PAYLOAD_BYTES || $json === false)) {
                    throw new HttpError(422, 'payload_too_large', '"payload" must be at most ' . self::MAX_PAYLOAD_BYTES . ' bytes.');
                }
                // The access timeline is only truthful when every event carries its own
                // moment: journal batches report what happened minutes ago, not at ship
                // time. Missing falls back to the envelope; far-future stamps are
                // refused exactly like the envelope's (broken clock or replay).
                $eventObserved = $observedAt;
                $own = $event['observed_at'] ?? null;
                if ($own !== null) {
                    if (!is_string($own) || $own === '') {
                        throw new HttpError(422, 'validation_failed', '"events[].observed_at" is required when present (ISO 8601).');
                    }
                    $ts = strtotime($own);
                    if ($ts === false) {
                        throw new HttpError(422, 'invalid_timestamp', '"events[].observed_at" is not a valid timestamp.');
                    }
                    if ($ts > time() + self::MAX_FUTURE_SKEW) {
                        throw new HttpError(422, 'clock_skew', '"events[].observed_at" is too far in the future.');
                    }
                    $eventObserved = gmdate('Y-m-d H:i:s', $ts);
                }
                $inserted += $this->db->run(
                    'INSERT IGNORE INTO {p}security_events (device_id, event_id, event_type, severity, source, payload, observed_at, received_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, NOW())',
                    [
                        $deviceId, $eventId, $type, $severity,
                        $this->string($event['source'] ?? null, 40, 'events.source'),
                        $json, $eventObserved,
                    ],
                );
            }
            return $inserted;
        });
        return new Response(200, ['status' => 'accepted', 'accepted' => $inserted, 'duplicates' => count($list) - $inserted]);
    }

    public function trivy(Request $r, array $device): Response
    {
        $this->rateLimit($r, $device);
        $body = $r->json();
        [$deviceId, $observedAt] = $this->envelope($body, $device);

        $scanId = $body['scan_id'] ?? null;
        if (!is_string($scanId) || !preg_match('/^[A-Za-z0-9._:-]{1,64}$/', $scanId)) {
            throw new HttpError(422, 'validation_failed', '"scan_id" is required (1-64 characters of [A-Za-z0-9._:-]).');
        }
        $target = $this->string($body['target'] ?? 'filesystem', 120, 'target');
        $status = $body['status'] ?? 'ok';
        if (!in_array($status, ['ok', 'error', 'partial', 'skipped'], true)) {
            throw new HttpError(422, 'validation_failed', '"status" must be ok, error, partial or skipped.');
        }
        $scannerVersion = $this->string($body['scanner_version'] ?? null, 30, 'scanner_version');
        $dbVersion = $this->string($body['db_version'] ?? null, 30, 'db_version');

        $findings = $body['findings'] ?? [];
        if (!is_array($findings) || count($findings) > self::MAX_FINDINGS) {
            throw new HttpError(422, 'validation_failed', '"findings" must be a list of at most ' . self::MAX_FINDINGS . ' findings.');
        }
        // Validate the whole payload before the transaction's first write.
        $rows = [];
        foreach ($findings as $finding) {
            if (!is_array($finding)) {
                throw new HttpError(422, 'validation_failed', 'Every finding must be an object.');
            }
            $vulnId = $finding['vulnerability_id'] ?? null;
            if (!is_string($vulnId) || !preg_match('/^[A-Za-z0-9:_-]{1,40}$/', $vulnId)) {
                throw new HttpError(422, 'validation_failed', '"vulnerability_id" is required (1-40 characters of [A-Za-z0-9:_-]).');
            }
            $package = $finding['package'] ?? null;
            // Same charset as pending updates, plus a leading @ for npm scopes.
            if (!is_string($package) || !preg_match('/^[@A-Za-z0-9][A-Za-z0-9._+:@\/-]{0,119}$/', $package)) {
                throw new HttpError(422, 'validation_failed', '"package" is required (1-120 characters of [@A-Za-z0-9._+:@/-]).');
            }
            $severity = strtoupper((string)($finding['severity'] ?? ''));
            if (!in_array($severity, self::TRIVY_SEVERITIES, true)) {
                throw new HttpError(422, 'validation_failed', '"severity" must be LOW, MEDIUM, HIGH or CRITICAL.');
            }
            // Never invent a fixed version when the scanner reports none.
            $installed = $this->string($finding['installed_version'] ?? null, 40, 'installed_version');
            $fixed = $this->string($finding['fixed_version'] ?? null, 40, 'fixed_version');
            $aliases = $finding['aliases'] ?? null;
            if ($aliases !== null) {
                if (!is_array($aliases) || count($aliases) > 10) {
                    throw new HttpError(422, 'validation_failed', '"aliases" must be a list of at most 10 IDs.');
                }
                foreach ($aliases as $alias) {
                    if (!is_string($alias) || !preg_match('/^[A-Za-z0-9:_-]{1,40}$/', $alias)) {
                        throw new HttpError(422, 'validation_failed', 'Every alias must be 1-40 characters of [A-Za-z0-9:_-].');
                    }
                }
            }
            $cvss = $finding['cvss'] ?? null;
            if ($cvss !== null && ((!is_int($cvss) && !is_float($cvss)) || $cvss < 0 || $cvss > 10)) {
                throw new HttpError(422, 'validation_failed', '"cvss" must be a number between 0 and 10.');
            }
            $url = $this->string($finding['url'] ?? null, 500, 'url');
            if ($url !== '' && !preg_match('#^https?://#', $url)) {
                throw new HttpError(422, 'validation_failed', '"url" must be an http(s) URL.');
            }
            $rows[] = [
                $vulnId,
                $aliases === null ? null : json_encode($aliases, JSON_UNESCAPED_SLASHES),
                $package, $installed, $fixed, $severity, $cvss, $url,
            ];
        }

        return $this->db->transaction(function () use ($deviceId, $scanId, $target, $scannerVersion, $dbVersion, $status, $observedAt, $rows): Response {
            // Idempotent scan record: the same (device, scan_id) replays update, never duplicate.
            $this->db->run(
                'INSERT INTO {p}trivy_scans (device_id, scan_id, target, scanner_version, db_version, status, started_at, finished_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
                 ON DUPLICATE KEY UPDATE target = ?, scanner_version = ?, db_version = ?, status = ?, finished_at = NOW()',
                [$deviceId, $scanId, $target, $scannerVersion, $dbVersion, $status, $observedAt,
                 $target, $scannerVersion, $dbVersion, $status],
            );
            $scan = $this->db->one(
                'SELECT id, started_at FROM {p}trivy_scans WHERE device_id = ? AND scan_id = ?',
                [$deviceId, $scanId],
            );
            $scanPk = (int)$scan['id'];
            $startedAt = (string)$scan['started_at'];

            // A replay or a late delivery of an older scan must not rewrite state a
            // newer scan for this target owns, even when that newer scan failed.
            $newer = $this->db->one(
                "SELECT id FROM {p}trivy_scans
                 WHERE device_id = ? AND target = ?
                   AND (started_at > ? OR (started_at = ? AND id > ?))
                 LIMIT 1",
                [$deviceId, $target, $startedAt, $startedAt, $scanPk],
            ) !== null;
            if ($newer) {
                return new Response(200, ['status' => 'accepted', 'scan_id' => $scanId, 'findings' => count($rows), 'resolved' => 0]);
            }

            $this->insertFindings($deviceId, $target, $scanPk, $observedAt, $rows);

            // Only a successful, comparable scan may resolve findings: failed or partial
            // scans, and other targets, leave every open finding alone.
            $resolved = 0;
            if ($status === 'ok') {
                $resolved = $this->db->run(
                    "UPDATE {p}trivy_findings SET status = 'resolved', resolved_at = NOW()
                     WHERE device_id = ? AND target = ? AND status = 'open' AND scan_id <> ?",
                    [$deviceId, $target, $scanPk],
                );
            }
            return new Response(200, ['status' => 'accepted', 'scan_id' => $scanId, 'findings' => count($rows), 'resolved' => $resolved]);
        });
    }

    /**
     * Batch-upsert findings (status open) for the scan being applied. A finding that was
     * open before keeps its first_seen_at; one that comes back after being fixed starts over.
     * @param list<array{0:string,1:?string,2:string,3:string,4:string,5:string,6:float|int|null,7:string}> $rows
     */
    private function insertFindings(int $deviceId, string $target, int $scanPk, string $observedAt, array $rows): void
    {
        foreach (array_chunk($rows, 200) as $chunk) {
            $values = [];
            $params = [];
            foreach ($chunk as $row) {
                $values[] = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')";
                array_push($params, $deviceId, $target, $scanPk, ...$row);
                array_push($params, $observedAt, $observedAt);
            }
            $this->db->run(
                'INSERT INTO {p}trivy_findings (device_id, target, scan_id, vulnerability_id, aliases, package_name,
                    installed_version, fixed_version, severity, cvss, url, first_seen_at, last_seen_at, status)
                 VALUES ' . implode(', ', $values) . '
                 ON DUPLICATE KEY UPDATE
                    first_seen_at = IF(status = \'resolved\', VALUES(first_seen_at), first_seen_at),
                    scan_id = VALUES(scan_id), aliases = VALUES(aliases), installed_version = VALUES(installed_version),
                    fixed_version = VALUES(fixed_version), severity = VALUES(severity), cvss = VALUES(cvss), url = VALUES(url),
                    last_seen_at = VALUES(last_seen_at), status = \'open\', resolved_at = NULL',
                $params,
            );
        }
    }

    /** The envelope every payload shares: schema version, the authenticated device, and a sane timestamp. */
    private function envelope(array $body, array $device): array
    {
        if ((int)($body['schema_version'] ?? 0) !== self::SCHEMA_VERSION) {
            throw new HttpError(422, 'unsupported_schema', 'schema_version must be ' . self::SCHEMA_VERSION . '.');
        }
        $deviceId = $body['device_id'] ?? null;
        if (!is_string($deviceId) || $deviceId === '' || strlen($deviceId) > 80) {
            throw new HttpError(422, 'validation_failed', '"device_id" is required.');
        }
        if ($deviceId !== (string)$device['device_key']) {
            throw new HttpError(403, 'device_mismatch', 'This token belongs to another device.');
        }
        $observed = $body['observed_at'] ?? null;
        if (!is_string($observed) || $observed === '') {
            throw new HttpError(422, 'validation_failed', '"observed_at" is required (ISO 8601).');
        }
        $ts = strtotime($observed);
        if ($ts === false) {
            throw new HttpError(422, 'invalid_timestamp', '"observed_at" is not a valid timestamp.');
        }
        // Queued reports may be hours old — accepted,
        // receipt time is stored beside the observation. Only far-future stamps are refused.
        if ($ts > time() + self::MAX_FUTURE_SKEW) {
            throw new HttpError(422, 'clock_skew', '"observed_at" is too far in the future.');
        }
        return [(int)$device['id'], gmdate('Y-m-d H:i:s', $ts)];
    }

    /** Fixed one-minute windows and a daily byte budget per device; generous defaults. */
    private function rateLimit(Request $r, array $device, ?int $now = null): void
    {
        $now ??= time();
        $minute = intdiv($now, 60);
        $day = intdiv($now, 86_400);
        $bucket = 'ingest|' . $device['id'];
        // hits seeded to 1 on insert - the ON DUPLICATE branch only increments,
        // and a 0 would make the first request of a window free (cap+1 leak).
        $this->db->run(
            'INSERT INTO {p}rate_limits (bucket, `window`, hits) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE hits = hits + 1',
            [$bucket, $minute],
        );
        $row = $this->db->one(
            'SELECT SUM(hits) AS hour, SUM(CASE WHEN `window` = ? THEN hits ELSE 0 END) AS cur
             FROM {p}rate_limits WHERE bucket = ? AND `window` > ?',
            [$minute, $bucket, $minute - 60],
        );
        if ((int)$row['cur'] > $this->perMinute || (int)$row['hour'] > $this->perHour) {
            throw new HttpError(429, 'rate_limited', 'Too many reports from this device.', ['Retry-After' => (string)(60 - $now % 60)]);
        }
        $bytesBucket = 'ingest-bytes|' . $device['id'];
        $bytes = strlen($r->rawBody);
        $this->db->run(
            'INSERT INTO {p}rate_limits (bucket, `window`, hits) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE hits = LEAST(hits + VALUES(hits), 4294967295)',
            [$bytesBucket, $day, $bytes],
        );
        $used = (int)$this->db->one(
            'SELECT hits FROM {p}rate_limits WHERE bucket = ? AND `window` = ?',
            [$bytesBucket, $day],
        )['hits'];
        if ($used > $this->perDay) {
            throw new HttpError(429, 'rate_limited', 'Daily data budget for this device is used up.', ['Retry-After' => (string)(($day + 1) * 86_400 - $now)]);
        }
        if (random_int(1, 100) === 1) {
            $this->db->run("DELETE FROM {p}rate_limits WHERE bucket LIKE 'ingest|%' AND `window` < ?", [$minute - 60]);
            $this->db->run("DELETE FROM {p}rate_limits WHERE bucket LIKE 'ingest-bytes|%' AND `window` < ?", [$day - 1]);
        }
    }

    private function recordCheck(int $deviceId, string $service, string $status, ?int $latency, ?string $category, string $observedAt): void
    {
        $this->db->run(
            'INSERT IGNORE INTO {p}service_checks (device_id, service_name, status, latency_ms, error_category, checked_at, received_at)
             VALUES (?, ?, ?, ?, ?, ?, NOW())',
            [$deviceId, $service, $status, $latency, $category, $observedAt],
        );
    }

    private function name(mixed $v, int $max, string $field): string
    {
        if (!is_string($v) || $v === '') {
            throw new HttpError(422, 'validation_failed', "\"$field\" is required.");
        }
        // Service names come from systemd units and app names: case, dots, dashes, colons and @ are all legal.
        if (!preg_match('/^[A-Za-z0-9_.:@-]{1,' . $max . '}$/', $v)) {
            throw new HttpError(422, 'validation_failed', "\"$field\" must match [A-Za-z0-9_.:@-], at most $max characters.");
        }
        return $v;
    }

    private function string(mixed $v, int $max, string $field): string
    {
        if ($v === null || $v === '') {
            return '';
        }
        if (!is_string($v)) {
            throw new HttpError(422, 'validation_failed', "\"$field\" must be a string.");
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $v)) {
            throw new HttpError(422, 'validation_failed', "\"$field\" must not contain control characters.");
        }
        if (strlen($v) > $max) {
            throw new HttpError(422, 'validation_failed', "\"$field\" is too long (max $max characters).");
        }
        return $v;
    }

    /** An optional moment in the past: null stays null, because "never" and "unknown" are answers, too. */
    private function time(mixed $v, string $field): ?string
    {
        if ($v === null) {
            return null;
        }
        $ts = is_string($v) && $v !== '' ? strtotime($v) : false;
        if ($ts === false || $ts > time() + self::MAX_FUTURE_SKEW) {
            throw new HttpError(422, 'invalid_timestamp', "\"$field\" must be a past ISO 8601 timestamp or null.");
        }
        return gmdate('Y-m-d H:i:s', $ts);
    }

    /**
     * An optional moment ahead: when a job will next run. Past moments are
     * allowed (a report that arrived late), but never more than a year ahead.
     */
    private function timeAhead(mixed $v, string $field): ?string
    {
        if ($v === null) {
            return null;
        }
        $ts = is_string($v) && $v !== '' ? strtotime($v) : false;
        if ($ts === false || $ts > time() + 400 * 86_400) {
            throw new HttpError(422, 'invalid_timestamp', "\"$field\" must be an ISO 8601 timestamp at most a year ahead, or null.");
        }
        return gmdate('Y-m-d H:i:s', $ts);
    }

    private function checkStatus(mixed $v): string
    {
        if (!in_array($v, ['ok', 'error'], true)) {
            throw new HttpError(422, 'validation_failed', '"status" must be ok or error.');
        }
        return (string)$v;
    }

    private function latency(mixed $v): ?int
    {
        if ($v === null) {
            return null;
        }
        if (!is_int($v) || $v < 0 || $v > self::MAX_LATENCY_MS) {
            throw new HttpError(422, 'validation_failed', '"latency_ms" must be an integer between 0 and ' . self::MAX_LATENCY_MS . '.');
        }
        return $v;
    }

    private function category(mixed $v): ?string
    {
        if ($v === null) {
            return null;
        }
        if (!is_string($v) || !in_array($v, self::ERROR_CATEGORIES, true)) {
            throw new HttpError(422, 'validation_failed', '"error_category" must be one of: ' . implode(', ', self::ERROR_CATEGORIES) . '.');
        }
        return $v;
    }
}
