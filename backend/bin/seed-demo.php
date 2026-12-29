<?php
declare(strict_types=1);

// Fills the local mirror with a made-up fleet and a month of history, for the demo page,
// screenshots and working on the UI. Refuses to run anywhere but locally. Run it again to
// start over; only its own devices are replaced. Usage: php bin/seed-demo.php

require dirname(__DIR__) . '/vendor/autoload.php';

use Spire\{Alerts, Audit, Config, Db, Devices, Ingestion, Mailer, Request};

$config = Config::load();
if ((string)$config->get('app.environment') !== 'local') {
    fwrite(STDERR, "The demo data is for the local mirror only.\n");
    exit(1);
}
$db = new Db($config);
$devices = new Devices($db, new Audit($db));
$ingestion = new Ingestion($db, $devices, 1_000_000, 1_000_000);
$now = time();
mt_srand(7); // the same story every time

const HOUR = 3600;
const DAY = 86_400;
$iso = static fn(int $ts): string => gmdate('Y-m-d\TH:i:s\Z', $ts);

foreach ($db->all("SELECT device_key FROM {p}devices WHERE hostname LIKE '%.demo'") as $old) {
    $devices->revoke((string)$old['device_key']);
    $devices->purge((string)$old['device_key']);
}

/** Everything goes through the real ingestion, so the demo cannot show what an agent could not send. */
$report = static function (string $kind, array $device, array $body, int $at) use ($ingestion, $iso): void {
    $body += ['schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $iso($at)];
    $ingestion->$kind(new Request('POST', "/$kind", [], [], json_encode($body, JSON_THROW_ON_ERROR), '127.0.0.1', []), $device);
};
$insert = static function (string $into, array $rows) use ($db): void {
    foreach (array_chunk($rows, 1000) as $chunk) {
        $row = '(' . implode(', ', array_fill(0, count($chunk[0]), '?')) . ')';
        $db->run("INSERT IGNORE INTO $into VALUES " . implode(', ', array_fill(0, count($chunk), $row)), array_merge(...$chunk));
    }
};

$fleet = [
    'Atlas' => ['role' => 'home server', 'days' => 45, 'services' => ['ssh', 'docker', 'nginx', 'postgresql'], 'load' => 24, 'disk' => 41, 'temp' => 52, 'up' => 19],
    'Backup' => ['role' => 'nightly backups', 'days' => 45, 'services' => ['ssh', 'restic-rest'], 'load' => 6, 'disk' => 33, 'temp' => 41, 'up' => 33],
    'Kitchen Pi' => ['role' => 'recipes and timers', 'days' => 12, 'services' => ['ssh', 'kiosk'], 'load' => 11, 'disk' => 72, 'temp' => 48, 'up' => 6],
    'Media box' => ['role' => 'films and music', 'days' => 45, 'services' => ['ssh', 'docker', 'jellyfin'], 'load' => 38, 'disk' => 22, 'temp' => 58, 'up' => 11],
];
$packages = ['bash', 'coreutils', 'curl', 'dbus', 'git', 'glibc', 'gnupg', 'libxml2', 'ncurses', 'perl', 'sqlite3', 'systemd', 'tar', 'util-linux', 'vim', 'zlib'];

foreach ($fleet as $name => $f) {
    $device = $devices->findByKey($devices->provision($name, $f['role'])['device_key']);
    $id = (int)$device['id'];
    $host = strtolower(str_replace(' ', '-', $name)) . '.demo';
    $first = $now - $f['days'] * DAY;

    // --- running: a month of heartbeats, one bad evening for the media box
    $beats = [];
    for ($t = max($first, $now - $now % DAY - 29 * DAY); $t < $now - 60; $t += 300) {
        $outage = $name === 'Media box' && $t > $now - 9 * DAY && $t < $now - 9 * DAY + 5 * HOUR;
        if (!$outage && mt_rand(1, 1500) > 1) {
            $beats[] = [$id, gmdate('Y-m-d H:i:s', $t), gmdate('Y-m-d H:i:s', $t), '2.0.0', 'demo'];
        }
    }
    $insert('{p}heartbeats (device_id, observed_at, received_at, agent_version, boot_id)', $beats);
    $samples = [];
    for ($t = $now - DAY; $t <= $now; $t += 600) {
        $wave = sin(($t % DAY) / DAY * 2 * M_PI) * .3 + mt_rand(-20, 20) / 100;
        $cpu = max(1, $f['load'] * (1 + $wave));
        foreach (['cpu.util_percent' => $cpu, 'mem.used_percent' => 45 + $f['load'] / 3 + $wave * 5, 'disk.free_percent' => $f['disk'] + ($now - $t) / DAY, 'hw.temp_celsius' => $f['temp'] + $wave * 8, 'load.1m' => $cpu / 25] as $metric => $value) {
            $samples[] = [$id, $metric, round($value, 2), gmdate('Y-m-d H:i:s', $t)];
        }
    }
    $insert('{p}metric_samples (device_id, metric_name, value, observed_at)', $samples);
    foreach ([120, 60, 5] as $ago) {
        $report('serviceChecks', $device, ['checks' => array_map(static fn(string $s): array => ['service' => $s, 'status' => $s === 'jellyfin' ? 'error' : 'ok'], $f['services'])], $now - $ago);
    }
    $report('heartbeat', $device, ['agent_version' => '2.0.0', 'boot_id' => 'demo', 'host' => ['hostname' => $host, 'os' => 'debian', 'os_version' => '13', 'kernel' => '6.12.48', 'architecture' => 'aarch64', 'uptime_seconds' => $f['up'] * DAY]], $now);

    // --- patched: only Atlas has something to install
    $pending = $name !== 'Atlas' ? [] : [
        ['name' => 'openssl', 'installed' => '3.5.1-1', 'available' => '3.5.4-1', 'security' => true],
        ['name' => 'libssl3t64', 'installed' => '3.5.1-1', 'available' => '3.5.4-1', 'security' => true],
        ['name' => 'nginx', 'installed' => '1.26.3-3', 'available' => '1.26.3-4', 'security' => false],
        ['name' => 'postgresql-17', 'installed' => '17.5-1', 'available' => '17.6-1', 'security' => false],
        ['name' => 'tzdata', 'installed' => '2026a-1', 'available' => '2026c-1', 'security' => false],
    ];
    $upgraded = $now - ($name === 'Atlas' ? 6 : 1) * DAY - 5 * HOUR;
    $report('updates', $device, ['manager' => 'apt', 'index_at' => $iso($now - 2 * HOUR), 'last_upgrade_at' => $iso($upgraded), 'last_full_upgrade_at' => $iso($now - min($f['up'], 19) * DAY), 'last_run_at' => $iso($now - 6 * HOUR), 'reboot_required' => false, 'packages' => $pending], $now - 600);
    $findings = $name === 'Atlas' ? [['vulnerability_id' => 'CVE-2026-90001', 'package' => 'openssl', 'installed_version' => '3.5.1-1', 'fixed_version' => '3.5.4-1', 'severity' => 'HIGH', 'cvss' => 8.1]] : [];
    foreach ($packages as $i => $package) {
        for ($n = mt_rand(1, 5); $n > 0; $n--) {
            $findings[] = ['vulnerability_id' => sprintf('CVE-2026-9%02d%02d', $i + 10, $n), 'package' => $package, 'installed_version' => '1.0-1', 'severity' => ['LOW', 'LOW', 'MEDIUM', 'MEDIUM', 'HIGH'][mt_rand(0, 4)]];
        }
    }
    $report('trivy', $device, ['scan_id' => "demo-$id", 'target' => 'filesystem', 'scanner_version' => '0.68.0', 'db_version' => '2', 'findings' => $findings], $now - 5 * HOUR);

    // --- what is open, and what is new
    $ports = [['proto' => 'tcp', 'port' => 22, 'process' => 'sshd']];
    if ($name === 'Atlas') {
        array_push($ports, ['proto' => 'tcp', 'port' => 80, 'process' => 'nginx'], ['proto' => 'tcp', 'port' => 443, 'process' => 'nginx']);
    }
    $report('listeners', $device, ['listeners' => $ports], $first);
    if ($name === 'Backup') {
        $ports[] = ['proto' => 'tcp', 'port' => 8000, 'process' => 'python3'];
    }
    $report('listeners', $device, ['listeners' => $ports], $now - 300);
    if (in_array('docker', $f['services'], true)) {
        $report('inventory', $device, ['containers' => array_map(static fn(array $c): array => ['id' => "demo-$id-$c[0]", 'name' => $c[0], 'image' => $c[1], 'tag' => $c[2], 'state' => 'running', 'health' => 'healthy', 'restart_count' => 0],
            $name === 'Atlas' ? [['wiki', 'example/wiki', '2.5'], ['photos', 'example/photos', '1.118'], ['notes', 'example/notes', '0.9']] : [['subtitles', 'example/subtitles', '1.4']])], $now - 900);
    }

    // --- schedules: what runs here, how it is doing, and the odd kinds
    $sched = match ($name) {
        'Atlas' => [
            ['key' => 'timer:apt-daily-upgrade.timer', 'kind' => 'timer', 'source' => 'apt-daily-upgrade.timer', 'schedule' => '', 'command' => 'apt-daily-upgrade.service', 'run_as' => '',
             'next_run_at' => $iso($now + 18 * HOUR), 'last_run_at' => $iso($now - 11 * HOUR), 'last_result' => 'ok'],
            ['key' => 'cron:/etc/cron.d/backup:1', 'kind' => 'cron', 'source' => '/etc/cron.d/backup', 'schedule' => '0 3 * * 1,4', 'command' => '/usr/local/bin/backup.sh --to /backup', 'run_as' => 'root',
             'next_run_at' => null, 'last_run_at' => $iso($now - 2 * DAY), 'last_result' => null],
            ['key' => 'cron-dir:/etc/cron.daily/logrotate', 'kind' => 'cron', 'source' => '/etc/cron.daily/logrotate', 'schedule' => 'daily', 'command' => '/etc/cron.daily/logrotate', 'run_as' => '',
             'next_run_at' => null, 'last_run_at' => $iso($now - 12 * HOUR), 'last_result' => null],
            ['key' => 'timer:fstrim.timer', 'kind' => 'timer', 'source' => 'fstrim.timer', 'schedule' => '', 'command' => 'fstrim.service', 'run_as' => '',
             'next_run_at' => $iso($now + 3 * DAY), 'last_run_at' => $iso($now - 4 * DAY), 'last_result' => 'ok'],
        ],
        'Backup' => [
            ['key' => 'cron:/etc/cron.d/restic:1', 'kind' => 'cron', 'source' => '/etc/cron.d/restic', 'schedule' => '0 2 * * *', 'command' => '/usr/local/bin/restic-backup.sh', 'run_as' => 'root',
             'next_run_at' => null, 'last_run_at' => $iso($now - 12 * HOUR), 'last_result' => null],
            ['key' => 'timer:restic-verify.timer', 'kind' => 'timer', 'source' => 'restic-verify.timer', 'schedule' => '', 'command' => 'restic-verify.service', 'run_as' => '',
             'next_run_at' => $iso($now + 23 * HOUR), 'last_run_at' => $iso($now - HOUR), 'last_result' => 'error'],
            ['key' => 'anacron:weekly-sync', 'kind' => 'anacron', 'source' => '/etc/anacrontab', 'schedule' => 'weekly +65m', 'command' => '/usr/local/bin/sync-offsite.sh', 'run_as' => 'root',
             'next_run_at' => null, 'last_run_at' => $iso($now - 5 * DAY), 'last_result' => 'ok'],
        ],
        'Kitchen Pi' => [
            ['key' => 'timer:kiosk-screen-off.timer', 'kind' => 'timer', 'source' => 'kiosk-screen-off.timer', 'schedule' => '', 'command' => 'kiosk-screen-off.service', 'run_as' => '',
             'next_run_at' => $iso($now + 12 * HOUR), 'last_run_at' => $iso($now - 12 * HOUR), 'last_result' => 'ok'],
            ['key' => 'cron:/etc/cron.d/kiosk:2', 'kind' => 'cron', 'source' => '/etc/cron.d/kiosk', 'schedule' => '@reboot', 'command' => '/usr/local/bin/start-kiosk.sh', 'run_as' => 'pi',
             'next_run_at' => null, 'last_run_at' => null, 'last_result' => null],
            ['key' => 'pm2:kiosk', 'kind' => 'pm2', 'source' => 'pm2', 'schedule' => '', 'command' => '/usr/bin/chromium-browser --kiosk http://recipes.demo', 'run_as' => '',
             'next_run_at' => null, 'last_run_at' => null, 'last_result' => null],
        ],
        default => [
            ['key' => 'cron:/etc/cron.weekly/photo-backup:1', 'kind' => 'cron', 'source' => '/etc/cron.weekly/photo-backup', 'schedule' => '30 5 * * 0', 'command' => '/usr/local/bin/photo-backup.sh', 'run_as' => 'root',
             'next_run_at' => null, 'last_run_at' => $iso($now - 3 * DAY), 'last_result' => null],
            ['key' => 'at:12', 'kind' => 'at', 'source' => 'atq', 'schedule' => 'once', 'command' => '', 'run_as' => 'root',
             'next_run_at' => $iso($now + 2 * DAY), 'last_run_at' => null, 'last_result' => null],
        ],
    };
    $report('schedules', $device, ['timezone' => 'Etc/UTC', 'schedules' => $sched], $now - 600);

    // --- access: people, automation, services and the usual visitors
    $events = [];
    $event = static function (int $at, string $type, array $payload = [], string $severity = 'info') use (&$events, $first, $now, $id, $iso): void {
        if ($at >= $first && $at < $now) {
            $events[] = ['event_id' => "demo-$id-" . count($events) . '-event', 'event_type' => $type, 'severity' => $severity, 'source' => 'journald', 'observed_at' => $iso($at), 'payload' => $payload];
        }
    };
    $midnight = $now - $now % DAY;
    $work = ['/usr/bin/systemctl restart nginx', '/usr/bin/journalctl -u docker', '/usr/bin/docker compose up -d', '/usr/bin/apt full-upgrade', '/usr/sbin/ufw status', '/usr/bin/nano /etc/fstab'];
    foreach (range($f['days'] - 1, 0) as $d) {
        $day = $midnight - $d * DAY;
        $event($day + 4 * HOUR, 'ssh.login_success', ['user' => 'ansible', 'src_ip' => '192.0.2.10', 'method' => 'publickey']);
        for ($i = 0; $i < 4; $i++) {
            $event($day + 4 * HOUR + 20 + $i * 15, 'sudo.command', ['user' => 'ansible', 'as_user' => 'root', 'command' => "/bin/sh -c 'echo BECOME-SUCCESS-demo$i ; /usr/bin/python3'"]);
        }
        foreach (['alex' => 3, 'sam' => $name === 'Atlas' ? 5 : 9] as $person => $rarity) {
            if (mt_rand(1, $rarity) > 1 && $d !== $f['days'] - 2) {
                continue;
            }
            $t = $day + mt_rand(17 * 60, 21 * 60) * 60;
            $event($t, 'ssh.login_success', ['user' => $person, 'src_ip' => $person === 'alex' ? '192.0.2.21' : '192.0.2.34', 'method' => 'publickey']);
            for ($i = mt_rand(1, 3); $i > 0; $i--) {
                $event($t + $i * 140, 'sudo.command', ['user' => $person, 'as_user' => 'root', 'command' => $work[array_rand($work)]]);
            }
        }
        if ($d % 6 === 2) {
            $event($day + 4 * HOUR + 300, 'service.changed', ['unit' => $f['services'][1] . '.service', 'state' => 'restarted']);
        }
        if ($name === 'Atlas' && mt_rand(1, 3) === 1) {
            $visitor = '198.51.100.' . mt_rand(2, 250);
            for ($i = mt_rand(1, 4); $i > 0; $i--) {
                $event($day + mt_rand(0, DAY), 'ssh.login_failed', ['user' => ['root', 'admin', 'test', 'pi'][mt_rand(0, 3)], 'src_ip' => $visitor], 'warning');
            }
        }
    }
    if ($name === 'Atlas') { // the one that got in
        for ($i = 0; $i < 23; $i++) {
            $event($now - 2 * HOUR + $i * 25, 'ssh.login_failed', ['user' => 'sam', 'src_ip' => '203.0.113.9'], 'warning');
        }
        $event($now - 2 * HOUR + 610, 'ssh.login_success', ['user' => 'sam', 'src_ip' => '203.0.113.9', 'method' => 'password']);
        $event($now - 2 * HOUR + 700, 'sudo.command', ['user' => 'sam', 'as_user' => 'root', 'command' => '/usr/bin/cat /etc/shadow']);
    }
    if ($name === 'Media box') {
        $event($now - 40 * 60, 'service.failed', ['unit' => 'jellyfin.service'], 'warning');
    }
    foreach (array_chunk($events, 250) as $batch) {
        $report('events', $device, ['events' => $batch], $now);
    }
    // History arrived when it happened, not just now.
    $db->run('UPDATE {p}security_events SET received_at = observed_at WHERE device_id = ?', [$id]);
    $db->run('UPDATE {p}devices SET first_seen_at = FROM_UNIXTIME(?) WHERE id = ?', [$first, $id]);
    echo $device['device_key'], "\n";
}

// Nobody gets mail about a made-up intruder.
$quiet = $config->with('production.admin_email', '');
$alerts = new Alerts($db, new Mailer($quiet), $quiet);
$alerts->evaluate($now);
