<?php
declare(strict_types=1);

// Per-device detail: identity, heartbeats, services, metrics, containers, Trivy findings, events, alerts.
$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

$config = Spire\Config::load($root . '/secrets.yml');
$db = new Spire\Db($config);
require_session($config, $db);

$portal = new Spire\Portal($db);
$key = (string)($_GET['d'] ?? '');
$device = $portal->device($key);
if ($device === null) {
    http_response_code(404);
    page('Not found', '<h2>No such device</h2><p class="muted">Check the device key in the overview.</p>', true);
    exit;
}

$body = '<h2>' . e($device['name']) . ' <small>' . e($device['device_key']) . '</small> '
    . ($device['enabled'] ? ($device['online'] ? '<span class="badge ok">online</span>' : '<span class="badge bad">unreachable</span>') : '<span class="badge muted">disabled</span>')
    . '</h2>';

if ($device['enabled']) {
    $body .= '<p class="toolbar"><button class="btn danger" data-remove-device="' . e($device['device_key']) . '"'
        . ' title="Stops reporting and revokes its token; it leaves the portal list; its data stays for the record.">Remove device</button></p>';
} else {
    $body .= '<p class="toolbar muted">Removed: stopped reporting, token revoked. Its data is preserved.</p>';
}

$body .= '<section class="cards">'
    . '<div class="card"><b>' . e($device['role']) . '</b><span>role</span></div>'
    . '<div class="card"><b>' . e(trim($device['os'] . ' ' . $device['os_version'] . ' ' . $device['kernel'] . ' ' . $device['architecture'])) . '</b><span>system</span></div>'
    . '<div class="card"><b>' . e($device['hostname'] ?: '—') . '</b><span>hostname</span></div>'
    . '<div class="card"><b>' . e($device['agent_version'] ?: '—') . '</b><span>agent</span></div>'
    . '<div class="card"><b>' . e($device['last_seen_at'] ?? 'never') . '</b><span>last heartbeat</span></div>'
    . '<div class="card"><b>' . e($device['software_count']) . '</b><span>packages</span></div>'
    . '</section>';

$body .= '<h2>Heartbeats <small class="muted">drift = server receipt minus device observation; large drift means a broken clock</small></h2>'
    . '<div class="table-wrap"><table><thead><tr><th>Observed (device)</th><th>Received (server)</th><th>Drift</th><th>Agent</th><th>Boot</th></tr></thead><tbody>';
foreach ($device['heartbeats'] as $hb) {
    $drift = strtotime((string)$hb['received_at']) - strtotime((string)$hb['observed_at']);
    $driftLabel = abs($drift) > 60 ? '<span class="badge warn">' . e($drift) . 's</span>' : e($drift) . 's';
    $body .= '<tr><td>' . e($hb['observed_at']) . '</td><td>' . e($hb['received_at']) . '</td><td>' . $driftLabel . '</td><td>' . e($hb['agent_version']) . '</td><td><code>' . e($hb['boot_id']) . '</code></td></tr>';
}
$body .= '</tbody></table></div>';

$body .= '<h2>Services</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Enabled</th><th>Last check</th><th>Status</th><th>Latency</th><th>Checked at</th></tr></thead><tbody>';
foreach ($device['services'] as $svc) {
    $status = $svc['last_status'] === null ? '<span class="badge muted">no checks</span>'
        : ($svc['last_status'] === 'ok' ? '<span class="badge ok">ok</span>' : '<span class="badge bad">error</span>');
    $body .= '<tr><td><code>' . e($svc['name']) . '</code></td><td>' . ($svc['enabled'] ? 'yes' : 'no') . '</td><td></td><td>' . $status . '</td><td>' . e($svc['last_latency_ms'] ?? '—') . '</td><td>' . e($svc['last_checked_at'] ?? '—') . '</td></tr>';
}
$body .= '</tbody></table></div>';

// Latest sample per metric, newest first.
$latest = [];
foreach ($device['metrics'] as $m) {
    $latest[(string)$m['metric_name']] ??= $m;
}
if ($latest !== []) {
    $body .= '<h2>Latest metrics</h2><div class="table-wrap"><table><thead><tr><th>Metric</th><th>Value</th><th>Observed</th></tr></thead><tbody>';
    foreach ($latest as $m) {
        $body .= '<tr><td><code>' . e($m['metric_name']) . '</code></td><td>' . e($m['value']) . '</td><td>' . e($m['observed_at']) . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

if ($device['containers'] !== []) {
    $body .= '<h2>Containers</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Image</th><th>Tag</th><th>Digest</th><th>State</th><th>Health</th><th>Restarts</th></tr></thead><tbody>';
    foreach ($device['containers'] as $c) {
        $stateClass = $c['state'] === 'running' ? 'ok' : ($c['state'] === 'exited' ? 'muted' : 'warn');
        $health = $c['health'] === null ? '—' : ($c['health'] === 'healthy' ? '<span class="badge ok">healthy</span>' : '<span class="badge bad">' . e($c['health']) . '</span>');
        $body .= '<tr><td>' . e($c['name']) . '</td><td><code>' . e($c['image']) . '</code></td><td>' . e($c['tag']) . '</td><td><code>' . e($c['digest'] ?: '—') . '</code></td><td><span class="badge ' . $stateClass . '">' . e($c['state']) . '</span></td><td>' . $health . '</td><td>' . e($c['restart_count']) . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

if ($device['last_scan'] !== null) {
    $body .= '<h2>Latest scan <small class="muted">' . e($device['last_scan']['scanner_version']) . ' / db ' . e($device['last_scan']['db_version']) . ' · ' . e($device['last_scan']['status']) . '</small></h2>';
    if ($device['open_findings'] === []) {
        $body .= '<p class="muted">No open findings on this target.</p>';
    } else {
        $body .= '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Vulnerability</th><th>Package</th><th>Installed</th><th>Fixed</th><th>CVSS</th><th>Reference</th><th>First seen</th></tr></thead><tbody>';
        foreach ($device['open_findings'] as $f) {
            $fixed = $f['fixed_version'] === '' ? '<span class="muted">no known fix</span>' : e($f['fixed_version']);
            $ref = $f['url'] === '' || $f['url'] === null ? '—' : '<a href="' . e($f['url']) . '" rel="nofollow noopener">source</a>';
            $body .= '<tr><td>' . severityBadge((string)$f['severity']) . '</td><td><code>' . e($f['vulnerability_id']) . '</code></td><td><code>' . e($f['package_name']) . '</code></td><td>' . e($f['installed_version'] ?: '—') . '</td><td>' . $fixed . '</td><td>' . e($f['cvss'] ?? '—') . '</td><td>' . $ref . '</td><td>' . e($f['first_seen_at']) . '</td></tr>';
        }
        $body .= '</tbody></table></div>';
    }
} else {
    $body .= '<h2>Latest scan</h2><p class="muted">No scan reported for this device yet.</p>';
}

if ($device['events'] !== []) {
    $body .= '<h2>Recent events</h2><div class="table-wrap"><table><thead><tr><th>Observed</th><th>Received</th><th>Type</th><th>Severity</th><th>Source</th></tr></thead><tbody>';
    foreach ($device['events'] as $ev) {
        $body .= '<tr><td>' . e($ev['observed_at']) . '</td><td>' . e($ev['received_at']) . '</td><td><code>' . e($ev['event_type']) . '</code></td><td>' . severityBadge((string)$ev['severity']) . '</td><td>' . e($ev['source']) . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

if ($device['alerts'] !== []) {
    $body .= '<h2>Alert history</h2><div class="table-wrap"><table><thead><tr><th>Rule</th><th>Service</th><th>Status</th><th>Detail</th><th>Opened</th><th>Resolved</th></tr></thead><tbody>';
    foreach ($device['alerts'] as $a) {
        $statusClass = $a['status'] === 'open' ? 'warn' : 'ok';
        $body .= '<tr><td>' . e($a['rule']) . '</td><td>' . e($a['service_name']) . '</td><td><span class="badge ' . $statusClass . '">' . e($a['status']) . '</span></td><td>' . e($a['detail']) . '</td><td>' . e($a['opened_at']) . '</td><td>' . e($a['resolved_at'] ?? '—') . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

page($device['name'], $body, true);