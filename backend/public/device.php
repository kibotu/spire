<?php
declare(strict_types=1);

// One device, and nothing but this device.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Activity, Overview};

[$config, $db] = portal();
$key = query()['d'] ?? '';
$d = $key === '' ? null : (new Overview($db))->device($key);
if ($d === null) {
    http_response_code(404);
    page('Not found', '<h1>No such device</h1><p><a class="button" href="/">Back to all devices</a></p>', true);
    exit;
}
$hours = (int)(query()['hours'] ?? 168);
$hours = in_array($hours, [24, 168, 720], true) ? $hours : 168;
$feed = (new Activity($db, $config))->feed(['device' => $key, 'hours' => $hours]);

$body = '<p class="crumbs"><a href="/">All devices</a></p><h1>' . e($d['name']) . ' <small class="muted">' . e($d['role']) . '</small></h1>'
    . verdictTiles($d['verdicts'])
    . ((bool)$d['enabled'] ? '<section><h2>To do</h2>' . actionList($d['actions'], false) . '</section>' : '');

// --- activity
$lanes = array_values(array_intersect(array_column(Activity::KINDS, 'label'), array_column($feed['marks'], 'lane')));
$more = '/activity.php?' . http_build_query(['device' => $key, 'hours' => $hours]);
$body .= '<section id="activity"><div class="section-head"><h2>Who did what</h2>' . ranges($hours, '/device.php', ['d' => $key]) . '</div>'
    . ($feed['events'] === [] ? '<p class="empty">No events in this range.</p>'
        : timeline($feed, $lanes, 'Events by kind over time', $more) . actorList(array_slice($feed['groups'], 0, 6), false, 1)
            . '<p><a href="' . e($more) . '">Search all ' . e(number_format($feed['shown'])) . ' events</a></p>') . '</section>';

// --- health
$charts = ['cpu.util_percent' => ['Processor', '%', 100], 'mem.used_percent' => ['Memory', '%', 100], 'disk.free_percent' => ['Disk free', '%', 100], 'hw.temp_celsius' => ['Temperature', '°C', 90], 'load.1m' => ['Load', '', null]];
$body .= '<section id="health"><h2>Health</h2>';
if ($d['metrics'] !== []) {
    $body .= '<div class="metrics">';
    foreach ($charts as $name => [$label, $unit, $max]) {
        if (isset($d['metrics'][$name])) {
            $points = $d['metrics'][$name];
            $body .= '<figure><figcaption><span>' . e($label) . '</span><b>' . e(round($d['now'][$name] ?? end($points)[1], $name === 'load.1m' ? 2 : 0)) . e($unit === '' ? '' : " $unit") . '</b></figcaption>'
                . '<div class="spark" data-spark="' . e(json_encode(['points' => $points, 'max' => $max, 'unit' => $unit])) . '" role="img" aria-label="' . e("$label over the last day") . '"></div></figure>';
        }
    }
    $body .= '</div>';
}
$body .= availabilityStrip($d['availability']) . '<p class="muted strip-label"><span>' . Overview::DAYS . ' days</span><span>' . ($d['availability']['percent'] === null ? '' : e($d['availability']['percent']) . ' % reachable') . '</span></p>';
if ($d['services'] !== []) {
    $body .= '<h3>Services</h3><ul class="chips">';
    foreach ($d['services'] as $s) {
        $body .= '<li class="' . ($s['status'] === 'ok' ? 'ok' : 'bad') . '">' . mark($s['status'] === 'ok' ? 'ok' : 'bad') . ' ' . e($s['name']) . '</li>';
    }
    $body .= '</ul>';
}
if ($d['containers'] !== []) {
    $body .= '<h3>Containers</h3><div class="scroll"><table><thead><tr><th>Name</th><th>Image</th><th>State</th><th>Restarts</th></tr></thead><tbody>';
    foreach ($d['containers'] as $c) {
        $poor = $c['health'] === 'unhealthy' || in_array($c['state'], ['restarting', 'dead'], true);
        $body .= '<tr><td>' . e($c['name']) . '</td><td><code>' . e($c['image'] . ($c['tag'] !== '' ? ':' . $c['tag'] : '')) . '</code></td><td><span class="pill ' . ($poor ? 'bad' : ($c['state'] === 'running' ? 'ok' : 'quiet')) . '">' . e($c['health'] ?? $c['state']) . '</span></td><td>' . e($c['restart_count']) . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}
$body .= '</section>';

// --- updates
$body .= '<section id="updates"><h2>Updates</h2><p>' . mark($d['patched']['state']) . ' ' . e($d['patched']['text']) . '</p>' . updateFacts($d);
if (($scan = $d['last_scan']) !== null && $scan['scanner_version'] !== '') {
    $body .= '<p class="muted">Scans use Trivy ' . e($scan['scanner_version']) . ($scan['db_version'] !== '' ? ' (database ' . e($scan['db_version']) . ')' : '') . '.</p>';
}
$body .= $d['pending'] !== [] ? pendingTable($d['pending']) : '';
if ($d['cves']['waiting'] > 0) {
    $body .= '<p class="muted">' . e(Overview::count($d['cves']['waiting'], 'known vulnerability has', 'known vulnerabilities have')) . ' no update for this system yet. There is nothing to do about ' . ($d['cves']['waiting'] === 1 ? 'it' : 'them')
        . '. <a href="/api/v1/admin/trivy/report.md?limit=20000&amp;device=' . e(urlencode($key)) . '">Download the list</a></p>';
}
$body .= '</section>';

// --- schedules
$body .= '<section id="schedules"><h2>Schedules</h2>'
    . ($d['schedules'] !== [] ? schedulesTable($d['schedules']) : '<p class="empty">No schedules reported yet.</p>')
    . '</section>';

// --- ports
if ($d['listeners'] !== []) {
    $body .= '<section id="ports"><h2>Open ports</h2><p class="muted">What this device answers on, from the network’s point of view.</p><ul class="chips">';
    foreach ($d['listeners'] as $l) {
        $body .= '<li class="' . ($l['approved_at'] === null ? 'todo' : '') . '"><b>' . e($l['port']) . '</b>/' . e($l['proto']) . ' ' . e($l['process']) . ($l['approved_at'] === null ? ' <span class="pill warn">new</span>' : '') . '</li>';
    }
    $body .= '</ul></section>';
}

// --- history
$past = array_filter($d['alerts'], static fn(array $a): bool => $a['status'] === 'resolved');
if ($past !== []) {
    $body .= '<section><details><summary>' . e(Overview::count(count($past), 'earlier alert')) . '</summary><ul class="lines scroll">';
    foreach ($past as $a) {
        $body .= '<li class="quiet"><span class="dot"></span><span class="line-text">' . e($a['title']) . ' <span class="muted">' . e($a['detail']) . '</span></span><span class="muted when">' . ($a['acknowledged_at'] !== null ? 'acknowledged ' : 'over ') . ago($a['resolved_at']) . '</span></li>';
    }
    $body .= '</ul></details></section>';
}
$facts = [
    'System' => trim($d['os'] . ' ' . $d['os_version']), 'Model' => $d['model'], 'Kernel' => $d['kernel'], 'Architecture' => $d['architecture'], 'Hostname' => $d['hostname'], 'Agent' => $d['agent_version'],
    'Last vulnerability scan' => $d['last_scan'] === null ? '' : $d['last_scan']['started_at'] . ' UTC' . ($d['last_scan']['status'] === 'ok' ? '' : ' (' . $d['last_scan']['status'] . ')'),
];
$body .= '<section><h2>About</h2><dl class="facts">';
foreach (array_filter($facts) as $label => $value) {
    $body .= '<div><dt>' . e($label) . '</dt><dd>' . e($value) . '</dd></div>';
}
page((string)$d['name'], $body . '<div><dt>Heartbeat</dt><dd>' . ago($d['last_seen_at']) . '</dd></div></dl></section>', true, true);
