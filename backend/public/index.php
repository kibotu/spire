<?php
declare(strict_types=1);

// Portal overview: device state, active alerts, open findings, recent security events.
$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

$config = Spire\Config::load($root . '/secrets.yml');
$db = new Spire\Db($config);
require_session($config, $db);

$portal = new Spire\Portal($db);
$summary = $portal->summary();
$devices = $portal->devices();
$alerts = $portal->openAlerts();
$events = $portal->events(15);

$body = '<section class="cards">'
    . '<div class="card" data-live="devices-online"><b>' . e($summary['devices']['online']) . '</b><span>devices online</span></div>'
    . '<div class="card" data-live="devices-stale"><b>' . e($summary['devices']['stale']) . '</b><span>stale</span></div>'
    . '<div class="card" data-live="open-alerts"><b>' . e($summary['open_alerts']) . '</b><span>active alerts</span></div>'
    // The fixable sub-line is its own [data-live] element: the poll keeps it fresh
    // too, not just the big number.
    . '<div class="card" data-live="open-findings"><b>' . e($summary['open_findings']) . '</b><span>open findings</span>'
    . '<span data-live="open-findings-fixable">' . e($summary['open_findings_fixable']) . ' fixable</span></div>'
    . '<div class="card" data-live="critical-findings"><b>' . e($summary['critical_findings']) . '</b><span>critical findings</span>'
    . '<span data-live="critical-findings-fixable">' . e($summary['critical_findings_fixable']) . ' fixable</span></div>'
    . '<div class="card" data-live="resolved-findings"><b>' . e($summary['resolved_findings']) . '</b><span>resolved findings</span></div>'
    . '</section>';

// The money question, right after the numbers: what can be fixed today.
// Fixable = the scanner reported a fixed version (spec 5.4: never invented).
// The rest hides behind a toggle — shown on demand, never silently gone.
$fixable = $portal->findings(['fixable' => '1', 'limit' => 100]);
$nofix = $portal->findings(['nofix' => '1', 'limit' => 100]);
$body .= '<h2>What you can fix <small class="muted">open findings with a known fix — upgrade the package to close them</small></h2>';
if ($fixable['items'] === []) {
    $body .= '<p class="muted">Nothing to fix right now: ' . e((string)$fixable['total']) . ' of '
        . e((string)$summary['open_findings']) . ' open findings have a known fix yet.</p>';
} else {
    $body .= '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Device</th><th>Package</th><th>Installed</th><th>Fixed</th><th>Advisory</th><th>First seen</th></tr></thead><tbody>';
    foreach ($fixable['items'] as $f) {
        $body .= '<tr>'
            . '<td>' . severityBadge((string)$f['severity']) . '</td>'
            . '<td><a href="/device.php?d=' . urlencode((string)$f['device_key']) . '">' . e((string)$f['device_key']) . '</a></td>'
            . '<td><code>' . e((string)$f['package_name']) . '</code></td>'
            . '<td>' . e((string)($f['installed_version'] === '' ? '—' : $f['installed_version'])) . '</td>'
            . '<td><b>' . e((string)$f['fixed_version']) . '</b></td>'
            . '<td>' . ($f['url'] === '' || $f['url'] === null ? '—' : '<a href="' . e((string)$f['url']) . '" rel="nofollow noopener">source</a>') . '</td>'
            . '<td>' . e((string)$f['first_seen_at']) . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div>';
    if (count($fixable['items']) < $fixable['total']) {
        $body .= '<p class="muted">Showing the ' . e((string)count($fixable['items'])) . ' most severe of ' . e((string)$fixable['total']) . '.</p>';
    }
}
if ($nofix['total'] > 0) {
    $body .= '<details><summary>' . e((string)$nofix['total']) . ' findings without a known fix'
        . (count($nofix['items']) < $nofix['total'] ? ' · showing the ' . e((string)count($nofix['items'])) . ' most severe' : '')
        . '</summary>'
        . '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Device</th><th>Package</th><th>Installed</th><th>Advisory</th><th>First seen</th></tr></thead><tbody>';
    foreach ($nofix['items'] as $f) {
        $body .= '<tr>'
            . '<td>' . severityBadge((string)$f['severity']) . '</td>'
            . '<td><a href="/device.php?d=' . urlencode((string)$f['device_key']) . '">' . e((string)$f['device_key']) . '</a></td>'
            . '<td><code>' . e((string)$f['package_name']) . '</code></td>'
            . '<td>' . e((string)($f['installed_version'] === '' ? '—' : $f['installed_version'])) . '</td>'
            . '<td>' . ($f['url'] === '' || $f['url'] === null ? '—' : '<a href="' . e((string)$f['url']) . '" rel="nofollow noopener">source</a>') . '</td>'
            . '<td>' . e((string)$f['first_seen_at']) . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div></details>';
}

$body .= '<h2>Devices</h2><div class="table-wrap"><table>'
    . '<thead><tr><th>Device</th><th>Role</th><th>System</th><th>Agent</th><th>State</th><th>Last heartbeat</th><th></th></tr></thead><tbody>';
foreach ($devices as $d) {
    if (!$d['enabled']) {
        $state = '<span class="badge muted">disabled</span>';
    } elseif ($d['last_seen_at'] === null) {
        $state = '<span class="badge muted">never seen</span>';
    } elseif ((int)$d['online'] === 1) {
        $state = '<span class="badge ok">online</span>';
    } else {
        $state = '<span class="badge bad">stale</span>';
    }
    $failing = (int)$d['failing_checks'] > 0 ? ' <span class="badge warn">' . e($d['failing_checks']) . ' failing</span>' : '';
    $body .= '<tr>'
        . '<td><a href="/device.php?d=' . urlencode((string)$d['device_key']) . '">' . e($d['name']) . '</a><br><small>' . e($d['device_key']) . '</small></td>'
        . '<td>' . e($d['role']) . '</td>'
        . '<td>' . e(trim($d['os'] . ' ' . $d['os_version'] . ' ' . $d['architecture'])) . '</td>'
        . '<td>' . e($d['agent_version']) . '</td>'
        . '<td>' . $state . $failing . '</td>'
        . '<td>' . e($d['last_seen_at'] ?? '—') . '</td>'
        . '<td><a href="/device.php?d=' . urlencode((string)$d['device_key']) . '">details</a></td>'
        . '</tr>';
}
$body .= '</tbody></table></div>';

$body .= '<h2>Active alerts</h2>';
if ($alerts === []) {
    $body .= '<p class="muted">None. That is the good kind of quiet.</p>';
} else {
    $body .= '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Device</th><th>Service</th><th>Detail</th><th>Opened</th></tr></thead><tbody>';
    foreach ($alerts as $a) {
        $body .= '<tr>'
            . '<td>' . severityBadge((string)$a['severity']) . '</td>'
            . '<td>' . e($a['rule']) . '</td>'
            . '<td>' . e($a['device_name'] ?? $a['device_key'] ?? '—') . '</td>'
            . '<td>' . e($a['service_name']) . '</td>'
            . '<td>' . e($a['detail']) . '</td>'
            . '<td>' . e($a['opened_at']) . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div>';
}

$body .= '<h2>Recent security events</h2>';
if ($events === []) {
    $body .= '<p class="muted">Nothing reported yet.</p>';
} else {
    $body .= '<div class="table-wrap"><table><thead><tr><th>Observed</th><th>Device</th><th>Type</th><th>Severity</th><th>Source</th></tr></thead><tbody>';
    foreach ($events as $ev) {
        $body .= '<tr>'
            . '<td>' . e($ev['observed_at']) . '</td>'
            . '<td>' . e($ev['device_name']) . '</td>'
            . '<td><code>' . e($ev['event_type']) . '</code></td>'
            . '<td>' . severityBadge((string)$ev['severity']) . '</td>'
            . '<td>' . e($ev['source']) . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div>';
}

page('Overview', $body, true);