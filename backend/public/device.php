<?php
declare(strict_types=1);

// Per-device detail, ordered by value for the operator: what is wrong right now
// (open alerts lead — they are the work item), then what needs patching (the
// scan), then what happened (the access timeline), then the context — services,
// containers, heartbeat, metrics. Identity stays at the top: it is the subject.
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

// The status line carries the two things an operator reads first: is the device
// reporting, and is anything on it actively wrong.
$openAlerts = count(array_filter($device['alerts'], fn(array $a): bool => $a['status'] === 'open'));
$body = '<h2>' . e($device['name']) . ' <small>' . e($device['device_key']) . '</small> '
    . ($device['enabled'] ? ($device['online'] ? '<span class="badge ok">online</span>' : '<span class="badge bad">stale</span>') : '<span class="badge muted">disabled</span>')
    . ($openAlerts > 0 ? ' <span class="badge warn">' . e($openAlerts) . ' open alert' . ($openAlerts === 1 ? '' : 's') . '</span>' : '')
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

// Alerts lead the detail body: an open alert is the work item (a service down,
// a brute force in flight, a device gone quiet); resolved rows are the record.
// The payload already orders open first; this is where the trail gets read.
$body .= '<h2>Alerts <small class="muted">open first · newest first · UTC</small></h2>';
if ($device['alerts'] === []) {
    $body .= '<p class="muted">No alerts on record.</p>';
} else {
    $body .= '<div class="table-wrap"><table><thead><tr><th>Rule</th><th>Service</th><th>Status</th><th>Detail</th><th>Opened</th><th>Resolved</th></tr></thead><tbody>';
    foreach ($device['alerts'] as $a) {
        $statusClass = $a['status'] === 'open' ? 'warn' : 'ok';
        $body .= '<tr><td>' . e($a['rule']) . '</td><td>' . e($a['service_name']) . '</td><td><span class="badge ' . $statusClass . '">' . e($a['status']) . '</span></td><td>' . e($a['detail']) . '</td><td>' . e($a['opened_at']) . '</td><td>' . e($a['resolved_at'] ?? '—') . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

// The access timeline: who got in, when, from where - and which
// patterns are worth a look. The flags are evidence, not verdicts (spec 5.7):
// failed auth, a brute force that succeeded, root logins, high severity. The
// raw journal message rides as a tooltip - that is the evidence trail.
$timeline = Spire\Portal::flagEvents($device['events'], $device['source_history']);
$flagged = count(array_filter($timeline, fn(array $ev): bool => $ev['suspicious']));
// The full timeline page carries the filters and charts; this preview keeps
// every row and links to it.
$body .= '<h2>Access timeline <small class="muted">' . count($timeline) . ' events · '
    . ($flagged > 0 ? '<span class="badge warn">' . e($flagged) . ' flagged</span> ' : '')
    . 'newest first · UTC · <a href="/timeline.php?d=' . urlencode($device['device_key']) . '">full timeline</a></small></h2>';
if ($timeline === []) {
    $body .= '<p class="muted">No access events reported yet.</p>';
} else {
    $body .= '<div class="table-wrap"><table><thead><tr><th>When</th><th>User</th><th>Source</th><th>Event</th><th>Command</th><th>Severity</th><th>Flag</th></tr></thead><tbody>';
    foreach ($timeline as $ev) {
        $payload = json_decode((string)$ev['payload'], true);
        $payload = is_array($payload) ? $payload : [];
        $message = trim((string)($payload['message'] ?? ''));
        $user = (string)($payload['user'] ?? '');
        $src = (string)($payload['src_ip'] ?? '');
        // sudo carries the command it ran; the cell shows it, the tooltip has
        // the whole of it. The device page keeps every row — the run
        // collapsing is the timeline page's reading aid, not this preview's.
        $command = $ev['event_type'] === 'sudo.command' ? trim((string)($payload['command'] ?? '')) : '';
        $commandCell = $command === ''
            ? '<span class="muted">—</span>'
            : '<code title="' . e($command) . '">' . e(mb_substr($command, 0, 80)) . (mb_strlen($command) > 80 ? '…' : '') . '</code>';
        $flagCell = $ev['suspicious']
            ? '<span class="badge warn" title="' . e((string)$ev['flag']) . '">' . e((string)$ev['flag']) . '</span>'
            : '<span class="muted">—</span>';
        $body .= '<tr>'
            . '<td>' . e($ev['observed_at']) . '</td>'
            . '<td><code>' . e($user !== '' ? $user : '—') . '</code></td>'
            . '<td><code>' . e($src !== '' ? $src : '—') . '</code></td>'
            . '<td title="' . e($message) . '"><code>' . e($ev['event_type']) . '</code></td>'
            . '<td>' . $commandCell . '</td>'
            . '<td>' . severityBadge((string)$ev['severity']) . '</td>'
            . '<td>' . $flagCell . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div>';
}

// The money is here: what needs patching. Findings arrive grouped (Portal::groupFindings):
// one row per grade + package + version, the CVE IDs travelling with the row.
if ($device['last_scan'] !== null) {
    $findings = $device['open_findings'];
    if ($findings === []) {
        $body .= '<h2>Latest scan <small class="muted">' . e($device['last_scan']['scanner_version']) . ' / db ' . e($device['last_scan']['db_version']) . ' · ' . e($device['last_scan']['status']) . '</small></h2>'
            . '<p class="muted">No open findings on this target · <b>' . e($device['resolved_findings']) . '</b> resolved</p>';
    } else {
        $packages = count(array_unique(array_column($findings, 'package_name')));
        $cves = array_sum(array_map('count', array_column($findings, 'vulnerabilities')));
        $fixable = count(array_unique(array_column(array_filter($findings, fn(array $f): bool => $f['fixed_version'] !== ''), 'package_name')));
        $body .= '<h2>Latest scan <small class="muted">' . e($device['last_scan']['scanner_version']) . ' / db ' . e($device['last_scan']['db_version']) . ' · ' . e($device['last_scan']['status']) . ' · one row per package</small></h2>'
            // Fixable leads the digest: it is the number that turns into work.
            . '<p class="digest"><b>' . e($fixable) . '</b> fixable · <b>' . e($cves) . '</b> open CVEs · <b>' . e($packages) . '</b> packages · <b>' . e($device['resolved_findings']) . '</b> resolved</p>'
            // Search, severity chips and the hide-no-fix toggle all act on the data-*
            // attributes below; findings.js does the DOM work. No JS: the full table.
            . '<div class="findings-toolbar">'
            . '<input type="search" data-findings-search placeholder="Search package or CVE" aria-label="Search findings">'
            . '<span class="chips">';
        foreach (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as $sev) {
            $body .= '<label class="chip sev-' . strtolower($sev) . '"><input type="checkbox" data-findings-severity value="' . $sev . '" checked>' . $sev . '</label>';
        }
        $body .= '<label class="chip"><input type="checkbox" data-findings-hidefixed checked>Hide packages with no known fix</label>'
            . '</span>'
            . '<span class="findings-count" data-findings-count aria-live="polite"></span>'
            . '</div>'
            . '<div class="table-wrap"><table class="findings-table" data-findings><thead><tr>'
            . '<th data-sort="severity">Severity</th>'
            . '<th data-sort="package">Package</th>'
            . '<th data-sort="installed">Installed</th>'
            . '<th data-sort="fixed">Fixed</th>'
            . '<th data-sort="cves">CVEs</th>'
            . '<th data-sort="cvss">CVSS</th>'
            . '<th>Reference</th>'
            . '<th data-sort="first">First seen</th>'
            . '</tr></thead><tbody>';
        foreach ($findings as $f) {
            $ids = implode(', ', $f['vulnerabilities']);
            $fixed = $f['fixed_version'] === '' ? '<span class="muted">no known fix</span>' : e($f['fixed_version']);
            $ref = $f['url'] === '' || $f['url'] === null ? '—' : '<a href="' . e($f['url']) . '" rel="nofollow noopener">source</a>';
            $body .= '<tr'
                . ' data-severity="' . e($f['severity']) . '"'
                . ' data-package="' . e($f['package_name']) . '"'
                . ' data-installed="' . e($f['installed_version']) . '"'
                . ' data-fixed="' . e($f['fixed_version']) . '"'
                . ' data-cves="' . count($f['vulnerabilities']) . '"'
                . ' data-cvss="' . e((string)($f['cvss'] ?? '')) . '"'
                . ' data-first="' . e($f['first_seen_at']) . '"'
                . ' data-fixable="' . ($f['fixed_version'] === '' ? '0' : '1') . '"'
                . ' data-search="' . e(strtolower($f['package_name'] . ' ' . $ids . ' ' . $f['installed_version'])) . '"'
                . '>'
                . '<td>' . severityBadge((string)$f['severity']) . '</td>'
                . '<td><code>' . e($f['package_name']) . '</code></td>'
                . '<td>' . e($f['installed_version'] ?: '—') . '</td>'
                . '<td>' . $fixed . '</td>'
                . '<td><span class="badge warn">' . count($f['vulnerabilities']) . '</span> <code>' . e($ids) . '</code></td>'
                . '<td>' . e($f['cvss'] ?? '—') . '</td>'
                . '<td>' . $ref . '</td>'
                . '<td>' . e($f['first_seen_at']) . '</td>'
                . '</tr>';
        }
        $body .= '</tbody></table></div>'
            . '<p class="muted" data-findings-empty hidden>No packages match.</p>'
            . '<script src="/assets/findings.js"></script>';
    }
} else {
    $body .= '<h2>Latest scan</h2><p class="muted">No scan reported for this device yet.</p>';
}

// Failing checks lead the table: a red service is the day's work, not the
// alphabetical one. Ties keep the SQL's name order (usort is stable).
$rank = fn(array $svc): int => $svc['last_status'] === null ? 2 : ($svc['last_status'] === 'ok' ? 1 : 0);
usort($device['services'], fn(array $a, array $b): int => $rank($a) <=> $rank($b));
$body .= '<h2>Services</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Enabled</th><th>Status</th><th>Latency</th><th>Checked at</th></tr></thead><tbody>';
foreach ($device['services'] as $svc) {
    $status = $svc['last_status'] === null ? '<span class="badge muted">no checks</span>'
        : ($svc['last_status'] === 'ok' ? '<span class="badge ok">ok</span>' : '<span class="badge bad">error</span>');
    $body .= '<tr><td><code>' . e($svc['name']) . '</code></td><td>' . ($svc['enabled'] ? 'yes' : 'no') . '</td><td>' . $status . '</td><td>' . e($svc['last_latency_ms'] ?? '—') . '</td><td>' . e($svc['last_checked_at'] ?? '—') . '</td></tr>';
}
$body .= '</tbody></table></div>';

if ($device['containers'] !== []) {
    $body .= '<h2>Containers</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Image</th><th>Tag</th><th>Digest</th><th>State</th><th>Health</th><th>Restarts</th></tr></thead><tbody>';
    foreach ($device['containers'] as $c) {
        $stateClass = $c['state'] === 'running' ? 'ok' : ($c['state'] === 'exited' ? 'muted' : 'warn');
        $health = $c['health'] === null ? '—' : ($c['health'] === 'healthy' ? '<span class="badge ok">healthy</span>' : '<span class="badge bad">' . e($c['health']) . '</span>');
        $body .= '<tr><td>' . e($c['name']) . '</td><td><code>' . e($c['image']) . '</code></td><td>' . e($c['tag']) . '</td><td><code>' . e($c['digest'] ?: '—') . '</code></td><td><span class="badge ' . $stateClass . '">' . e($c['state']) . '</span></td><td>' . $health . '</td><td>' . e($c['restart_count']) . '</td></tr>';
    }
    $body .= '</tbody></table></div>';
}

$body .= '<h2>Latest heartbeat <small class="muted">drift = server receipt minus device observation; large drift means a broken clock</small></h2>'
    . '<div class="table-wrap"><table><thead><tr><th>Observed (device)</th><th>Received (server)</th><th>Drift</th><th>Agent</th><th>Boot</th></tr></thead><tbody>';
foreach ($device['heartbeats'] as $hb) {
    $drift = strtotime((string)$hb['received_at']) - strtotime((string)$hb['observed_at']);
    $driftLabel = abs($drift) > 60 ? '<span class="badge warn">' . e($drift) . 's</span>' : e($drift) . 's';
    $body .= '<tr><td>' . e($hb['observed_at']) . '</td><td>' . e($hb['received_at']) . '</td><td>' . $driftLabel . '</td><td>' . e($hb['agent_version']) . '</td><td><code>' . e($hb['boot_id']) . '</code></td></tr>';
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

page($device['name'], $body, true);
