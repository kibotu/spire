<?php
declare(strict_types=1);

// The access timeline is per device (owner decision 2026-12-23): one device at
// a time - who got in, when, from where, and which patterns are worth a look.
// The charts (events per hour of day, events per type) are drawn by
// assets/timeline.js with the self-hosted d3 in assets/d3.min.js - no CDN; the
// CSP is default-src 'self' and the pinned local copy is what the deploy
// ships. The event table is server-rendered and is the substance: it works
// with JS off, the charts are the shape. Flags are evidence, not verdicts
// (spec 5.7): an IP is not an identity, and a quiet night is not a clean one.
$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

$config = Spire\Config::load($root . '/secrets.yml');
$db = new Spire\Db($config);
require_session($config, $db);

$portal = new Spire\Portal($db);
$query = array_filter($_GET, 'is_string'); // ?q[]=x is never a valid filter value here
$key = trim((string)($query['d'] ?? ''));

if ($key === '') {
    // No device chosen: a picker, not a guess.
    $devices = $portal->devices();
    $body = '<h2>Access timeline <small class="muted">per device — choose one</small></h2>';
    if ($devices === []) {
        $body .= '<p class="muted">No devices yet. <a href="/">Overview</a> has the registry.</p>';
    } else {
        $body .= '<div class="table-wrap"><table><thead><tr><th>Device</th><th>Key</th><th></th></tr></thead><tbody>';
        foreach ($devices as $d) {
            $body .= '<tr>'
                . '<td><a href="/device.php?d=' . urlencode((string)$d['device_key']) . '">' . e($d['name']) . '</a></td>'
                . '<td><code>' . e($d['device_key']) . '</code></td>'
                . '<td><a href="/timeline.php?d=' . urlencode((string)$d['device_key']) . '">timeline</a></td>'
                . '</tr>';
        }
        $body .= '</tbody></table></div>';
    }
    page('Timeline', $body, true);
    exit;
}

// The device scope is forced here; Portal::timeline() answers 404 for a key
// that does not exist - a typo is an error, not an empty timeline.
$query['device'] = $key;
try {
    $timeline = $portal->timeline($query);
    $filterError = '';
} catch (Spire\HttpError $e) {
    if ($e->status === 404) {
        http_response_code(404);
        page('Not found', '<h2>No such device</h2><p class="muted">Check the device key in the <a href="/">overview</a>.</p>', true);
        exit;
    }
    // A bad filter value is a form error, not a crash: the page stays usable.
    $timeline = null;
    $filterError = $e->getMessage();
}

// The reading order of the table: failed-auth runs collapse into one row
// (Portal::collapseRuns); every other event keeps its own row. The API and
// the database keep every event — this is only the page's reading aid.
$rows = $timeline === null ? [] : Spire\Portal::collapseRuns($timeline['items']);

// The charts follow the same window as the table.
$hours = (int)($query['hours'] ?? 168);
$activity = $portal->hourActivity($key, $hours);
$types = $portal->typeCounts($key, $hours);
$devices = $portal->devices();

// The event types the device bridge emits (docs/pi-integration.md 5.2). A type
// outside this list is still filterable by hand - the select is a convenience.
$knownTypes = [
    'ssh.login_success', 'ssh.login_failed', 'sudo.command', 'sudo.login_failed',
    'session.opened', 'session.closed', 'service.failed', 'service.changed',
];
$windows = ['24' => 'last day', '168' => 'last 7 days', '720' => 'last 30 days'];

$body = $timeline === null
    ? '<h2>Access timeline</h2><p class="form-error">' . e($filterError) . '</p>'
    : '<h2>Access timeline <small class="muted">' . e($key) . ' · ' . e($timeline['total']) . ' matching'
        . ' · showing ' . count($rows) . ' rows (newest first)'
        . ($timeline['flagged'] > 0 ? ' · <span class="badge warn">' . e($timeline['flagged']) . ' flagged</span>' : '')
        . ' · ' . e($timeline['filters']) . ' · UTC</small></h2>';

// The gist in one line: the known kinds, counted over the same window the
// charts use. The charts are the shape; this is the story.
if ($timeline !== null && $timeline['total'] > 0) {
    $counts = [];
    foreach ($types as $row) {
        $counts[(string)$row['type']] = (int)$row['count'];
    }
    $known = ['ssh.login_success', 'ssh.login_failed', 'sudo.command', 'sudo.login_failed', 'service.failed', 'service.changed', 'session.opened', 'session.closed'];
    $parts = [];
    foreach ([['ssh.login_success', 'logins'], ['ssh.login_failed', 'failed logins'], ['sudo.command', 'sudo commands'], ['sudo.login_failed', 'sudo password failures']] as [$type, $label]) {
        if (($counts[$type] ?? 0) > 0) {
            $parts[] = '<b>' . $counts[$type] . '</b> ' . $label;
        }
    }
    $sessions = (int)($counts['session.opened'] ?? 0) + (int)($counts['session.closed'] ?? 0);
    if ($sessions > 0) {
        $parts[] = '<b>' . $sessions . '</b> session events';
    }
    foreach ([['service.failed', 'service failures'], ['service.changed', 'service changes']] as [$type, $label]) {
        if (($counts[$type] ?? 0) > 0) {
            $parts[] = '<b>' . $counts[$type] . '</b> ' . $label;
        }
    }
    foreach ($counts as $type => $n) {
        if ($n > 0 && !in_array($type, $known, true)) {
            $parts[] = '<b>' . $n . '</b> ' . $type; // a type outside the known list keeps its raw name
        }
    }
    if ($parts !== []) {
        $body .= '<p class="digest">' . implode(' · ', $parts) . '</p>';
    }
}

// The filter form reuses the findings toolbar: same chips, same spacing.
$body .= '<form class="findings-toolbar" method="get" action="/timeline.php">'
    . '<label class="chip">Device <select name="d" aria-label="Device">'
    . '<option value=""' . ($key === '' ? ' selected' : '') . '>— choose —</option>';
foreach ($devices as $d) {
    $body .= '<option value="' . e($d['device_key']) . '"' . ($key === $d['device_key'] ? ' selected' : '') . '>' . e($d['name']) . '</option>';
}
$body .= '</select></label>'
    . '<label class="chip">Event <select name="type" aria-label="Event type">'
    . '<option value=""' . ((string)($query['type'] ?? '') === '' ? ' selected' : '') . '>all</option>';
foreach ($knownTypes as $t) {
    $body .= '<option value="' . e($t) . '"' . ((string)($query['type'] ?? '') === $t ? ' selected' : '') . '>' . e($t) . '</option>';
}
$body .= '</select></label>'
    . '<label class="chip">Source <input type="text" name="src" value="' . e((string)($query['src'] ?? '')) . '" placeholder="e.g. 203.0.113.9" aria-label="Source address"></label>'
    . '<label class="chip">Window <select name="hours" aria-label="Time window">'
    . '<option value="24"' . ((string)($query['hours'] ?? '168') === '24' ? ' selected' : '') . '>last day</option>'
    . '<option value="168"' . ((string)($query['hours'] ?? '168') === '168' ? ' selected' : '') . '>last 7 days</option>'
    . '<option value="720"' . ((string)($query['hours'] ?? '168') === '720' ? ' selected' : '') . '>last 30 days</option>'
    . '</select></label>'
    . '<label class="chip"><input type="checkbox" name="flagged" value="1"' . ((string)($query['flagged'] ?? '') === '1' ? ' checked' : '') . '>flagged only</label>'
    . '<button class="btn" type="submit">Filter</button>'
    . '</form>';

// The charts: data the server computed, embedded once; timeline.js draws them
// with the self-hosted d3. Nothing is fetched, nothing is invented.
if ($timeline !== null && $timeline['total'] > 0) {
    $chartData = json_encode(['hours' => $activity, 'types' => $types], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    $body .= '<h2>Activity <small class="muted">reported events · ' . e($windows[(string)$hours] ?? 'last ' . $hours . ' hours') . ' · hover a bar for its count</small></h2>'
        . '<div class="chart" id="chart-hours" role="img" aria-label="Reported security events per hour of day (UTC)"></div>'
        . '<div class="chart" id="chart-types" role="img" aria-label="Reported security events per type"></div>'
        // Honest limits, same stance as the flags: a gap is a gap, not a silence.
        . '<p class="muted activity-caption">Charts show <b>reported</b> events only: a quiet hour can be a collection gap,'
        . ' a journal rotation or a dropped spool batch, not a quiet night (spec 6).</p>'
        . '<script type="application/json" id="timeline-chart-data">' . $chartData . '</script>'
        . '<script src="/assets/d3.min.js"></script>'
        . '<script src="/assets/timeline.js"></script>';
}

if ($timeline !== null && $timeline['items'] === []) {
    $body .= '<p class="muted">No events match. Widen the window or clear the filters - or check that this device reports at all.</p>';
} elseif ($timeline !== null) {
    // The table is the evidence and it stays exhaustive — except failed-auth
    // runs, which collapse into one row (a brute force is one story, not
    // twenty; the API and the database keep every event). sudo commands get
    // their own column: what was run, in full, in the cell's tooltip. The
    // device is the page's subject, so there is no device column.
    $body .= '<div class="table-wrap"><table><thead><tr><th>When</th><th>Received</th><th>User</th><th>Source</th><th>Event</th><th>Command</th><th>Severity</th><th>Flag</th></tr></thead><tbody>';
    foreach ($rows as $ev) {
        $payload = json_decode((string)$ev['payload'], true);
        $payload = is_array($payload) ? $payload : [];
        $message = trim((string)($payload['message'] ?? ''));
        $user = (string)($payload['user'] ?? '');
        $src = (string)($payload['src_ip'] ?? '');
        $flagCell = $ev['suspicious']
            ? '<span class="badge warn" title="' . e((string)$ev['flag']) . '">' . e((string)$ev['flag']) . '</span>'
            : '<span class="muted">—</span>';
        // A collapsed run: the newest member carries the row; the count and
        // the start ride along, the full range lives in the tooltip.
        $runCount = (int)($ev['run_count'] ?? 1);
        $whenAttr = '';
        if ($runCount > 1) {
            $whenAttr = ' title="' . e($runCount . ' events between ' . (string)$ev['run_from'] . ' and ' . (string)$ev['observed_at'] . ' UTC') . '"';
        }
        $eventCell = '<code>' . e((string)$ev['event_type']) . '</code>'
            . ($runCount > 1 ? ' <span class="badge warn">×' . e((string)$runCount) . '</span>' : '');
        // The command, for the events that carry one: sudo, in full.
        $command = $ev['event_type'] === 'sudo.command' ? trim((string)($payload['command'] ?? '')) : '';
        $commandCell = $command === ''
            ? '<span class="muted">—</span>'
            : '<code title="' . e($command) . '">' . e(mb_substr($command, 0, 80)) . (mb_strlen($command) > 80 ? '…' : '') . '</code>';
        $body .= '<tr>'
            . '<td' . $whenAttr . '>' . e((string)$ev['observed_at']) . '</td>'
            . '<td>' . e($ev['received_at']) . '</td>'
            . '<td><code>' . e($user !== '' ? $user : '—') . '</code></td>'
            . '<td><code>' . e($src !== '' ? $src : '—') . '</code></td>'
            . '<td title="' . e($message) . '">' . $eventCell . '</td>'
            . '<td>' . $commandCell . '</td>'
            . '<td>' . severityBadge((string)$ev['severity']) . '</td>'
            . '<td>' . $flagCell . '</td>'
            . '</tr>';
    }
    $body .= '</tbody></table></div>';
}

page('Timeline', $body, true);
