<?php
declare(strict_types=1);

// Home: the three answers, what to do, what happened, every device at a glance.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Activity, Overview};

[$config, $db] = portal();
$overview = new Overview($db);
$fleet = $overview->fleet();
$n = count($fleet['actions']);

$hours = (int)(query()['hours'] ?? 168);
$hours = in_array($hours, [24, 168, 720], true) ? $hours : 168;
$feed = (new Activity($db, $config))->feed(['hours' => $hours], 'device');

$urgent = count(array_filter($fleet['actions'], static fn(array $a): bool => $a['state'] === 'bad'));
$headline = match (true) {
    $fleet['devices'] === [] => 'Welcome. Let’s add your first device.',
    $urgent > 0 => Overview::count($urgent, 'thing needs', 'things need') . ' you now',
    $n > 0 => Overview::count($n, 'thing') . ' to do, nothing urgent',
    in_array('unknown', array_column($fleet['verdicts'], 'state'), true) => 'Looks fine, with a few blind spots',
    default => 'All good',
};

$body = '<h1>' . e($headline) . '</h1>';
if ($fleet['devices'] === []) {
    page('Home', $body . '<p>Spire answers three questions about your machines: are they patched, are they running, and has anyone been in there who shouldn’t?</p>'
        . '<p><a class="button primary" href="/devices.php">Add a device</a></p>', true);
    exit;
}
$body .= verdictTiles($fleet['verdicts'])
    . '<section><h2>To do</h2>' . actionList($fleet['actions']) . '</section>';

$stats = $overview->stats($hours);
$body .= '<section><div class="section-head"><h2>What happened</h2>' . ranges($hours, '/') . '</div>'
    . '<dl class="stats">'
    . '<div><dt>Reachable</dt><dd>' . ($stats['availability'] === null ? '–' : e($stats['availability']) . '<small> %</small>') . '</dd><dd class="muted">last ' . Overview::DAYS . ' days</dd></div>'
    . '<div><dt>Logins</dt><dd>' . e(number_format($stats['logins'])) . '</dd><dd class="muted">' . e(Overview::count($stats['people'], 'account')) . '</dd></div>'
    . '<div><dt>Failed logins</dt><dd>' . e(number_format($stats['failed'])) . '</dd><dd class="muted">' . e(Overview::count($stats['sources'], 'address', 'addresses')) . '</dd></div>'
    . '<div><dt>Admin commands</dt><dd>' . e(number_format($stats['sudo'])) . '</dd><dd class="muted">' . e(number_format($stats['refused'])) . ' refused</dd></div>'
    . '</dl>'
    . timeline($feed, array_column($fleet['devices'], 'name'), 'Events per device over time', '/activity.php?hours=' . $hours)
    . '<p><a href="/activity.php?hours=' . $hours . '">See who did what</a></p></section>';

$body .= '<section><h2>Devices</h2><div class="devices">';
foreach ($fleet['devices'] as $d) {
    $body .= '<article class="device"><header><h3><a href="/device.php?d=' . e(urlencode((string)$d['device_key'])) . '">' . e($d['name']) . '</a></h3><span class="muted">' . e($d['role']) . '</span></header><ul class="answers">';
    foreach (['patched', 'running', 'access'] as $question) {
        $a = $d[$question];
        $body .= '<li>' . mark($a['state']) . '<span><b>' . e($a['text']) . '</b>' . ($a['detail'] !== '' && !($question === 'patched' && $a['state'] === 'ok') ? ' <small class="muted">' . e($a['detail']) . '</small>' : '') . '</span></li>';
    }
    $body .= '</ul>' . availabilityStrip($d['availability'])
        . '<p class="muted strip-label"><span>' . Overview::DAYS . ' days</span><span>' . ($d['availability']['percent'] === null ? '' : e($d['availability']['percent']) . ' % reachable') . '</span></p>'
        . '<dl class="facts"><div><dt>Last update</dt><dd>' . ago($d['last_upgrade_at'], 'unknown') . '</dd></div><div><dt>Last full upgrade</dt><dd>' . ago($d['last_full_upgrade_at'], 'unknown') . '</dd></div>'
        . '<div><dt>Heartbeat</dt><dd>' . ago($d['last_seen_at']) . '</dd></div></dl></article>';
}
page('Home', $body . '</div></section>', true, true);
