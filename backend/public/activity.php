<?php
declare(strict_types=1);

// Activity: who did what, on which device. Grouped by actor, or minute by minute.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Activity, HttpError, Overview};

[$config, $db] = portal();
$q = array_intersect_key(query(), array_flip(['device', 'who', 'kind', 'src', 'q', 'hours', 'attention', 'view']));
$q['hours'] ??= '168';
try {
    $feed = (new Activity($db, $config))->feed($q);
} catch (HttpError $e) {
    http_response_code($e->status);
    page('Activity', '<h1>That filter does not work</h1><p>' . e($e->getMessage()) . '</p><p><a class="button" href="/activity.php">Start over</a></p>', true);
    exit;
}
$byTime = ($q['view'] ?? '') === 'time';
$option = static fn(string $value, string $label, string $current): string => '<option value="' . e($value) . '"' . ($value === $current ? ' selected' : '') . '>' . e($label) . '</option>';

$body = '<h1>Activity</h1><form class="filters" method="get" data-autosubmit>'
    . '<input type="search" name="q" placeholder="Search commands, users, addresses" aria-label="Search" value="' . e($q['q'] ?? '') . '">'
    . '<select name="device" aria-label="Device">' . $option('', 'All devices', $q['device'] ?? '');
foreach ($db->all('SELECT device_key, name FROM {p}devices WHERE enabled = 1 OR device_key = ? ORDER BY name', [$q['device'] ?? '']) as $d) {
    $body .= $option((string)$d['device_key'], (string)$d['name'], $q['device'] ?? '');
}
$body .= '</select><select name="kind" aria-label="Kind of event">' . $option('', 'Everything', $q['kind'] ?? '');
foreach (Activity::KINDS as $kind => $def) {
    $body .= $option($kind, $def['label'], $q['kind'] ?? '');
}
$body .= '</select><select name="hours" aria-label="Time range">';
foreach (['24' => 'Last 24 hours', '168' => 'Last 7 days', '720' => 'Last 30 days', '4320' => 'Last 180 days'] as $h => $label) {
    $body .= $option((string)$h, $label, (string)$q['hours']);
}
$body .= '</select><label class="check"><input type="checkbox" name="attention" value="1"' . (($q['attention'] ?? '') === '1' ? ' checked' : '') . '> Only what stands out</label>';
foreach (['who', 'src', 'view'] as $keep) {
    if (($q[$keep] ?? '') !== '') {
        $body .= '<input type="hidden" name="' . $keep . '" value="' . e($q[$keep]) . '">';
    }
}
$body .= '<noscript><button type="submit">Filter</button></noscript></form>';

$lanes = array_values(array_intersect(array_column(Activity::KINDS, 'label'), array_column($feed['marks'], 'lane')));
$view = static fn(string $v): string => '/activity.php?' . http_build_query(['view' => $v] + $q);
$body .= $feed['marks'] === [] ? '' : timeline($feed, $lanes, 'Events by kind over time');
$body .= '<div class="section-head"><h2>' . e(Overview::count($feed['shown'], 'event')) . '</h2><div class="segments" role="group" aria-label="Order">'
    . '<a href="' . e($view('who')) . '"' . ($byTime ? '' : ' aria-current="true"') . '>By who</a><a href="' . e($view('time')) . '"' . ($byTime ? ' aria-current="true"' : '') . '>By time</a></div></div>';
if ($feed['truncated']) {
    $body .= '<p class="muted">There are ' . e(number_format($feed['total'])) . ' events in this range; this looks at the newest ones. Narrow the filter to see the rest.</p>';
}
if ($feed['events'] === []) {
    $body .= '<p class="empty">Nothing here. Either it was quiet, or the filter is too narrow.</p>';
} elseif (!$byTime) {
    $body .= actorList($feed['groups'], ($q['device'] ?? '') === '');
} else {
    // Back-to-back repeats are one line with a count.
    $runs = [];
    foreach (array_slice($feed['events'], 0, 1000) as $event) {
        $same = [$event['actor']['key'], $event['device_key'], $event['text'], $event['code'], $event['tone'], gmdate('z', $event['ts'])];
        $last = array_key_last($runs);
        if ($last !== null && $runs[$last]['same'] === $same) {
            $runs[$last]['count']++;
        } else {
            $runs[] = $event + ['same' => $same, 'count' => 1];
        }
    }
    $day = '';
    foreach ($runs as $event) {
        $d = gmdate('l, j F', $event['ts']);
        if ($d !== $day) {
            $body .= ($day === '' ? '' : '</ul>') . '<h3 class="day">' . e($d) . '</h3><ul class="lines">';
            $day = $d;
        }
        $body .= '<li class="' . e($event['tone']) . '"><span class="dot"></span><span class="line-text"><b>' . e($event['actor']['name']) . '</b> ' . e($event['text'])
            . ($event['code'] !== '' ? ' <code>' . e($event['code']) . '</code>' : '') . ($event['actor']['type'] === 'system' ? '' : ' <span class="muted">on ' . e($event['device_name']) . '</span>')
            . ($event['count'] > 1 ? ' <b class="times">' . $event['count'] . '×</b>' : '')
            . ($event['note'] !== '' ? '<small class="muted">' . e($event['note']) . '</small>' : '') . '</span><span class="muted when">' . ago($event['ts']) . '</span></li>';
    }
    $body .= '</ul>' . (count($feed['events']) > 1000 ? '<p class="muted">The newest 1,000. Narrow the filter for more.</p>' : '');
}
page('Activity', $body, true);
