<?php
declare(strict_types=1);

// Schedules: what runs on a schedule, whether it ran, and when it is due again.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\Schedules;

[$config, $db] = portal();
$rows = (new Schedules($db))->all();

$devices = $kinds = [];
foreach ($rows as $row) {
    $devices[$row['device_key']] = (string)$row['device_name'];
    $kinds[(string)$row['kind']] = true;
}
asort($devices);
// The mechanisms in the order a schedule is usually set up.
$kindOrder = ['cron', 'anacron', 'timer', 'at', 'pm2'];

$body = '<h1>Schedules</h1>'
    . '<p class="muted">What runs on a schedule across your devices: failed jobs first, then jobs with no proof they ran, then the oldest run. '
    . 'Click a column to sort it; the filters narrow the list.</p>';
if ($rows !== []) {
    $body .= '<form class="filters" data-filters>'
        . '<input type="search" placeholder="Find a job" aria-label="Find a job">'
        . '<label>Device <select data-filter="device" aria-label="Narrow by device">'
        . '<option value="">All devices</option>';
    foreach ($devices as $key => $name) {
        $body .= '<option value="' . e($key) . '">' . e($name) . '</option>';
    }
    $body .= '</select></label>'
        . '<label>Type <select data-filter="kind" aria-label="Narrow by kind">'
        . '<option value="">All kinds</option>';
    foreach ($kindOrder as $kind) {
        if (isset($kinds[$kind])) {
            $body .= '<option value="' . e($kind) . '">' . e($kind) . '</option>';
        }
    }
    $body .= '</select></label>'
        . '<label>Show <select data-filter="show" aria-label="Narrow by what the row answers">'
        . '<option value="">Everything</option>'
        . '<option value="failed">Failed last</option>'
        . '<option value="future">Future schedules</option>'
        . '<option value="past">Past runs</option>'
        . '</select></label>'
        . '</form>'
        . schedulesTable($rows, true, true)
        . '<p class="empty" data-no-matches hidden>No jobs match these filters.</p>'
        . '<p class="muted">cron only logs that a job started, not how it ended, so its result stays unknown. systemd timers and anacron do say. '
        . 'The next run of a cron spec is computed in the device’s own timezone.</p>';
} else {
    $body .= '<p class="empty">No schedules reported yet. The agent sends them hourly; an older agent needs an upgrade.</p>';
}

page('Schedules', $body, true);