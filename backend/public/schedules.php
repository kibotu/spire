<?php
declare(strict_types=1);

// Schedules: what runs on a schedule, whether it ran, and when it is due again.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\Schedules;

[$config, $db] = portal();
$rows = (new Schedules($db))->all();

$body = '<h1>Schedules</h1>'
    . '<p class="muted">What runs on a schedule across your devices: failed jobs first, then jobs with no proof they ran, then the oldest run.</p>';
if ($rows !== []) {
    $body .= '<form class="filters"><input type="search" placeholder="Find a job" aria-label="Find a job" data-filter-tables></form>'
        . schedulesTable($rows, true)
        . '<p class="muted">cron only logs that a job started, not how it ended, so its result stays unknown. systemd timers and anacron do say. '
        . 'The next run of a cron spec is computed in the device’s own timezone.</p>';
} else {
    $body .= '<p class="empty">No schedules reported yet. The agent sends them hourly; an older agent needs an upgrade.</p>';
}

page('Schedules', $body, true);