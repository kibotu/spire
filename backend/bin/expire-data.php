<?php
declare(strict_types=1);

// Deletes history past its age. Heartbeats already do this once a day; useful by hand.
// Usage: php bin/expire-data.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$deleted = (new Spire\Retention($db, $config))->expire();
foreach ($deleted as $table => $rows) {
    printf("%-22s %d\n", $table, $rows);
}
