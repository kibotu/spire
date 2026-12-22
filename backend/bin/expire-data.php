<?php
declare(strict_types=1);

// Delete history past its retention (spec 8/17). Open findings and open alerts are never deleted.
// Cron: daily. Usage: php bin/expire-data.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$deleted = (new Spire\Retention($db, $config))->expire();
foreach ($deleted as $table => $rows) {
    printf("%-22s %d\n", $table, $rows);
}