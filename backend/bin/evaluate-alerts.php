<?php
declare(strict_types=1);

// Evaluate every alert rule once (stale devices, failed services). Cron: every minute, or rely
// on the piggyback in Api::handle where hosting has no cron. Usage: php bin/evaluate-alerts.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$result = (new Spire\Alerts($db, new Spire\Mailer($config), $config))->evaluate();
printf("opened: %d, resolved: %d\n", $result['opened'], $result['resolved']);