<?php
declare(strict_types=1);

// Evaluates every alert rule once. Heartbeats already do this, so cron is optional: it covers the
// one case they cannot, every device going silent at once. Cron: * * * * *

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$result = (new Spire\Alerts($db, new Spire\Mailer($config), $config))->evaluate();
printf("opened: %d, resolved: %d\n", $result['opened'], $result['resolved']);
