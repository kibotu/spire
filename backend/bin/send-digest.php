<?php
declare(strict_types=1);

// Sends today's digest unless it already went out or it is not time yet (digest.hour_utc).
// Heartbeats already do this; useful by hand. Usage: php bin/send-digest.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$out = (new Spire\Digest($db, new Spire\Mailer($config), $config))->maybe();
if ($out === null) {
    printf("not time yet, or already done today\n");
} elseif ($out) {
    printf("digest sent\n");
} else {
    printf("nothing to say today, or mail refused it\n");
}
