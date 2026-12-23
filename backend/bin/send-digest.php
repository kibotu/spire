<?php
declare(strict_types=1);

// The daily digest (spec 10): open alerts, yesterday's recoveries, open findings.
// Cron: once a day, e.g. `30 7 * * *`. Where hosting has no cron, the piggyback
// in Api::handle runs the same maybe() - the digest_log guard makes a second run
// the same day a no-op. Usage: php bin/send-digest.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$out = (new Spire\Digest($db, new Spire\Mailer($config), $config))->maybe();
if ($out === null) {
    printf("digest for today already ran\n");
} elseif ($out) {
    printf("digest sent\n");
} else {
    printf("digest ran; mail refused - the row records that\n");
}
