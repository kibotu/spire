<?php
declare(strict_types=1);

// One value from secrets.yml — the single source of truth. Same rules as Config:
// SPIRE_ENV=local overlays the local: block, base64: values are decoded.
// Usage: php bin/secret.php <path>   e.g. php bin/secret.php production.service_key

require dirname(__DIR__) . '/vendor/autoload.php';

$path = $argv[1] ?? '';
if ($path === '') {
    fwrite(STDERR, "usage: php bin/secret.php <path>\n");
    exit(2);
}

$config = Spire\Config::load();
$value = $config->get($path);
if ($value === null) {
    fwrite(STDERR, "no such key: $path\n");
    exit(1);
}
echo $config->key($path);