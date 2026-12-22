<?php
declare(strict_types=1);

// Apply pending migrations in name order, once each. Usage: php bin/migrate.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);
$applied = (new Spire\Migrator($db, dirname(__DIR__) . '/migrations'))->run();
echo $applied === [] ? "database up to date\n" : 'applied: ' . implode(', ', $applied) . "\n";