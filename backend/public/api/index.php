<?php
declare(strict_types=1);

// Front controller. Code and secrets live one level above public/, never inside it.
$root = dirname(__DIR__, 2);
require $root . '/vendor/autoload.php';

use Spire\{Api, Config, Db, Request, Response};

try {
    $config = Config::load($root . '/secrets.yml');
    (new Api($config, new Db($config), $root . '/migrations'))->handle(Request::fromGlobals(Api::BASE))->send();
} catch (\Throwable $e) {
    error_log((string)$e);
    (new Response(503, ['error' => ['code' => 'unavailable', 'message' => 'Service unavailable.']]))->send();
}