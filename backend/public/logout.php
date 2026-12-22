<?php
declare(strict_types=1);

// Sign out: the session dies server-side, the cookies go with it.

$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Config, Db, Sessions, Audit};

$config = Config::load($root . '/secrets.yml');
$db = new Db($config);
$sessions = new Sessions($db, $config);

$token = (string)($_COOKIE[Sessions::COOKIE] ?? '');
if ($token !== '' && $sessions->token($token) !== null) {
    $sessions->destroy($token);
    (new Audit($db))->write('admin', 'logout.ok');
}
foreach ($sessions->logoutCookies(is_https()) as $cookie) {
    header('Set-Cookie: ' . $cookie, false);
}
header('Location: /login.php', false);
exit;