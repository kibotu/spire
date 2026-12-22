<?php
declare(strict_types=1);

// Local development only: signs in as the admin without a password (production has no such route).
// Same recipe as the reference project's dev-login; refuses unless app.environment is local.

$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';

use Spire\{Config, Db, Sessions};

$config = Config::load($root . '/secrets.yml');
if ((string)$config->get('app.environment') !== 'local') {
    header('Location: /login.php?error=disabled', false);
    exit;
}

$db = new Db($config);
$sessions = new Sessions($db, $config);
$session = $sessions->create('Spire dev-login', $_COOKIE[Sessions::COOKIE] ?? null);
foreach ($sessions->loginCookies($session, false) as $cookie) {
    header('Set-Cookie: ' . $cookie, false);
}
header('Location: /', false);
exit;