<?php
declare(strict_types=1);

// Sign out: the session dies server-side, the cookies go with it.
// POST + CSRF so a cross-site image or link cannot end the session.

$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Config, Db, Sessions, Audit};

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Method Not Allowed';
    exit;
}

$config = Config::load($root . '/secrets.yml');
$db = new Db($config);
$sessions = new Sessions($db, $config);

$token = (string)($_COOKIE[Sessions::COOKIE] ?? '');
$live = $sessions->token($token);
$csrf = (string)($_POST['csrf'] ?? '');
if ($live === null || !$sessions->csrfValid($live, $csrf)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Forbidden';
    exit;
}
$sessions->destroy($token);
(new Audit($db))->write('admin', 'logout.ok');
foreach ($sessions->logoutCookies(is_https($config)) as $cookie) {
    header('Set-Cookie: ' . $cookie, false);
}
header('Location: /login.php', false);
exit;