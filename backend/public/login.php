<?php
declare(strict_types=1);

// Portal sign-in: the ONE admin account from secrets.yml (production.admin_email + admin_password_hash).
// A small one-time cookie guards the form against cross-site submissions (login CSRF).

$root = dirname(__DIR__); // public/ sits directly under the app root
require $root . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Config, Db, Sessions, Audit, Cookies, LoginGuard, Request};

$config = Config::load($root . '/secrets.yml');
$db = new Db($config);
$sessions = new Sessions($db, $config);
$audit = new Audit($db);
$loginGuard = new LoginGuard($config, $db);
$ip = Request::clientIp(
    (string)($_SERVER['REMOTE_ADDR'] ?? ''),
    isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? (string)$_SERVER['HTTP_X_FORWARDED_FOR'] : null,
    $config->trustedProxies(),
);

$next = safeNext(isset($_REQUEST['next']) ? (string)$_REQUEST['next'] : null);
$error = '';
$messages = [
    'invalid' => 'Email or password is wrong.',
    'slow_down' => 'Too many failed attempts. Try again later.',
    'disabled' => 'Password-less sign-in is off on this site.',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // The form echoes the guard cookie; without it the POST did not come from our page.
    $guard = (string)($_COOKIE['spire_login_guard'] ?? '');
    $posted = (string)($_POST['guard'] ?? '');
    if ($guard === '' || !hash_equals($guard, $posted)) {
        $error = 'invalid';
    } elseif ($loginGuard->throttled($ip)) {
        $error = 'slow_down';
    } else {
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $adminEmail = strtolower((string)$config->get('production.admin_email', ''));
        $hash = (string)$config->get('production.admin_password_hash', '');
        // Always run the hash check when configured: the timing no longer reveals
        // whether the email matches. A wrong email and a wrong password look the same.
        $passwordOk = $hash !== '' && password_verify($password, $hash);
        if ($passwordOk && $adminEmail !== '' && strtolower($email) === $adminEmail) {
            $loginGuard->recordSuccess($ip); // a working login clears the failure counters
            $session = $sessions->create($_SERVER['HTTP_USER_AGENT'] ?? null, $_COOKIE[Sessions::COOKIE] ?? null);
            $audit->write('admin', 'login.ok', $email);
            foreach ($sessions->loginCookies($session, is_https($config)) as $cookie) {
                header('Set-Cookie: ' . $cookie, false);
            }
            header('Location: ' . $next, false);
            exit;
        }
        $loginGuard->recordFailure($ip);
        $audit->write('admin', 'login.failed', mb_substr($email, 0, 80));
        $error = 'invalid';
    }
} elseif (isset($_GET['error']) && is_string($_GET['error']) && isset($messages[$_GET['error']])) {
    // Only keys we already know: the query string never becomes the message.
    $error = $_GET['error'];
}

// Fresh guard cookie for the form (or after a failed attempt): random, short-lived, not HttpOnly.
$guardValue = bin2hex(random_bytes(16));
header('Set-Cookie: ' . Cookies::set('spire_login_guard', $guardValue, 600, is_https($config), '/', httpOnly: false));

$body = '<div class="login-card">'
    . '<h2>Sign in</h2>'
    . ($error !== '' ? '<p class="form-error">' . e($messages[$error] ?? 'Sign-in failed.') . '</p>' : '')
    . '<form method="post" action="/login.php">'
    . '<input type="hidden" name="guard" value="' . e($guardValue) . '">'
    . ($next !== '/' ? '<input type="hidden" name="next" value="' . e($next) . '">' : '')
    . '<label>Email<br><input type="email" name="email" required autocomplete="username" value="' . e((string)($_POST['email'] ?? '')) . '"></label>'
    . '<label>Password<br><input type="password" name="password" required autocomplete="current-password"></label>'
    . '<button type="submit" class="btn">Sign in</button>'
    . '</form>'
    . ((string)$config->get('app.environment') === 'local' ? '<p class="muted">Local mirror: <a href="/dev-login.php">dev-login.php</a> signs in without a password.</p>' : '')
    . '</div>';

page('Sign in', $body);