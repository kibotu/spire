<?php
declare(strict_types=1);

// Shared chrome for the portal pages. The footer always carries the version (product requirement).

function e(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Only our own pages: an open redirect after sign-in would make this a phishing helper. */
function safeNext(?string $next): string
{
    if ($next !== null && preg_match('#^/(device\.php\?d=[A-Za-z0-9_-]+|timeline\.php(\?[A-Za-z0-9_.=&%-]*)?)?/?$#', $next) && !str_contains($next, '//')) {
        return $next;
    }
    return '/';
}

// Direct TLS counts; a trusted proxy's X-Forwarded-Proto counts only when configured.
function is_https(Spire\Config $config): bool
{
    return Spire\Request::isHttps(
        !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        isset($_SERVER['HTTP_X_FORWARDED_PROTO']) ? (string)$_SERVER['HTTP_X_FORWARDED_PROTO'] : null,
        (string)($_SERVER['REMOTE_ADDR'] ?? ''),
        $config->trustedProxies(),
    );
}

/** Redirects to the login page when no live session cookie is present. */
function require_session(Spire\Config $config, Spire\Db $db): Spire\Sessions
{
    $sessions = new Spire\Sessions($db, $config);
    if ($sessions->token($_COOKIE[Spire\Sessions::COOKIE] ?? null) === null) {
        header('Location: /login.php?next=' . urlencode((string)($_SERVER['REQUEST_URI'] ?? '/')));
        exit;
    }
    return $sessions;
}

function page(string $title, string $body, bool $signedIn = false): void
{
    $version = Spire\Api::VERSION;
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title><?= e($title) ?> · Spire</title>
<link rel="stylesheet" href="/assets/ui.css">
</head>
<body>
<header class="top">
    <a class="brand" href="/">Spire</a>
    <?php if ($signedIn): ?>
    <nav>
        <a href="/">Overview</a>
        <a href="/timeline.php">Timeline</a>
        <span class="spacer"></span>
        <form method="post" action="/logout.php">
            <input type="hidden" name="csrf" value="<?= e($_COOKIE[Spire\Sessions::CSRF_COOKIE] ?? '') ?>">
            <button type="submit">Sign out</button>
        </form>
    </nav>
    <?php endif; ?>
</header>
<main>
<?= $body ?>
</main>
<footer>
    Spire v<?= e($version) ?> · self-hosted observability · <a href="/api/v1/health">API health</a>
</footer>
<?php if ($signedIn): ?>
<script src="/assets/dashboard.js"></script>
<?php endif; ?>
</body>
</html>
<?php
}

function stateBadge(bool|int|string $online): string
{
    return $online ? '<span class="badge ok">online</span>' : '<span class="badge bad">offline</span>';
}

function severityBadge(string $severity): string
{
    $class = match ($severity) {
        'critical', 'CRITICAL' => 'bad',
        'error', 'ERROR', 'HIGH' => 'warn',
        default => 'muted',
    };
    return '<span class="badge ' . $class . '">' . e($severity) . '</span>';
}