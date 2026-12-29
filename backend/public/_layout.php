<?php
declare(strict_types=1);

// Shared by every portal page: the frame, the session check and the small building blocks.

use Spire\Overview;

function e(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Only our own pages: an open redirect after sign-in would make this a phishing helper. */
function safeNext(?string $next): string
{
    if ($next !== null && preg_match('#^/((device|activity|updates|schedules|devices)\.php(\?[A-Za-z0-9_.:=&%+-]*)?)?$#', $next)) {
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

/** Config and database for a signed-in page; everyone else goes to the login page. @return array{0: Spire\Config, 1: Spire\Db} */
function portal(): array
{
    $config = Spire\Config::load(dirname(__DIR__) . '/secrets.yml');
    $db = new Spire\Db($config);
    if ((new Spire\Sessions($db, $config))->token($_COOKIE[Spire\Sessions::COOKIE] ?? null) === null) {
        header('Location: /login.php?next=' . urlencode((string)($_SERVER['REQUEST_URI'] ?? '/')));
        exit;
    }
    return [$config, $db];
}

/** Query parameters as strings; ?a[]=x is never valid here. @return array<string,string> */
function query(): array
{
    return array_filter($_GET, 'is_string');
}

/** The body refreshes itself every minute when $live is set (assets/app.js). */
function page(string $title, string $body, bool $signedIn = false, bool $live = false): void
{
    $current = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
    $nav = ['index.php' => ['/', 'Home', 'home'], 'activity.php' => ['/activity.php', 'Activity', 'activity'], 'updates.php' => ['/updates.php', 'Updates', 'patched'], 'schedules.php' => ['/schedules.php', 'Schedules', 'clock'], 'devices.php' => ['/devices.php', 'Devices', 'device']];
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title><?= e($title) ?> · Spire</title>
<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/ui.css?v=<?= e(Spire\Api::VERSION) ?>">
<script src="/assets/theme.js?v=<?= e(Spire\Api::VERSION) ?>"></script>
</head>
<body>
<header class="top">
    <a class="brand" href="/"><img src="/assets/icon.svg" alt="" width="24" height="24">Spire</a>
    <?php if ($signedIn): ?>
    <nav aria-label="Main">
        <?php foreach ($nav as $file => [$href, $label, $icon]): ?>
        <a href="<?= e($href) ?>"<?= $file === $current ? ' aria-current="page"' : '' ?>><?= icon($icon) ?><span><?= e($label) ?></span></a>
        <?php endforeach; ?>
    </nav>
    <?php endif; ?>
    <div class="top-tools">
        <button type="button" class="icon-button" data-theme-toggle aria-label="Switch between day and night"><?= icon('theme') ?></button>
        <?php if ($signedIn): ?>
        <form method="post" action="/logout.php">
            <input type="hidden" name="csrf" value="<?= e($_COOKIE[Spire\Sessions::CSRF_COOKIE] ?? '') ?>">
            <button type="submit" class="icon-button" aria-label="Sign out"><?= icon('out') ?></button>
        </form>
        <?php endif; ?>
    </div>
</header>
<main<?= $live ? ' data-live' : '' ?>>
<?= $body ?>
</main>
<footer><a href="https://github.com/kibotu/spire/releases/tag/v<?= e(Spire\Api::VERSION) ?>">Spire v<?= e(Spire\Api::VERSION) ?></a></footer>
<?php if ($signedIn): ?>
<script src="/assets/d3.min.js"></script>
<script src="/assets/app.js?v=<?= e(Spire\Api::VERSION) ?>"></script>
<?php endif; ?>
</body>
</html>
<?php
}

/** Line icons, drawn in the current text color. */
function icon(string $name): string
{
    $paths = [
        'home' => '<path d="M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
        'activity' => '<path d="M3 6h18M3 12h12M3 18h7"/>',
        'patched' => '<path d="M12 4v11m0 0l-4-4m4 4l4-4M4 20h16"/>',
        'clock' => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/>',
        'device' => '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
        'running' => '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
        'access' => '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.500-1-8-4-8-9V6z"/>',
        'theme' => '<circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/>',
        'out' => '<path d="M14 4h5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-5M10 8l-4 4 4 4M6 12h10"/>',
        'ok' => '<path d="M5 13l4 4L19 7"/>',
        'todo' => '<path d="M12 7v6m0 4h.01"/>',
        'bad' => '<path d="M7 7l10 10M17 7L7 17"/>',
        'unknown' => '<path d="M9 9a3 3 0 1 1 4 2.800c-.7.4-1 .9-1 1.700m0 3.500h.01"/>',
        'person' => '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.500-6 8-6s8 2 8 6"/>',
        'stranger' => '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.500-6 8-6M17 15v3m0 3h.01"/>',
        'automation' => '<rect x="5" y="8" width="14" height="11" rx="2"/><path d="M12 8V4M9 13h.01M15 13h.01"/>',
        'system' => '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/>',
    ];
    return '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' . ($paths[$name] ?? '') . '</svg>';
}

/** A UTC database time as "3 hours ago"; the exact local time is in the tooltip (assets/app.js). */
function ago(int|string|null $at, string $never = 'never'): string
{
    if ($at === null || $at === '') {
        return e($never);
    }
    $ts = is_int($at) ? $at : (int)strtotime($at . (preg_match('/[Z+]/', $at) ? '' : ' UTC'));
    $s = time() - $ts;
    return '<time datetime="' . gmdate('Y-m-d\TH:i:s\Z', $ts) . '">' . e($s < 60 ? 'just now' : Overview::duration($s) . ' ago') . '</time>';
}

/** A UTC database time ahead as "in 3 hours"; one already due reads as past. */
function until(int|string|null $at, string $never = 'unknown'): string
{
    if ($at === null || $at === '') {
        return e($never);
    }
    $ts = is_int($at) ? $at : (int)strtotime($at . (preg_match('/[Z+]/', $at) ? '' : ' UTC'));
    $s = $ts - time();
    return $s <= 0 ? ago($at, $never) : '<time datetime="' . gmdate('Y-m-d\TH:i:s\Z', $ts) . '">in ' . e(Overview::duration($s)) . '</time>';
}

/** The round mark for ok, todo, bad and unknown. Shape and color, so it works without color. */
function mark(string $state): string
{
    $label = ['ok' => 'Fine', 'todo' => 'To do', 'bad' => 'Needs you now', 'unknown' => 'Unknown'][$state] ?? $state;
    return '<span class="mark ' . e($state) . '" role="img" aria-label="' . e($label) . '">' . icon($state) . '</span>';
}

/** @param array<string, array{state: string, text: string, detail: string}> $verdicts */
function verdictTiles(array $verdicts): string
{
    $links = ['patched' => 'Patched?', 'running' => 'Running?', 'access' => 'Hacked?'];
    $out = '<section class="verdicts" aria-label="The short answer">';
    foreach ($verdicts as $question => $v) {
        $out .= '<div class="verdict ' . e($v['state']) . '">' . mark($v['state']) . '<div><h2>' . e($links[$question]) . '</h2><p><b>' . e($v['text']) . '</b></p><p class="muted">' . e($v['detail']) . '</p></div></div>';
    }
    return $out . '</section>';
}

/** @param list<array<string,mixed>> $actions */
function actionList(array $actions, bool $named = true): string
{
    if ($actions === []) {
        return '<p class="all-good">' . mark('ok') . ' Nothing to do. Everything that can be done is done.</p>';
    }
    $out = '<ul class="actions scroll">';
    foreach ($actions as $a) {
        $url = '/device.php?d=' . urlencode((string)$a['device_key']);
        $command = str_starts_with($a['advice'], 'sudo ');
        $out .= '<li class="' . e($a['state']) . '">' . mark($a['state']) . '<div class="action-text"><p><b>' . e($a['title']) . '</b>'
            . ($named ? ' on <a href="' . e($url) . '">' . e($a['device_name']) . '</a>' : '') . ' <span class="muted">' . ago($a['since']) . '</span></p>'
            . '<p>' . e($a['detail']) . '</p>'
            . ($a['advice'] === '' ? '' : ($command
                ? '<p class="command"><code>' . e($a['advice']) . '</code><button type="button" class="small" data-copy="' . e($a['advice']) . '">Copy</button></p>'
                : '<p class="muted">' . e($a['advice']) . '</p>'))
            . '</div>'
            . ($a['alert_id'] === null ? '' : '<button type="button" data-acknowledge="' . (int)$a['alert_id'] . '">I know about this</button>')
            . '</li>';
    }
    return $out . '</ul>';
}

/** The d3 graph (assets/app.js). The same events are listed as text, so it is decoration for screen readers. */
function timeline(array $feed, array $lanes, string $label, string $more = ''): string
{
    return '<div class="timeline" data-timeline="' . e(json_encode(['from' => $feed['from'], 'to' => $feed['to'], 'lanes' => $lanes, 'marks' => $feed['marks']])) . '"'
        . ($more === '' ? '' : ' data-more="' . e($more) . '"') . ' role="img" aria-label="' . e($label) . '"></div>'
        . '<p class="legend" aria-hidden="true"><span class="normal">normal</span><span class="warn">worth a look</span><span class="bad">alarming</span><span class="quiet">routine</span></p>';
}

/** Range picker as links, so it works without JavaScript. */
function ranges(int $hours, string $path, array $query = []): string
{
    $out = '<div class="segments" role="group" aria-label="Time range">';
    foreach ([24 => '24 h', 168 => '7 days', 720 => '30 days'] as $h => $label) {
        $out .= '<a href="' . e($path . '?' . http_build_query(['hours' => $h] + $query)) . '"' . ($h === $hours ? ' aria-current="true"' : '') . '>' . e($label) . '</a>';
    }
    return $out . '</div>';
}

/** One bar per day: how much of it the device was heard from. */
function availabilityStrip(array $availability): string
{
    $out = '<svg class="strip" viewBox="0 0 ' . (count($availability['days']) * 4) . ' 16" preserveAspectRatio="none" role="img" aria-label="'
        . ($availability['percent'] === null ? 'Not monitored yet' : 'Reachable ' . $availability['percent'] . ' percent of the last ' . Overview::DAYS . ' days') . '">';
    foreach ($availability['days'] as $i => $day) {
        $p = $day['percent'];
        $class = $p === null ? 'none' : ($p >= 99 ? 'ok' : ($p >= 90 ? 'todo' : 'bad'));
        $out .= '<rect class="' . $class . '" x="' . ($i * 4) . '" y="0" width="3" height="16"><title>' . e($day['day'] . ': ' . ($p === null ? 'not monitored' : "$p %")) . '</title></rect>';
    }
    return $out . '</svg>';
}

/** @param list<array<string,mixed>> $groups as Activity::group() returns them */
function actorList(array $groups, bool $devices = true, int $openFirst = 2): string
{
    $types = ['person' => 'person', 'stranger' => 'failed to log in', 'automation' => 'automation', 'system' => 'the device itself'];
    $out = '';
    foreach ($groups as $i => $g) {
        $alarming = in_array($g['tone'], ['warn', 'bad'], true);
        $out .= '<details class="actor ' . e($g['tone']) . '" id="actor-' . e(substr(md5($g['key']), 0, 8)) . '"' . ($alarming || $i < $openFirst ? ' open' : '') . '><summary>'
            . '<span class="avatar ' . e($g['type']) . '">' . icon($g['type']) . '</span><span class="actor-name"><b>' . e($g['name']) . '</b> <span class="muted">' . e($types[$g['type']])
            . ($devices && $g['type'] !== 'system' ? ' on ' . e(implode(', ', $g['devices'])) : '') . '</span></span>'
            . ($alarming ? '<span class="pill ' . e($g['tone']) . '">' . ($g['tone'] === 'bad' ? 'alarming' : 'worth a look') . '</span>' : '')
            . '<span class="muted actor-count">' . e(Overview::count($g['count'], 'event')) . '</span></summary><ul class="lines scroll">';
        foreach ($g['lines'] as $line) {
            $out .= '<li class="' . e($line['tone']) . '"><span class="dot"></span><span class="line-text">' . e($line['text'])
                . ($line['code'] !== '' ? ' <code>' . e($line['code']) . '</code>' : '') . ($line['count'] > 1 ? ' <b class="times">' . (int)$line['count'] . '×</b>' : '')
                . ($line['note'] !== '' ? '<small class="muted">' . e($line['note']) . '</small>' : '') . '</span><span class="muted when">' . ago($line['last']) . '</span></li>';
        }
        $out .= '</ul></details>';
    }
    return $out;
}

/** @param list<array<string,mixed>> $rows pending updates of one device */
function pendingTable(array $rows): string
{
    $out = '<div class="scroll"><table data-filterable><thead><tr><th>Package</th><th>Installed</th><th>Available</th><th>Waiting since</th></tr></thead><tbody>';
    foreach ($rows as $p) {
        $out .= '<tr><td><code>' . e($p['package_name']) . '</code>' . ((int)$p['security'] === 1 ? ' <span class="pill warn">security</span>' : '') . '</td><td>' . e($p['installed'] ?: 'new') . '</td><td>' . e($p['available']) . '</td><td>' . ago($p['first_seen_at']) . '</td></tr>';
    }
    return $out . '</tbody></table></div>';
}

/**
 * Scheduled jobs, worst first (Schedules::all sorts them): a failed last run,
 * then a job with no proof it ever ran, then the oldest run. The device page
 * and the Schedules tab share this, so a job looks the same in both places.
 *
 * With $sortable the headers become sort controls and every row carries the
 * moments it answers with, so the page can sort and filter them client-side.
 *
 * @param list<array<string,mixed>> $rows
 */
function schedulesTable(array $rows, bool $withDevice = false, bool $sortable = false): string
{
    $heads = [];
    if ($withDevice) {
        $heads[] = 'Device';
    }
    // Result early: on a phone the first screenful must answer "did it run".
    foreach (['What runs', 'Schedule', 'Result', 'Last ran', 'Next run', 'As'] as $head) {
        $heads[] = $head;
    }
    $epoch = static fn(int|string|null $at): int => $at === null || $at === '' ? 0 : (int)strtotime((string)$at . ' UTC');

    $out = '<div class="scroll"><table' . ($sortable ? ' data-sortable' : '') . ' data-filterable><thead><tr>';
    foreach ($heads as $i => $head) {
        $out .= $sortable
            ? '<th data-sort="' . $i . '" aria-sort="none"><button type="button">' . e($head) . '</button></th>'
            : '<th>' . e($head) . '</th>';
    }
    $out .= '</tr></thead><tbody>';
    foreach ($rows as $s) {
        $command = (string)$s['command'];
        $what = match (true) {
            $command !== '' => '<code>' . e($command) . '</code>'
                . ($s['source'] !== '' && $s['source'] !== $command ? ' <small class="muted">' . e((string)$s['source']) . '</small>' : ''),
            $s['kind'] === 'pm2' => '<span class="muted">pm2 is installed, no processes</span>',
            $s['kind'] === 'at' => '<span class="muted">on the device: <code>at -c ' . e(substr((string)$s['job'], 3)) . '</code> shows its script</span>',
            default => '<span class="muted">—</span>',
        };
        $schedule = match ((string)$s['kind']) {
            'cron' => '<code>' . e((string)$s['schedule']) . '</code>',
            'at' => 'once',
            default => $s['schedule'] === '' ? '' : e((string)$s['schedule']),
        };
        $result = match ((string)($s['last_result'] ?? '')) {
            'ok' => mark('ok'),
            'error' => mark('bad'),
            default => $s['kind'] === 'pm2'
                ? '<span class="muted">—</span>'
                : '<span title="Nothing on the device proves how this one ended.">' . mark('unknown') . '</span>',
        };
        $failed = (string)($s['last_result'] ?? '') === 'error';
        $cells = [];
        if ($withDevice) {
            $cells[] = '<td><a href="/device.php?d=' . e(urlencode((string)$s['device_key'])) . '">' . e((string)$s['device_name']) . '</a></td>';
        }
        $cells[] = '<td>' . $what . '</td>';
        $cells[] = '<td><span class="pill">' . e((string)$s['kind']) . '</span> ' . ($schedule === '' ? '<span class="muted">—</span>' : $schedule) . '</td>';
        $cells[] = '<td data-sort="' . ($failed ? 2 : ((string)($s['last_result'] ?? '') === 'ok' ? 1 : 0)) . '">' . $result . '</td>';
        $cells[] = '<td data-sort="' . $epoch($s['last_run_at']) . '">' . ago($s['last_run_at']) . '</td>';
        $cells[] = '<td data-sort="' . $epoch($s['next_run_at']) . '">' . until($s['next_run_at']) . '</td>';
        $cells[] = '<td>' . ($s['run_as'] === '' ? '<span class="muted">—</span>' : e((string)$s['run_as'])) . '</td>';
        $out .= '<tr data-device="' . e((string)$s['device_key']) . '" data-kind="' . e((string)$s['kind']) . '"'
            . ' data-failed="' . ($failed ? '1' : '0') . '"'
            . ' data-next="' . ($epoch($s['next_run_at']) ?: '') . '"'
            . ' data-last="' . ($epoch($s['last_run_at']) ?: '') . '">' . implode('', $cells) . '</tr>';
    }
    return $out . '</tbody></table></div>';
}

/** When did this device last change, and can we trust the answer? */
function updateFacts(array $d): string
{
    return '<dl class="facts"><div><dt>Last update</dt><dd>' . ago($d['last_upgrade_at'], 'unknown') . '</dd></div><div><dt>Last full upgrade</dt><dd>' . ago($d['last_full_upgrade_at'], 'unknown')
        . '</dd></div><div><dt>Update job</dt><dd>' . ago($d['last_run_at'], 'unknown') . '</dd></div><div><dt>Package lists</dt><dd>' . ago($d['index_at'], 'unknown') . '</dd></div><div><dt>Reboot</dt><dd>' . ((int)$d['reboot_required'] === 1 ? 'needed' : ($d['updates_at'] === null ? 'unknown' : 'not needed')) . '</dd></div></dl>';
}
