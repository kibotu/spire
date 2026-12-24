<?php
declare(strict_types=1);

// Updates: is everything installed that can be? What cannot be fixed yet stays one quiet line.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

use Spire\{Findings, Overview};

[$config, $db] = portal();
$fleet = (new Overview($db))->fleet();
$verdict = $fleet['verdicts']['patched'];

$pending = [];
foreach ($db->all('SELECT device_id, package_name, installed, available, security, first_seen_at FROM {p}pending_updates ORDER BY security DESC, package_name') as $row) {
    $pending[$row['device_id']][] = $row;
}

$body = '<h1>' . e($verdict['text']) . '</h1>';
if ($pending !== []) {
    $body .= '<form class="filters"><input type="search" placeholder="Find a package" aria-label="Find a package" data-filter-tables></form>';
}
// What needs you comes first.
$rank = ['bad' => 0, 'todo' => 1, 'unknown' => 2, 'ok' => 3];
usort($fleet['devices'], static fn(array $a, array $b): int => [$rank[$a['patched']['state']], $a['name']] <=> [$rank[$b['patched']['state']], $b['name']]);
foreach ($fleet['devices'] as $d) {
    $body .= '<section class="panel"><div class="section-head"><h2>' . mark($d['patched']['state']) . ' <a href="/device.php?d=' . e(urlencode((string)$d['device_key'])) . '">' . e($d['name']) . '</a></h2><span>' . e($d['patched']['text']) . '</span></div>'
        . updateFacts($d) . (isset($pending[$d['id']]) ? pendingTable($pending[$d['id']]) : '') . '</section>';
}
if ($fleet['devices'] === []) {
    $body .= '<p class="empty">No devices yet. <a href="/devices.php">Add one</a>.</p>';
}

$waiting = array_sum(array_map(static fn(array $d): int => $d['cves']['waiting'], $fleet['devices']));
$fixable = array_sum(array_map(static fn(array $d): int => $d['cves']['fixable'], $fleet['devices']));
$scanned = array_filter($fleet['devices'], static fn(array $d): bool => $d['cves']['scanned']);
if ($scanned !== []) {
    $body .= '<section><h2>Known vulnerabilities</h2><p>'
        . ($fixable === 0 ? 'None that an update would fix today.' : e(Overview::count($fixable, 'vulnerability goes', 'vulnerabilities go')) . ' away with the updates above.') . '</p>';
    if ($waiting > 0) {
        $groups = Findings::group((new Findings($db))->findings(['limit' => 500])['items']);
        $body .= '<details><summary>' . e(number_format($waiting)) . ' more have no update for your systems yet. There is nothing to do about them.</summary>'
            . '<p class="muted">The most severe ones, for the curious. Your distribution ships a fix when there is one, and Spire tells you then. <a href="/api/v1/admin/trivy/report.md?limit=20000">Download the full list</a></p>'
            . '<div class="scroll"><table><thead><tr><th>Severity</th><th>Package</th><th>Device</th><th>Vulnerabilities</th></tr></thead><tbody>';
        foreach (array_slice($groups, 0, 100) as $g) {
            $body .= '<tr><td>' . e(strtolower((string)$g['severity'])) . '</td><td><code>' . e($g['package_name']) . '</code> ' . e($g['installed_version']) . '</td><td>' . e($g['device_key']) . '</td><td>'
                . (preg_match('#^https?://#', (string)$g['url']) ? '<a href="' . e($g['url']) . '" rel="noreferrer noopener">' . e($g['vulnerabilities'][0]) . '</a>' : e($g['vulnerabilities'][0]))
                . (count($g['vulnerabilities']) > 1 ? ' and ' . (count($g['vulnerabilities']) - 1) . ' more' : '') . '</td></tr>';
        }
        $body .= '</tbody></table></div></details>';
    }
    $body .= '</section>';
}
page('Updates', $body, true);
