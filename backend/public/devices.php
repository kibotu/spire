<?php
declare(strict_types=1);

// Devices: add one, give it a new token, or let it go.
require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/_layout.php';

[$config, $db] = portal();
$devices = $db->all('SELECT device_key, name, role, agent_version, last_seen_at, enabled FROM {p}devices ORDER BY enabled DESC, name');
$url = rtrim((string)$config->get('app.base_url', ''), '/');

$body = '<h1>Devices</h1>'
    . '<form class="filters" data-add-device><input name="name" required maxlength="80" placeholder="Name, for example Kitchen Pi" aria-label="Name"><input name="role" maxlength="40" placeholder="What is it for? (optional)" aria-label="Role"><button type="submit" class="primary">Add device</button></form>'
    . '<dialog data-token-dialog data-url="' . e($url) . '" data-version="' . e(Spire\Api::VERSION) . '"><h2>Set up <span data-name></span></h2>'
    . '<p>Run this on the device. It asks for the token.</p><pre data-command></pre><p><button type="button" data-copy-from="command">Copy command</button></p>'
    . '<p>The token, shown only this once:</p><pre data-token></pre><p><button type="button" data-copy-from="token">Copy token</button></p>'
    . '<form method="dialog"><button class="primary">Done</button></form></dialog>';
if ($devices === []) {
    $body .= '<p class="empty">No devices yet. Give the first one a name.</p>';
} else {
    $body .= '<div class="scroll"><table><thead><tr><th>Device</th><th>Agent</th><th>Heartbeat</th><th><span class="sr">Actions</span></th></tr></thead><tbody>';
    foreach ($devices as $d) {
        $on = (bool)$d['enabled'];
        $body .= '<tr' . ($on ? '' : ' class="removed"') . '><td><a href="/device.php?d=' . e(urlencode((string)$d['device_key'])) . '">' . e($d['name']) . '</a> <span class="muted">' . e($d['role']) . '</span><br><code>' . e($d['device_key']) . '</code></td>'
            . '<td>' . e($d['agent_version'] ?: '–') . '</td><td>' . ($on ? ago($d['last_seen_at'], 'never') : 'removed') . '</td><td class="row-actions">'
            . ($on ? '<button type="button" class="small" data-edit-role="' . e($d['device_key']) . '" data-label="' . e($d['name']) . '" data-role="' . e($d['role']) . '">Edit role</button> <button type="button" class="small" data-rotate="' . e($d['device_key']) . '" data-label="' . e($d['name']) . '">New token</button> <button type="button" class="small" data-remove="' . e($d['device_key']) . '" data-label="' . e($d['name']) . '">Remove</button>'
                : '<button type="button" class="small" data-purge="' . e($d['device_key']) . '" data-label="' . e($d['name']) . '">Delete its data</button>') . '</td></tr>';
    }
    $body .= '</tbody></table></div><p class="muted">Removing a device locks it out at once and keeps its history. Deleting its data cannot be undone.</p>';
}
page('Devices', $body, true);
