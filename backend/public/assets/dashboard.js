// Live refresh for the portal: polls the summary endpoint every 30 seconds and updates
// every [data-live] element. Signed out (401) sends the page back to the login screen.
const POLL_MS = 30_000;

const KEYS = {
    'devices-online': (d) => d.devices.online,
    'devices-stale': (d) => d.devices.stale,
    'open-alerts': (d) => d.open_alerts,
    'open-findings': (d) => d.open_findings,
    'open-findings-fixable': (d) => d.open_findings_fixable + ' fixable',
    'critical-findings': (d) => d.critical_findings,
    'critical-findings-fixable': (d) => d.critical_findings_fixable + ' fixable',
    'resolved-findings': (d) => d.resolved_findings,
};

async function refresh() {
    try {
        const res = await fetch('/api/v1/admin/summary', { credentials: 'same-origin' });
        if (res.status === 401 || res.status === 302) {
            location.href = '/login.php?next=' + encodeURIComponent(location.pathname + location.search);
            return;
        }
        if (!res.ok) return;
        const data = await res.json();
        for (const el of document.querySelectorAll('[data-live]')) {
            const read = KEYS[el.dataset.live];
            if (read) {
                // Sub-lines (fixable counts) carry their text directly; cards have a <b>.
                const target = el.querySelector('b') ?? el;
                target.textContent = read(data);
            }
        }
    } catch {
        // Network hiccup: the next poll tries again.
    }
}

// Remove a device: confirm, then DELETE through the API (session cookie + CSRF echo).
document.querySelectorAll('[data-remove-device]').forEach((btn) => {
    btn.addEventListener('click', async () => {
        const key = btn.dataset.removeDevice;
        if (!confirm('Remove ' + key + '? It stops reporting and its token is revoked. Its data stays for the record.')) return;
        const csrfCookie = document.cookie.split('; ').find((c) => c.startsWith('spire_csrf='));
        const csrf = csrfCookie ? csrfCookie.split('=')[1] : '';
        const res = await fetch('/api/v1/admin/devices/' + encodeURIComponent(key), {
            method: 'DELETE',
            headers: { 'X-CSRF-Token': csrf },
            credentials: 'same-origin',
        });
        if (res.status === 204) {
            location.href = '/'; // the device has left the list; go back to the overview
        } else if (res.status === 401 || res.status === 302) {
            location.href = '/login.php';
        } else {
            alert('Removal failed (HTTP ' + res.status + ').');
        }
    });
});

refresh();
setInterval(refresh, POLL_MS);