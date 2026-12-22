// Findings table (device.php): search, severity chips, hide-no-fix, click-to-sort.
// The server renders the rows and their data-* attributes; everything here is DOM.
// Without JS the full table still renders — this only ever takes rows away.
(() => {
    const table = document.querySelector('table[data-findings]');
    if (!table) return;
    const tbody = table.querySelector('tbody');
    const rows = Array.from(tbody.querySelectorAll('tr'));
    const search = document.querySelector('[data-findings-search]');
    const sevBoxes = Array.from(document.querySelectorAll('[data-findings-severity]'));
    const hideFixed = document.querySelector('[data-findings-hidefixed]');
    const count = document.querySelector('[data-findings-count]');
    const empty = document.querySelector('[data-findings-empty]');

    const RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };
    // First click on a column takes its default direction; later clicks flip it.
    // Most-valuable-first: scores, counts and dates descending, names ascending.
    const DEFAULT_DIR = { severity: 'descending', package: 'ascending', installed: 'ascending', fixed: 'descending', cves: 'descending', cvss: 'descending', first: 'descending' };

    function apply() {
        const q = search.value.trim().toLowerCase();
        const on = new Set(sevBoxes.filter((b) => b.checked).map((b) => b.value));
        let shown = 0, cves = 0;
        for (const tr of rows) {
            const d = tr.dataset;
            const visible = on.has(d.severity) && (!hideFixed.checked || d.fixable === '1') && (q === '' || d.search.includes(q));
            tr.hidden = !visible;
            if (visible) { shown++; cves += Number(d.cves); }
        }
        count.textContent = shown + ' of ' + rows.length + ' rows · ' + cves + (cves === 1 ? ' CVE' : ' CVEs');
        empty.hidden = shown > 0;
    }

    function value(tr, key) {
        const d = tr.dataset;
        if (key === 'severity') return RANK[d.severity] ?? 0;
        if (key === 'cvss') return d.cvss === '' ? -1 : Number(d.cvss);
        if (key === 'cves') return Number(d.cves);
        return d[key]; // package, installed, fixed, first — plain strings compare fine
    }

    const headers = Array.from(table.querySelectorAll('th[data-sort]'));
    for (const th of headers) {
        th.addEventListener('click', () => {
            const current = th.getAttribute('aria-sort');
            const dir = current === null ? DEFAULT_DIR[th.dataset.sort] : (current === 'descending' ? 'ascending' : 'descending');
            rows.sort((a, b) => {
                const x = value(a, th.dataset.sort), y = value(b, th.dataset.sort);
                const cmp = typeof x === 'number' || typeof y === 'number' ? Number(x) - Number(y) : String(x).localeCompare(String(y));
                return dir === 'ascending' ? cmp : -cmp;
            });
            for (const tr of rows) tbody.append(tr); // sort all rows; hidden stays hidden
            th.setAttribute('aria-sort', dir);
            for (const other of headers) if (other !== th) other.removeAttribute('aria-sort');
        });
    }

    search.addEventListener('input', apply);
    for (const b of sevBoxes) b.addEventListener('change', apply);
    hideFixed.addEventListener('change', apply);
    apply();
})();
