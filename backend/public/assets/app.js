// Everything interactive in the portal. The pages work without it; this adds the
// graphs, live refresh, filtering while you type, and the buttons that write.

const csrf = () => document.cookie.match(/(?:^|; )spire_csrf=([^;]*)/)?.[1] ?? '';

async function api(method, path, body) {
  const response = await fetch('/api/v1' + path, {
    method,
    credentials: 'same-origin',
    headers: { 'X-CSRF-Token': decodeURIComponent(csrf()), 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401) location.reload();
  const data = response.status === 204 ? null : await response.json();
  if (!response.ok) throw new Error(data?.error?.message ?? 'That did not work.');
  return data;
}

// ---- time ---------------------------------------------------------------------

function localTimes(root) {
  const format = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  for (const time of root.querySelectorAll('time')) time.title = format.format(new Date(time.dateTime));
}

// ---- the timeline -----------------------------------------------------------------

const tip = document.createElement('div');
tip.className = 'tip';
tip.hidden = true;
document.body.append(tip);

function showTip(event, title, text) {
  tip.replaceChildren(Object.assign(document.createElement('b'), { textContent: title }), document.createElement('br'), text);
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(event.clientX - box.width / 2, innerWidth - box.width - 8)) + 'px';
  tip.style.top = (event.clientY - box.height - 14 < 8 ? event.clientY + 18 : event.clientY - box.height - 14) + 'px';
}

function drawTimeline(node) {
  const { from, to, lanes, marks } = JSON.parse(node.dataset.timeline);
  const width = node.clientWidth;
  const narrow = width < 560;
  const row = narrow ? 46 : 38;
  const left = narrow ? 8 : Math.min(150, 24 + 7.5 * d3.max(lanes, (l) => l.length));
  const height = lanes.length * row + 26;
  const x = d3.scaleTime([from * 1000, to * 1000], [left + 10, width - 14]);
  const y = d3.scalePoint(lanes, [row / 2 + (narrow ? 7 : 0), lanes.length * row - row / 2 + (narrow ? 7 : 0)]);
  const radius = (n) => Math.min(11, 3.5 + 1.6 * Math.log2(n));
  const order = ['quiet', 'normal', 'warn', 'bad']; // alarming dots on top

  const svg = d3.create('svg').attr('width', width).attr('height', height);
  svg.append('g').attr('class', 'grid').selectAll('line').data(lanes).join('line')
    .attr('x1', left).attr('x2', width).attr('y1', y).attr('y2', y);
  // On a phone the names sit above their line, because there is no room beside it.
  svg.append('g').attr('class', 'lanes').selectAll('text').data(lanes).join('text')
    .attr('x', narrow ? 2 : 0).attr('y', (l) => y(l) + (narrow ? -13 : 4)).text((l) => (l.length > 18 ? l.slice(0, 17) + '…' : l));
  svg.append('g').attr('class', 'axis').attr('transform', `translate(0,${height - 22})`)
    .call(d3.axisBottom(x).ticks(narrow ? 4 : 8).tickSizeOuter(0));

  const time = new Intl.DateTimeFormat(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  svg.append('g').selectAll('circle')
    .data(marks.filter((m) => lanes.includes(m.lane)).sort((a, b) => order.indexOf(a.tone) - order.indexOf(b.tone)))
    .join('circle')
    .attr('class', (m) => m.tone).attr('cx', (m) => x(m.t * 1000)).attr('cy', (m) => y(m.lane)).attr('r', (m) => Math.max(radius(m.n), m.tone === 'bad' ? 6 : 0))
    .on('pointerenter pointermove', (event, m) => showTip(event, time.format(m.t * 1000), m.n > 1 ? `${m.label}, and ${m.n - 1} more` : m.label))
    .on('pointerleave', () => { tip.hidden = true; })
    .on('click', () => { if (node.dataset.more) location.href = node.dataset.more; });
  node.replaceChildren(svg.node());
}

function drawSpark(node) {
  const { points, max, unit } = JSON.parse(node.dataset.spark);
  const width = node.clientWidth;
  const height = 48;
  const x = d3.scaleLinear(d3.extent(points, (p) => p[0]), [1, width - 1]);
  const y = d3.scaleLinear([0, max ?? Math.max(1, d3.max(points, (p) => p[1]) * 1.2)], [height - 1, 3]);
  const svg = d3.create('svg').attr('width', width).attr('height', height);
  svg.append('path').attr('class', 'area').attr('d', d3.area((p) => x(p[0]), height, (p) => y(p[1]))(points));
  svg.append('path').attr('class', 'line').attr('d', d3.line((p) => x(p[0]), (p) => y(p[1]))(points));
  const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
  svg.on('pointermove', (event) => {
    const p = points[d3.bisector((q) => q[0]).center(points, x.invert(d3.pointer(event)[0]))];
    showTip(event, `${p[1]} ${unit}`, time.format(p[0] * 1000));
  }).on('pointerleave', () => { tip.hidden = true; });
  node.replaceChildren(svg.node());
}

function draw(root = document) {
  tip.hidden = true;
  localTimes(root);
  root.querySelectorAll('[data-timeline]').forEach(drawTimeline);
  root.querySelectorAll('[data-spark]').forEach(drawSpark);
}

let resizing;
let lastWidth = innerWidth;
addEventListener('resize', () => {
  if (innerWidth === lastWidth) return; // a phone's address bar only changes the height
  lastWidth = innerWidth;
  clearTimeout(resizing);
  resizing = setTimeout(draw, 150);
});

// ---- live refresh --------------------------------------------------------------------

async function refresh() {
  const main = document.querySelector('main[data-live]');
  if (!main || document.hidden || getSelection()?.toString()) return;
  const response = await fetch(location.href, { credentials: 'same-origin' });
  if (response.redirected) return location.reload(); // signed out meanwhile
  if (!response.ok) return;
  const fresh = new DOMParser().parseFromString(await response.text(), 'text/html').querySelector('main');
  // Keep what the reader opened, closed or scrolled to.
  for (const now of main.querySelectorAll('details[id]')) {
    const next = fresh.querySelector('#' + CSS.escape(now.id));
    if (next) next.open = now.open;
  }
  const scrolls = [...main.querySelectorAll('.scroll')].map((el) => el.scrollTop);
  main.replaceChildren(...fresh.childNodes);
  main.querySelectorAll('.scroll').forEach((el, i) => { el.scrollTop = scrolls[i] ?? 0; });
  draw(main);
}
setInterval(() => refresh().catch(() => {}), 60_000);

// ---- filters ----------------------------------------------------------------------------

const auto = document.querySelector('form[data-autosubmit]');
if (auto) {
  auto.addEventListener('change', () => auto.requestSubmit());
  auto.addEventListener('submit', () => {
    for (const field of auto.elements) if (field.value === '') field.disabled = true; // short, shareable links
  });
}
document.querySelector('[data-filter-tables]')?.addEventListener('input', (event) => {
  const wanted = event.target.value.trim().toLowerCase();
  for (const row of document.querySelectorAll('table[data-filterable] tbody tr')) row.hidden = !row.textContent.toLowerCase().includes(wanted);
});
document.querySelector('form.filters:not([method])')?.addEventListener('submit', (event) => event.preventDefault());

// ---- schedule filters and sorting ---------------------------------------------------------

// The Schedules table arrives ordered by value. Narrow it here, sort it there.
for (const form of document.querySelectorAll('form[data-filters]')) {
  const table = form.nextElementSibling?.querySelector('table');
  if (!table) continue;
  const apply = () => {
    const wanted = (form.querySelector('input[type="search"]')?.value ?? '').trim().toLowerCase();
    const pick = Object.fromEntries([...form.querySelectorAll('select[data-filter]')].map((s) => [s.dataset.filter, s.value]));
    let shown = 0;
    for (const row of table.tBodies[0].rows) {
      let ok = !wanted || row.textContent.toLowerCase().includes(wanted);
      ok = ok && (!pick.device || row.dataset.device === pick.device);
      ok = ok && (!pick.kind || row.dataset.kind === pick.kind);
      if (pick.show === 'failed') ok = ok && row.dataset.failed === '1';
      if (pick.show === 'future') ok = ok && row.dataset.next !== '';
      if (pick.show === 'past') ok = ok && row.dataset.last !== '';
      row.hidden = !ok;
      shown += ok ? 1 : 0;
    }
    const none = document.querySelector('[data-no-matches]');
    if (none) none.hidden = shown > 0;
  };
  form.addEventListener('input', apply);
  form.addEventListener('change', apply);
  apply();
}

for (const table of document.querySelectorAll('table[data-sortable]')) {
  for (const head of table.querySelectorAll('th[data-sort]')) {
    head.querySelector('button')?.addEventListener('click', () => {
      const column = Number(head.dataset.sort);
      const down = head.getAttribute('aria-sort') === 'ascending';
      for (const other of table.querySelectorAll('th[aria-sort]')) other.setAttribute('aria-sort', 'none');
      head.setAttribute('aria-sort', down ? 'descending' : 'ascending');
      const value = (row) => {
        const cell = row.cells[column];
        const raw = (cell.dataset.sort ?? cell.textContent).trim();
        return raw !== '' && !Number.isNaN(Number(raw)) ? Number(raw) : raw.toLowerCase();
      };
      const rows = [...table.tBodies[0].rows].sort((a, b) => {
        const x = value(a), y = value(b);
        return (x < y ? -1 : x > y ? 1 : 0) * (down ? -1 : 1);
      });
      for (const row of rows) table.tBodies[0].append(row);
    });
  }
}

// ---- buttons ------------------------------------------------------------------------------

async function copy(button, text) {
  await navigator.clipboard.writeText(text);
  const label = button.textContent;
  button.textContent = 'Copied';
  setTimeout(() => { button.textContent = label; }, 1500);
}

function showToken(name, { device_key: key, token }) {
  const dialog = document.querySelector('[data-token-dialog]');
  const { url, version } = dialog.dataset;
  dialog.querySelector('[data-name]').textContent = name;
  dialog.querySelector('[data-token]').textContent = token;
  dialog.querySelector('[data-command]').textContent =
    `curl -fsSL https://github.com/kibotu/spire/archive/refs/tags/v${version}.tar.gz | tar xz -C /tmp\nsudo sh /tmp/spire-${version}/agent/install.sh --url ${url} --device ${key}`;
  dialog.addEventListener('close', () => location.reload(), { once: true });
  dialog.showModal();
}

const actions = {
  acknowledge: async (button) => { await api('POST', `/admin/alerts/${button.dataset.acknowledge}/acknowledge`); location.reload(); },
  editRole: async (button) => {
    const role = prompt(`What is ${button.dataset.label} for? Empty clears it.`, button.dataset.role);
    if (role === null) return;
    await api('POST', `/admin/devices/${button.dataset.editRole}/role`, { role });
    location.reload();
  },
  copy: (button) => copy(button, button.dataset.copy),
  copyFrom: (button) => copy(button, document.querySelector(`[data-${button.dataset.copyFrom}]`).textContent),
  rotate: async (button) => {
    if (confirm(`Give ${button.dataset.label} a new token? The current one stops working at once.`)) showToken(button.dataset.label, await api('POST', `/admin/devices/${button.dataset.rotate}/rotate`));
  },
  remove: async (button) => {
    if (confirm(`Remove ${button.dataset.label}? It can no longer report. Its history stays.`)) { await api('DELETE', `/admin/devices/${button.dataset.remove}`); location.reload(); }
  },
  purge: async (button) => {
    if (confirm(`Delete everything about ${button.dataset.label}? This cannot be undone.`)) { await api('DELETE', `/admin/devices/${button.dataset.purge}/purge`); location.reload(); }
  },
};
document.addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  const name = button && Object.keys(actions).find((key) => key in button.dataset);
  if (!name) return;
  button.disabled = true;
  try { await actions[name](button); } catch (error) { alert(error.message); } finally { button.disabled = false; }
});
document.querySelector('[data-add-device]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const { name, role } = Object.fromEntries(new FormData(event.target));
  try { showToken(name, await api('POST', '/admin/devices', { name, role })); } catch (error) { alert(error.message); }
});

draw();
