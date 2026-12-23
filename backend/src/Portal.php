<?php
declare(strict_types=1);

namespace Spire;

/** Read-side queries for the portal pages and the dashboard's live polling. Writes belong to Api/Ingestion/Alerts. */
final class Portal
{
    public const STALE_AFTER = 180; // same threshold the evaluator uses

    public function __construct(private readonly Db $db) {}

    /** @return array<string,mixed> payload for GET /admin/summary and the overview page */
    public function summary(): array
    {
        $counts = $this->db->one(
            'SELECT COUNT(*) total,
                SUM(last_seen_at > DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) online,
                SUM(last_seen_at IS NOT NULL AND last_seen_at <= DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) stale
             FROM {p}devices WHERE enabled = 1'
        ) ?? ['total' => 0, 'online' => 0, 'stale' => 0];
        // One pass over the findings table: open, critical, fixable (the scanner
        // reported a fixed version — the upgrade exists). SUM() on an empty table
        // yields NULL; the (int) cast makes that a clean 0.
        $findings = $this->db->one(
            "SELECT SUM(status = 'open') AS open_findings,
                    SUM(status = 'open' AND severity = 'CRITICAL') AS critical_findings,
                    SUM(status = 'open' AND fixed_version <> '') AS open_findings_fixable,
                    SUM(status = 'open' AND severity = 'CRITICAL' AND fixed_version <> '') AS critical_findings_fixable
             FROM {p}trivy_findings"
        );
        // Resolved = a finding with no open sighting left. Rows accumulate one per
        // scan, and a finding that reappears under a newer scan is open again — a
        // raw status count would credit those replaced rows as resolved.
        // shortcut: scans the findings table; retention (365 days of resolved rows)
        // bounds it. Add a (device_id, target, vulnerability_id, package_name, status)
        // index once the findings history outgrows that.
        $resolved = (int)$this->db->one(
            'SELECT COUNT(*) n FROM (
                 SELECT 1 FROM {p}trivy_findings
                 GROUP BY device_id, target, vulnerability_id, package_name
                 HAVING SUM(status = \'open\') = 0
             ) gone'
        )['n'];
        return [
            'version' => Api::VERSION,
            'generated_at' => gmdate('Y-m-d H:i:s'),
            'devices' => [
                'total' => (int)$counts['total'],
                'online' => (int)$counts['online'],
                'stale' => (int)$counts['stale'],
            ],
            'open_alerts' => (int)$this->db->one("SELECT COUNT(*) n FROM {p}alerts WHERE status = 'open'")['n'],
            'open_findings' => (int)$findings['open_findings'],
            'open_findings_fixable' => (int)$findings['open_findings_fixable'],
            'critical_findings' => (int)$findings['critical_findings'],
            'critical_findings_fixable' => (int)$findings['critical_findings_fixable'],
            'resolved_findings' => $resolved,
            'items' => $this->devices(),
            'alerts' => $this->openAlerts(),
            'events' => $this->events(15),
        ];
    }

    /**
     * Collapse adjacent runs of failed SSH logins — same type, user and source,
     * back to back — into the newest row of the run, carrying run_count and
     * run_from. A brute force is one story, not twenty rows: this is the page's
     * reading aid, mechanical and reversible at the source (the API and the
     * database keep every event). Everything else stays per row — the evidence
     * table stays exhaustive.
     * @param list<array<string,mixed>> $rows newest first, as timeline() returns them
     * @return list<array<string,mixed>>
     */
    public static function collapseRuns(array $rows): array
    {
        $out = [];
        foreach ($rows as $row) {
            $payload = json_decode((string)$row['payload'], true);
            $payload = is_array($payload) ? $payload : [];
            if ((string)$row['event_type'] !== 'ssh.login_failed') {
                $out[] = $row;
                continue;
            }
            $key = (string)$row['event_type'] . '|' . (string)($payload['user'] ?? '') . '|' . (string)($payload['src_ip'] ?? '');
            $idx = count($out) - 1;
            // In place, not a copy: $out[$idx] IS the row the page will render.
            if ($idx >= 0 && (string)($out[$idx]['run_key'] ?? '') === $key) {
                $out[$idx]['run_count'] = (int)($out[$idx]['run_count'] ?? 1) + 1;
                $out[$idx]['run_from'] = (string)$row['observed_at']; // older: the run's start
                continue; // absorbed: the newest member of the run carries the row
            }
            $row['run_key'] = $key;
            $row['run_count'] = 1;
            $out[] = $row;
        }
        return $out;
    }

    /** @return list<array<string,mixed>> devices with their live state; removed devices are excluded */
    public function devices(): array
    {
        return $this->db->all(
            'SELECT d.device_key, d.name, d.role, d.hostname, d.os, d.os_version, d.architecture, d.agent_version, d.enabled,
                d.first_seen_at, d.last_seen_at,
                (d.last_seen_at > DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) AS online,
                (SELECT COUNT(*) FROM {p}service_checks sc WHERE sc.device_id = d.id AND sc.status = \'error\'
                    AND sc.received_at > DATE_SUB(NOW(), INTERVAL 300 SECOND)) AS failing_checks
             FROM {p}devices d WHERE d.enabled = 1 ORDER BY d.device_key'
        );
    }

    /** @return list<array<string,mixed>> */
    public function openAlerts(int $limit = 20): array
    {
        return $this->db->all(
            "SELECT a.id, r.name AS rule, r.severity, a.device_id, d.device_key, d.name AS device_name, a.service_name, a.detail, a.opened_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             WHERE a.status = 'open'
             ORDER BY a.opened_at DESC LIMIT " . max(1, min($limit, 100)),
        );
    }

    /** @return list<array<string,mixed>> */
    public function alerts(int $limit = 50): array
    {
        return $this->db->all(
            'SELECT a.id, r.name AS rule, d.device_key, d.name AS device_name, a.service_name, a.status, a.detail, a.opened_at, a.resolved_at
             FROM {p}alerts a
             JOIN {p}alert_rules r ON r.id = a.rule_id
             LEFT JOIN {p}devices d ON d.id = a.device_id
             ORDER BY a.opened_at DESC LIMIT ' . max(1, min($limit, 200)),
        );
    }

    /**
     * Suspicion flags for the access timeline. Pure and pattern-based on purpose:
     * the portal knows event types and payloads, not people or schedules, and it
     * must not claim more than the evidence carries (spec 5.7). The flags are
     * evidence, not verdicts - an IP is not an identity, and a quiet night is
     * not a clean one.
     *
     * Flagged, worst first: a success right after failures from the same source
     * (a brute force that worked); a login as root (the hardened baseline
     * forbids it - seeing it is a red event); a success from a source address
     * with no earlier sighting on that device (a new source); failed
     * authentication; severity at or above warning. sudo stays visible but
     * unflagged: privilege use is the admin's daily work, the flag column is
     * for attacks.
     *
     * @param list<array<string,mixed>> $rows newest first, as events() returns them
     * @param array<string,string> $sourceHistory "device_key|src_ip" => first sighting,
     *        as sourceHistory() returns it. Empty (the default): no new-source flag.
     * @return list<array<string,mixed>> the same rows, each with 'suspicious' and 'flag'
     */
    public static function flagEvents(array $rows, array $sourceHistory = []): array
    {
        /** @var array<string,int> $lastFailure "device|src_ip" => unix time of the newest failure */
        $lastFailure = [];
        $out = [];
        // Scan oldest first so a failure is only ever paired with a later success.
        foreach (array_reverse($rows) as $row) {
            $payload = json_decode((string)$row['payload'], true);
            $payload = is_array($payload) ? $payload : [];
            $type = (string)$row['event_type'];
            $src = (string)($payload['src_ip'] ?? '');
            $key = (string)$row['device_key'] . '|' . $src;
            $ts = (int)strtotime((string)$row['observed_at']);
            $flag = '';
            if ($type === 'ssh.login_failed' || $type === 'sudo.login_failed') {
                $flag = 'failed authentication';
                if ($src !== '') {
                    $lastFailure[$key] = $ts;
                }
            } elseif ($type === 'ssh.login_success') {
                if ($src !== '' && isset($lastFailure[$key]) && $ts >= $lastFailure[$key] && $ts - $lastFailure[$key] <= 900) {
                    $flag = 'brute force succeeded';
                } elseif ((string)($payload['user'] ?? '') === 'root') {
                    $flag = 'root login';
                } elseif ($src !== '' && $sourceHistory !== [] && isset($sourceHistory[$key]) && strtotime($sourceHistory[$key]) >= $ts) {
                    // The earliest sighting of this source on this device is this
                    // event itself: the address introduces itself with a success
                    // (spec 5.7: a success from an unrecognized source is worth a look).
                    $flag = 'new source';
                }
            }
            if ($flag === '' && in_array((string)$row['severity'], ['warning', 'error', 'critical'], true)) {
                $flag = 'high severity';
            }
            $row['suspicious'] = $flag !== '';
            $row['flag'] = $flag;
            $out[] = $row;
        }
        return array_reverse($out); // back to newest first
    }

    /** @return list<array<string,mixed>> */
    public function events(int $limit = 20, ?string $deviceKey = null): array
    {
        $sql = 'SELECT e.event_id, e.event_type, e.severity, e.source, e.payload, e.observed_at, e.received_at, d.device_key, d.name AS device_name
                FROM {p}security_events e
                JOIN {p}devices d ON d.id = e.device_id';
        $params = [];
        if ($deviceKey !== null) {
            $sql .= ' WHERE d.device_key = ?';
            $params[] = $deviceKey;
        }
        return $this->db->all($sql . ' ORDER BY e.observed_at DESC, e.id DESC LIMIT ' . max(1, min($limit, 200)), $params);
    }

    /**
     * When each source address was first seen, per device: "device_key|src_ip" =>
     * first sighting. flagEvents() reads it to flag a successful login whose
     * source has no earlier sighting on that device. The scan covers every stored
     * event, not the display window - "new" means new to the device's whole history.
     * shortcut: the JSON extraction scans the events table; retention (180 days)
     * and the per-device rate limit bound it. Add a generated src_ip column with
     * an index if the fleet outgrows that.
     * @return array<string,string>
     */
    public function sourceHistory(): array
    {
        $map = [];
        foreach ($this->db->all(
            "SELECT d.device_key, JSON_UNQUOTE(JSON_EXTRACT(e.payload, '\$.src_ip')) AS src,
                MIN(e.observed_at) AS first_seen
             FROM {p}security_events e
             JOIN {p}devices d ON d.id = e.device_id
             WHERE JSON_EXTRACT(e.payload, '\$.src_ip') IS NOT NULL
             GROUP BY d.device_key, JSON_UNQUOTE(JSON_EXTRACT(e.payload, '\$.src_ip'))"
        ) as $row) {
            // A payload without a real address (null, empty) is not a source.
            $src = (string)$row['src'];
            if ($src !== '' && $src !== 'null') {
                $map[$row['device_key'] . '|' . $src] = (string)$row['first_seen'];
            }
        }
        return $map;
    }

    /**
     * The cross-device access timeline: security events from every device, newest
     * first, each carrying its suspicion flags. The filters mirror the spec's
     * network view: device, source address, event type, time range, flagged-only.
     * @return array{items: list<array<string,mixed>>, total: int, limit: int, flagged: int, filters: string}
     */
    public function timeline(array $query): array
    {
        $where = [];
        $params = [];
        $label = [];

        $deviceKey = trim((string)($query['device'] ?? ''));
        if ($deviceKey !== '') {
            // An unknown device key is a typo, not an empty result - say so.
            if ($this->db->one('SELECT id FROM {p}devices WHERE device_key = ?', [$deviceKey]) === null) {
                throw new HttpError(404, 'not_found', 'No such device.');
            }
            $where[] = 'd.device_key = ?';
            $params[] = $deviceKey;
            $label[] = 'device=' . $deviceKey;
        }

        $type = trim((string)($query['type'] ?? ''));
        if ($type !== '') {
            if (!preg_match('/^[a-z0-9_.:-]{1,64}$/', $type)) {
                throw new HttpError(422, 'validation_failed', '"type" must match [a-z0-9_.:-], at most 64 characters.');
            }
            $where[] = 'e.event_type = ?';
            $params[] = $type;
            $label[] = 'type=' . $type;
        }

        $src = trim((string)($query['src'] ?? ''));
        if ($src !== '') {
            // Address characters only, and never longer than an IPv6 address:
            // a filter that cannot match is a filter that would lie.
            if (!preg_match('/^[0-9A-Fa-f.:]{3,45}$/', $src)) {
                throw new HttpError(422, 'validation_failed', '"src" must be an IP address (3-45 characters of [0-9A-Fa-f.:]).');
            }
            $where[] = "JSON_UNQUOTE(JSON_EXTRACT(e.payload, '\$.src_ip')) = ?";
            $params[] = $src;
            $label[] = 'src=' . $src;
        }

        $hours = (int)($query['hours'] ?? 168);
        if ($hours < 1 || $hours > 4320) {
            throw new HttpError(422, 'validation_failed', '"hours" must be between 1 and 4320 (180 days, the retention window).');
        }
        $where[] = 'e.observed_at > DATE_SUB(NOW(), INTERVAL ? HOUR)';
        $params[] = $hours;
        $label[] = 'hours=' . $hours;

        $limit = max(1, min((int)($query['limit'] ?? 200), 500));
        $label[] = 'limit=' . $limit;

        $flagged = strtolower(trim((string)($query['flagged'] ?? ''))) === '1';
        if ($flagged) {
            $label[] = 'flagged';
        }

        $sql = 'SELECT e.event_id, e.event_type, e.severity, e.source, e.payload, e.observed_at, e.received_at, d.device_key, d.name AS device_name
                FROM {p}security_events e
                JOIN {p}devices d ON d.id = e.device_id';
        $items = $this->db->all(
            $sql . ($where === [] ? '' : ' WHERE ' . implode(' AND ', $where)) . ' ORDER BY e.observed_at DESC, e.id DESC LIMIT ' . $limit,
            $params,
        );
        $total = (int)$this->db->one(
            'SELECT COUNT(*) n FROM {p}security_events e JOIN {p}devices d ON d.id = e.device_id'
            . ($where === [] ? '' : ' WHERE ' . implode(' AND ', $where)),
            $params,
        )['n'];
        // The flags need the device's whole source history, not just the window.
        $items = self::flagEvents($items, $this->sourceHistory());
        if ($flagged) {
            $items = array_values(array_filter($items, fn(array $ev): bool => $ev['suspicious']));
        }
        return ['items' => $items, 'total' => $total, 'limit' => $limit, 'flagged' => count($items), 'filters' => implode('; ', $label)];
    }

    /**
     * Events per hour of day (UTC) over a window - the hour chart on the timeline
     * page. When the night hours light up, that is worth a look; a quiet hour,
     * though, can also be a collection gap (spec 6: absence is not proof).
     * shortcut: scans the events table; retention bounds it (as sourceHistory).
     * @return list<array{hour: int, count: int}> hours 0-23, in order
     */
    public function hourActivity(?string $deviceKey = null, int $hours = 168): array
    {
        $buckets = array_fill(0, 24, 0);
        foreach ($this->hourCounts($deviceKey, $hours) as $row) {
            $buckets[(int)$row['h']] = (int)$row['n'];
        }
        $out = [];
        foreach ($buckets as $hour => $count) {
            $out[] = ['hour' => $hour, 'count' => $count];
        }
        return $out;
    }

    /**
     * Event counts per type over a window, most common first - the type chart.
     * Same scan stance as hourActivity(): retention bounds it.
     * @return list<array{type: string, count: int}>
     */
    public function typeCounts(?string $deviceKey = null, int $hours = 168): array
    {
        [$where, $params] = $this->windowFilter($deviceKey, $hours);
        $rows = $this->db->all(
            'SELECT e.event_type AS type, COUNT(*) AS n FROM {p}security_events e'
            . $where . ' GROUP BY e.event_type ORDER BY n DESC, e.event_type',
            $params,
        );
        return array_map(fn(array $r): array => ['type' => (string)$r['type'], 'count' => (int)$r['n']], $rows);
    }

    /** Shared WHERE fragment for the chart queries: device scope + time window. @return array{0: string, 1: list<mixed>} */
    private function windowFilter(?string $deviceKey, int $hours): array
    {
        $where = '';
        $params = [];
        if ($deviceKey !== null && $deviceKey !== '') {
            $where = ' JOIN {p}devices d ON d.id = e.device_id WHERE d.device_key = ?';
            $params[] = $deviceKey;
        }
        $where .= ($deviceKey !== null && $deviceKey !== '' ? ' AND' : ' WHERE') . ' e.observed_at > DATE_SUB(NOW(), INTERVAL ? HOUR)';
        $params[] = $hours;
        return [$where, $params];
    }

    /** Hour-of-day counts, one row per occupied hour (the raw form hourActivity() reshapes). */
    private function hourCounts(?string $deviceKey, int $hours): array
    {
        [$where, $params] = $this->windowFilter($deviceKey, $hours);
        return $this->db->all(
            'SELECT HOUR(e.observed_at) AS h, COUNT(*) AS n FROM {p}security_events e' . $where . ' GROUP BY HOUR(e.observed_at)',
            $params,
        );
    }

    /** Trivy grades as stored, UNKNOWN included (migration 007). */
    private const TRIVY_SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'];

    /**
     * Findings for GET /admin/trivy/findings: filters are validated here, most severe first.
     * @return array{items: list<array<string,mixed>>, total: int, limit: int, filters: string}
     */
    public function findings(array $query): array
    {
        [$where, $params, $limit, $label] = $this->findingFilters($query);
        $items = $this->db->all(
            "SELECT f.vulnerability_id, f.aliases, f.target, f.package_name, f.installed_version, f.fixed_version,
                f.severity, f.cvss, f.url, f.first_seen_at, f.last_seen_at,
                d.device_key, d.os, d.os_version, d.architecture
             FROM {p}trivy_findings f
             JOIN {p}devices d ON d.id = f.device_id
             WHERE $where
             ORDER BY FIELD(f.severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), f.package_name
             LIMIT $limit",
            $params,
        );
        $total = (int)$this->db->one(
            "SELECT COUNT(*) n FROM {p}trivy_findings f JOIN {p}devices d ON d.id = f.device_id WHERE $where",
            $params,
        )['n'];
        return ['items' => $items, 'total' => $total, 'limit' => $limit, 'filters' => $label];
    }

    /**
     * The same data as a downloadable report.md, written for coding agents: fixable findings
     * first so "show only fixable and fix all now" has one ordered list to work through.
     */
    public function report(array $query): string
    {
        $data = $this->findings($query);
        $items = $data['items'];
        $fixable = array_values(array_filter($items, fn(array $f): bool => $f['fixed_version'] !== ''));
        $unfixed = array_values(array_filter($items, fn(array $f): bool => $f['fixed_version'] === ''));

        $md = "# Trivy findings report\n\n";
        $md .= '- Generated: ' . gmdate('Y-m-d H:i:s') . " UTC\n";
        $md .= '- Filters: ' . self::mdText($data['filters']) . "\n";
        $md .= '- Matching findings: ' . $data['total'];
        if (count($items) < $data['total']) {
            $md .= ' (showing the first ' . count($items) . ' — raise ?limit= for the rest)';
        }
        $md .= "\n\n";
        if ($items === []) {
            return $md . "No findings match these filters.\n";
        }
        $md .= "## How to use this report\n\n"
            . "1. Work top to bottom — most severe first.\n"
            . "2. Under *Fix now*: upgrade the package to at least the fixed version named for it.\n"
            . "3. Under *No fix reported*: there is no version to upgrade to — read the advisory for a workaround or wait for a release.\n"
            . "4. After fixing, re-run the scan and ship it: a finding closes when the next successful scan stops reporting it.\n\n";
        $md .= $this->findingSection('Fix now', $fixable, true);
        $md .= $this->findingSection('No fix reported', $unfixed, false);
        return $md;
    }

    /** One report section: a heading, what to do about it, then one block per finding. */
    private function findingSection(string $title, array $items, bool $fixable): string
    {
        if ($items === []) {
            return '';
        }
        $md = "## $title — " . count($items) . "\n\n";
        $md .= $fixable
            ? "Upgrade the package to at least the fixed version.\n\n"
            : "No fixed version reported — check the advisory for a workaround.\n\n";
        foreach ($items as $i => $f) {
            $device = trim(self::mdText((string)$f['device_key']) . ' ' . self::mdText((string)$f['os']) . ' '
                . self::mdText((string)$f['os_version']) . ' ' . self::mdText((string)$f['architecture']));
            $md .= '### ' . ($i + 1) . '. ' . self::mdText((string)$f['severity']) . ' · ' . self::mdText((string)$f['package_name']) . " · $device\n\n";
            $ids = [self::mdText((string)$f['vulnerability_id'])];
            foreach ((array)json_decode((string)$f['aliases'], true) as $alias) {
                $ids[] = self::mdText((string)$alias);
            }
            $md .= '- IDs: ' . implode(', ', $ids) . "\n";
            $md .= '- Target: ' . self::mdText((string)$f['target']) . "\n";
            $md .= '- Version: ' . ($f['installed_version'] === '' ? '(not reported)' : self::mdText((string)$f['installed_version']))
                . ($f['fixed_version'] !== '' ? ' → ' . self::mdText((string)$f['fixed_version']) : '') . "\n";
            if ($f['cvss'] !== null) {
                $md .= '- CVSS: ' . self::mdText((string)$f['cvss']) . "\n";
            }
            if (is_string($f['url']) && preg_match('#^https?://[^\s<>`\x00-\x1F\x7F]+$#', $f['url'])) {
                $md .= '- Advisory: <' . $f['url'] . ">\n";
            }
            if ($fixable) {
                $md .= '- Action: upgrade `' . self::mdCode((string)$f['package_name']) . '` to >= `' . self::mdCode((string)$f['fixed_version']) . "`\n";
            }
            $md .= "\n";
        }
        return $md;
    }

    /** Device-controlled text on a Markdown line: flatten controls, escape inline markers. */
    private static function mdText(string $s): string
    {
        $s = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s) ?? '';
        return addcslashes($s, "\\`*_{}[]()#!|<>");
    }

    /** Safe code-span content: no control characters and no backtick to close the span. */
    private static function mdCode(string $s): string
    {
        $s = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $s) ?? '';
        return str_replace('`', "'", $s);
    }

    /**
     * Filter parsing shared by findings() and report(): severity list, status, fixable, device, limit.
     * @return array{0: string, 1: list<mixed>, 2: int, 3: string} WHERE fragment, params, limit, human label
     */
    private function findingFilters(array $query): array
    {
        $where = [];
        $params = [];
        $label = [];

        $severity = strtoupper(trim((string)($query['severity'] ?? '')));
        if ($severity !== '') {
            $list = array_values(array_filter(array_map('trim', explode(',', $severity))));
            if ($list === []) {
                throw new HttpError(422, 'validation_failed', '"severity" must list at least one grade.');
            }
            foreach ($list as $sev) {
                if (!in_array($sev, self::TRIVY_SEVERITIES, true)) {
                    throw new HttpError(422, 'validation_failed', '"severity" must be a comma-separated list of: ' . implode(', ', self::TRIVY_SEVERITIES) . '.');
                }
            }
            $where[] = 'f.severity IN (' . implode(',', array_fill(0, count($list), '?')) . ')';
            $params = array_merge($params, $list);
            $label[] = 'severity=' . implode(',', $list);
        }

        $status = (string)($query['status'] ?? 'open');
        if (!in_array($status, ['open', 'resolved'], true)) {
            throw new HttpError(422, 'validation_failed', '"status" must be open or resolved.');
        }
        $where[] = 'f.status = ?';
        $params[] = $status;
        $label[] = 'status=' . $status;

        $fixable = strtolower((string)($query['fixable'] ?? ''));
        if ($fixable !== '' && !in_array($fixable, ['1', 'true'], true)) {
            throw new HttpError(422, 'validation_failed', '"fixable" must be 1 or true.');
        }
        if ($fixable !== '') {
            $where[] = "f.fixed_version <> ''";
            $label[] = 'fixable';
        }

        // The mirror image of fixable: findings the scanner reported no fix for.
        // Both set is an empty answer, never a contradiction.
        $nofix = strtolower((string)($query['nofix'] ?? ''));
        if ($nofix !== '' && !in_array($nofix, ['1', 'true'], true)) {
            throw new HttpError(422, 'validation_failed', '"nofix" must be 1 or true.');
        }
        if ($nofix !== '') {
            $where[] = "f.fixed_version = ''";
            $label[] = 'no known fix';
        }

        $deviceKey = trim((string)($query['device'] ?? ''));
        if ($deviceKey !== '') {
            // An unknown device key is a typo, not an empty result — say so.
            if ($this->db->one('SELECT id FROM {p}devices WHERE device_key = ?', [$deviceKey]) === null) {
                throw new HttpError(404, 'not_found', 'No such device.');
            }
            $where[] = 'd.device_key = ?';
            $params[] = $deviceKey;
            $label[] = 'device=' . $deviceKey;
        }

        return [implode(' AND ', $where), $params, max(1, min((int)($query['limit'] ?? 200), 20000)), implode('; ', $label)];
    }

    /** Everything the per-device page shows, or null for an unknown key. @return array<string,mixed>|null */
    public function device(string $deviceKey): ?array
    {
        $device = $this->db->one(
            // Last-seen is compared in SQL like everywhere else: last_seen_at is UTC, the PHP timezone is whatever the host set.
            'SELECT *, (last_seen_at > DATE_SUB(NOW(), INTERVAL ' . self::STALE_AFTER . ' SECOND)) AS fresh FROM {p}devices WHERE device_key = ?',
            [$deviceKey],
        );
        if ($device === null) {
            return null;
        }
        $id = (int)$device['id'];
        return $device + [
            'online' => (bool)$device['enabled'] && (bool)$device['fresh'],
            'heartbeats' => $this->db->all(
                'SELECT observed_at, received_at, agent_version, boot_id FROM {p}heartbeats WHERE device_id = ? ORDER BY observed_at DESC LIMIT 1',
                [$id],
            ),
            'services' => $this->db->all(
                'SELECT s.name, s.enabled,
                    (SELECT sc.status FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_status,
                    (SELECT sc.checked_at FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_checked_at,
                    (SELECT sc.latency_ms FROM {p}service_checks sc WHERE sc.device_id = s.device_id AND sc.service_name = s.name ORDER BY sc.id DESC LIMIT 1) AS last_latency_ms
                 FROM {p}services s WHERE s.device_id = ? ORDER BY s.name',
                [$id],
            ),
            'metrics' => $this->db->all(
                'SELECT metric_name, value, observed_at FROM {p}metric_samples WHERE device_id = ? ORDER BY observed_at DESC, id DESC LIMIT 60',
                [$id],
            ),
            'containers' => $this->db->all(
                'SELECT container_id, name, image, tag, digest, state, health, restart_count, observed_at FROM {p}container_inventory WHERE device_id = ? ORDER BY name',
                [$id],
            ),
            'software_count' => (int)$this->db->one('SELECT COUNT(*) n FROM {p}software_inventory WHERE device_id = ? AND package_name NOT LIKE \'runtime:%\'', [$id])['n'],
            'last_scan' => $this->db->one(
                'SELECT scan_id, target, scanner_version, db_version, status, started_at, finished_at FROM {p}trivy_scans WHERE device_id = ? ORDER BY id DESC LIMIT 1',
                [$id],
            ),
            // UNKNOWN sorts last: unclassified findings must not push the
            // classified ones out of the top-100 view (FIELD() gives unknown
            // values 0, which would sort them first). The rows then collapse
            // into one line per grade + package + version pair — a package with
            // a dozen CVEs is one row, the IDs travel with it.
            'open_findings' => $this->groupFindings($this->db->all(
                "SELECT vulnerability_id, package_name, installed_version, fixed_version, severity, cvss, url, first_seen_at, last_seen_at
                 FROM {p}trivy_findings WHERE device_id = ? AND status = 'open'
                 ORDER BY FIELD(severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), package_name LIMIT 100",
                [$id],
            )),
            // Same semantics as summary(): resolved means no open sighting left
            // (rows accumulate one per scan; a raw status count would credit
            // replaced rows of findings that reappeared).
            'resolved_findings' => (int)$this->db->one(
                "SELECT COUNT(*) n FROM (
                     SELECT 1 FROM {p}trivy_findings
                     WHERE device_id = ?
                     GROUP BY target, vulnerability_id, package_name
                     HAVING SUM(status = 'open') = 0
                 ) gone",
                [$id],
            )['n'],
            // The access timeline reads a deeper window than the overview's glance:
            // a brute force pattern needs the failure and the success in one view.
            'events' => $this->events(100, $deviceKey),
            // Whole-device source history, so the page can flag a new source too.
            'source_history' => $this->sourceHistory(),
            // Open alerts lead: they are the work item, resolved history is the
            // record. Within each, newest first.
            'alerts' => $this->db->all(
                'SELECT r.name AS rule, a.service_name, a.status, a.detail, a.opened_at, a.resolved_at
                 FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id
                 WHERE a.device_id = ? ORDER BY (a.status = \'open\') DESC, a.opened_at DESC LIMIT 20',
                [$id],
            ),
        ];
    }

    /**
     * One row per grade + package + version pair: a package with a dozen CVEs
     * collapses to a single line and the IDs travel with it.
     * The worst score, the oldest sighting and the freshest scan carry over.
     * @return list<array<string,mixed>>
     */
    private function groupFindings(array $rows): array
    {
        $groups = [];
        foreach ($rows as $row) {
            $id = (string)$row['vulnerability_id'];
            $key = implode('|', [(string)$row['severity'], (string)$row['package_name'], (string)$row['installed_version'], (string)$row['fixed_version']]);
            if (!isset($groups[$key])) {
                unset($row['vulnerability_id']);
                $row['vulnerabilities'] = [];
                $groups[$key] = $row;
            }
            $groups[$key]['vulnerabilities'][] = $id;
            if ($row['cvss'] !== null && ($groups[$key]['cvss'] === null || (float)$row['cvss'] > (float)$groups[$key]['cvss'])) {
                $groups[$key]['cvss'] = $row['cvss'];
            }
            // DATETIME strings share one format: lexicographic is chronological.
            if ($row['first_seen_at'] < $groups[$key]['first_seen_at']) {
                $groups[$key]['first_seen_at'] = $row['first_seen_at'];
            }
            if ($row['last_seen_at'] > $groups[$key]['last_seen_at']) {
                $groups[$key]['last_seen_at'] = $row['last_seen_at'];
            }
            if ($groups[$key]['url'] === '' || $groups[$key]['url'] === null) {
                $groups[$key]['url'] = $row['url'];
            }
        }
        return array_values($groups);
    }
}