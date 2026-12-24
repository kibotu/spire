<?php
declare(strict_types=1);

namespace Spire;

/** Vulnerabilities as Trivy reported them: filtered, grouped, or as a report.md for people and coding agents. */
final class Findings
{
    public function __construct(private readonly Db $db) {}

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

    /**
     * One row per grade + package + version pair: a package with a dozen CVEs
     * collapses to a single line and the IDs travel with it.
     * The worst score, the oldest sighting and the freshest scan carry over.
     * @return list<array<string,mixed>>
     */
    public static function group(array $rows): array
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