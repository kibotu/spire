<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Retention;

/** Failed-login noise in the audit trail expires; the evidence around it does not. */
final class RetentionTest extends ApiTestCase
{
    public function testFailedLoginAuditRowsExpireButEvidenceDoesNot(): void
    {
        $old = gmdate('Y-m-d H:i:s', time() - 40 * 86400);
        $this->db->run(
            "INSERT INTO {p}audit_log (actor, action, target, result, at) VALUES ('admin', 'login.failed', 'x@evil.example', '', ?)",
            [$old],
        );
        $this->db->run(
            "INSERT INTO {p}audit_log (actor, action, target, result, at) VALUES ('admin', 'login.ok', '', '', ?)",
            [$old],
        );
        $deleted = (new Retention($this->db, $this->config))->expire();
        $this->assertSame(1, $deleted['audit_log'], 'the old failed login must expire');
        $this->assertNull($this->db->one("SELECT id FROM {p}audit_log WHERE action = 'login.failed'"));
        $this->assertNotNull($this->db->one("SELECT id FROM {p}audit_log WHERE action = 'login.ok'"), 'login evidence stays');
    }

    public function testTrivyScansExpireButScansOwningOpenFindingsStay(): void
    {
        $device = $this->provision('Docker Runner');
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $old = gmdate('Y-m-d H:i:s', time() - 400 * 86400);
        $recent = gmdate('Y-m-d H:i:s', time() - 6 * 3600);
        $scan = function (string $scanId, string $startedAt) use ($deviceId): int {
            $this->db->run(
                'INSERT INTO {p}trivy_scans (device_id, scan_id, target, status, started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?)',
                [$deviceId, $scanId, 'filesystem', 'ok', $startedAt, $startedAt],
            );
            return $this->db->lastId();
        };
        $finding = function (int $scanPk, string $vulnId, string $status, string $firstSeen) use ($deviceId): void {
            $this->db->run(
                'INSERT INTO {p}trivy_findings (device_id, target, scan_id, vulnerability_id, package_name,
                    severity, first_seen_at, last_seen_at, status, resolved_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$deviceId, 'filesystem', $scanPk, $vulnId, 'openssl', 'HIGH', $firstSeen, $firstSeen, $status,
                 $status === 'resolved' ? $firstSeen : null],
            );
        };
        $scan('scan-001', $old);
        $scan('scan-002', $recent);
        $openOld = $scan('scan-003', $old);
        $finding($openOld, 'CVE-2026-0001', 'open', $old);
        $resolvedOld = $scan('scan-004', $old);
        // first_seen_at is recent so only the scan prune (FK cascade) can remove this finding.
        $finding($resolvedOld, 'CVE-2026-0002', 'resolved', $recent);

        $deleted = (new Retention($this->db, $this->config))->expire();
        $this->assertSame(2, $deleted['trivy_scans']);
        $this->assertSame(
            ['scan-002', 'scan-003'],
            array_column($this->db->all('SELECT scan_id FROM {p}trivy_scans ORDER BY scan_id'), 'scan_id'),
        );
        $this->assertNotNull($this->db->one("SELECT id FROM {p}trivy_findings WHERE vulnerability_id = 'CVE-2026-0001'"));
        $this->assertNull($this->db->one("SELECT id FROM {p}trivy_findings WHERE vulnerability_id = 'CVE-2026-0002'"), 'cascade');
    }
}
