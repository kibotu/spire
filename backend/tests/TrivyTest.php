<?php
declare(strict_types=1);

namespace Spire\Tests;

final class TrivyTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function scan(array $device, string $scanId, string $status = 'ok', array $findings = []): array
    {
        return [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'scan_id' => $scanId,
            'target' => 'filesystem',
            'status' => $status,
            'scanner_version' => '0.69.0',
            'db_version' => '2026-12-20',
            'findings' => $findings,
        ];
    }

    /** @return array<string,mixed> */
    private function finding(string $id = 'CVE-2026-0001'): array
    {
        return [
            'vulnerability_id' => $id,
            'package' => 'openssl',
            'installed_version' => '3.0.0',
            'fixed_version' => '3.0.2',
            'severity' => 'high',
            'cvss' => 7.5,
            'url' => 'https://example.test/advisory',
            'aliases' => ['GHSA-xxxx-xxxx'],
        ];
    }

    public function testScanAndFindingsAreStoredNormalized(): void
    {
        $device = $this->provision('Docker Runner');
        [$status, $body] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$this->finding()]), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, $body['findings']);
        $this->assertSame(0, $body['resolved']);

        $scan = $this->db->one('SELECT * FROM {p}trivy_scans WHERE scan_id = ?', ['scan-001']);
        $this->assertSame('ok', $scan['status']);
        $finding = $this->db->one('SELECT * FROM {p}trivy_findings');
        $this->assertSame('HIGH', $finding['severity'], 'severity is normalized to upper case');
        $this->assertSame('3.0.2', $finding['fixed_version']);
        $this->assertSame(['GHSA-xxxx-xxxx'], json_decode((string)$finding['aliases'], true));
        $this->assertSame('open', $finding['status']);
    }

    public function testReplayOfTheSameScanIsIdempotent(): void
    {
        $device = $this->provision('Docker Runner');
        $payload = $this->scan($device, 'scan-001', 'ok', [$this->finding()]);
        $this->call('POST', '/trivy', $payload, $this->deviceToken($device));
        [$status, $body] = $this->call('POST', '/trivy', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, (int)$this->db->one('SELECT COUNT(*) n FROM {p}trivy_scans')['n'], 'the same scan_id must not create a second scan');
        $this->assertSame(1, (int)$this->db->one('SELECT COUNT(*) n FROM {p}trivy_findings')['n']);
        $this->assertArrayHasKey('scan_id', $body);
    }

    public function testFailedScanDoesNotResolveAnything(): void
    {
        $device = $this->provision('Docker Runner');
        $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$this->finding()]), $this->deviceToken($device));
        // A scan that failed or was partial must never clear findings (spec 5.4).
        [$status, $body] = $this->call('POST', '/trivy', $this->scan($device, 'scan-002', 'error', []), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $body['resolved']);
        $this->assertSame('open', $this->db->one('SELECT status FROM {p}trivy_findings WHERE vulnerability_id = ?', ['CVE-2026-0001'])['status']);
    }

    public function testSuccessfulScanResolvesMissingFindings(): void
    {
        $device = $this->provision('Docker Runner');
        $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$this->finding()]), $this->deviceToken($device));
        [$status, $body] = $this->call('POST', '/trivy', $this->scan($device, 'scan-003', 'ok', []), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, $body['resolved']);
        $finding = $this->db->one('SELECT status, resolved_at FROM {p}trivy_findings WHERE vulnerability_id = ?', ['CVE-2026-0001']);
        $this->assertSame('resolved', $finding['status']);
        $this->assertNotNull($finding['resolved_at']);
    }

    public function testReappearingFindingReopens(): void
    {
        $device = $this->provision('Docker Runner');
        $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$this->finding()]), $this->deviceToken($device));
        $this->call('POST', '/trivy', $this->scan($device, 'scan-002', 'ok', []), $this->deviceToken($device)); // resolved
        $this->call('POST', '/trivy', $this->scan($device, 'scan-003', 'ok', [$this->finding()]), $this->deviceToken($device)); // back again
        $finding = $this->db->one("SELECT status, resolved_at FROM {p}trivy_findings WHERE vulnerability_id = ? AND scan_id = (SELECT id FROM {p}trivy_scans WHERE scan_id = 'scan-003')", ['CVE-2026-0001']);
        $this->assertSame('open', $finding['status']);
        $this->assertNull($finding['resolved_at']);
    }

    public function testMissingFixedVersionIsNotInvented(): void
    {
        $device = $this->provision('Docker Runner');
        $finding = $this->finding();
        unset($finding['fixed_version'], $finding['cvss'], $finding['url'], $finding['aliases']);
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$finding]), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $row = $this->db->one('SELECT fixed_version, cvss, url, aliases FROM {p}trivy_findings');
        $this->assertSame('', $row['fixed_version'], 'no reported fix stays empty — never invented');
        $this->assertNull($row['cvss']);
        $this->assertNull($row['aliases']);
    }

    public function testInvalidSeverityIsRefused(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [['vulnerability_id' => 'CVE-2026-0001', 'package' => 'openssl', 'severity' => 'uh-oh']]), $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testNonHttpUrlIsRefused(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [['vulnerability_id' => 'CVE-2026-0001', 'package' => 'openssl', 'severity' => 'HIGH', 'url' => 'javascript:alert(1)']]), $this->deviceToken($device));
        $this->assertSame(422, $status);
    }
}