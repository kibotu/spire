<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Request;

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

    public function testUnknownSeverityIsAcceptedAsIs(): void
    {
        // Trivy reports UNKNOWN for findings its DB cannot classify (navi: 869 of 11,566).
        // It is stored as-is, never downgraded to a real grade (spec section 5.4).
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [['vulnerability_id' => 'CVE-2026-0001', 'package' => 'openssl', 'severity' => 'unknown']]), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame('UNKNOWN', $this->db->one('SELECT severity FROM {p}trivy_findings')['severity']);
    }

    public function testNonHttpUrlIsRefused(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [['vulnerability_id' => 'CVE-2026-0001', 'package' => 'openssl', 'severity' => 'HIGH', 'url' => 'javascript:alert(1)']]), $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    /**
     * scan-001 reports three findings; scan-002 drops the HIGH, so it resolves and the
     * other two re-appear as open under the new scan.
     */
    private function seedFindings(array $device): void
    {
        $critical = ['vulnerability_id' => 'CVE-2026-0002', 'package' => 'curl', 'installed_version' => '8.0.0', 'fixed_version' => '8.1.0', 'severity' => 'CRITICAL'];
        $unfixed = ['vulnerability_id' => 'CVE-2026-0003', 'package' => 'bash', 'installed_version' => '5.0', 'severity' => 'LOW'];
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [$this->finding(), $critical, $unfixed]), $this->deviceToken($device));
        $this->assertSame(200, $status);
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-002', 'ok', [$critical, $unfixed]), $this->deviceToken($device));
        $this->assertSame(200, $status);
    }

    public function testFindingsEndpointFilters(): void
    {
        $device = $this->provision('Docker Runner');
        $this->seedFindings($device);

        // Default: open findings, most severe first.
        [$status, $body] = $this->call('GET', '/admin/trivy/findings', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertSame(2, $body['total']);
        $this->assertSame(['CVE-2026-0002', 'CVE-2026-0003'], array_column($body['items'], 'vulnerability_id'));

        [$status, $body] = $this->call('GET', '/admin/trivy/findings', null, $this->service(), ['fixable' => '1']);
        $this->assertSame(200, $status);
        $this->assertSame(['CVE-2026-0002'], array_column($body['items'], 'vulnerability_id'), 'only the finding with a fixed version');

        [$status, $body] = $this->call('GET', '/admin/trivy/findings', null, $this->service(), ['severity' => 'HIGH']);
        $this->assertSame([], $body['items'], 'the HIGH finding resolved in scan-002');

        [$status, $body] = $this->call('GET', '/admin/trivy/findings', null, $this->service(), ['status' => 'resolved', 'severity' => 'HIGH']);
        $this->assertSame(['CVE-2026-0001'], array_column($body['items'], 'vulnerability_id'));

        [$status] = $this->call('GET', '/admin/trivy/findings', null, $this->service(), ['severity' => 'BOGUS']);
        $this->assertSame(422, $status);

        [$status] = $this->call('GET', '/admin/trivy/findings', null, $this->service(), ['device' => 'ghost-device']);
        $this->assertSame(404, $status);

        [$status] = $this->call('GET', '/admin/trivy/findings', null, $this->deviceToken($device));
        $this->assertSame(401, $status, 'a device token never reaches the admin side');
    }

    public function testFindingsGroupPerPackageOnTheDevicePayload(): void
    {
        $device = $this->provision('Docker Runner');
        // Three CRITICAL hplip findings on one version plus a HIGH: the CRITICALs
        // must collapse into a single row carrying all three IDs.
        $hplip = fn(string $id, ?float $cvss): array => ['vulnerability_id' => $id, 'package' => 'hplip', 'installed_version' => '3.22.10', 'severity' => 'CRITICAL', 'cvss' => $cvss];
        [$status] = $this->call('POST', '/trivy', $this->scan($device, 'scan-001', 'ok', [
            $hplip('CVE-2026-91097', 9.8),
            $hplip('CVE-2026-91098', 7.1),
            $hplip('CVE-2026-91099', null),
            ['vulnerability_id' => 'CVE-2026-0001', 'package' => 'hplip', 'installed_version' => '3.22.10', 'fixed_version' => '3.3.0', 'severity' => 'HIGH'],
        ]), $this->deviceToken($device));
        $this->assertSame(200, $status);

        [$status, $body] = $this->call('GET', '/admin/devices/' . $device['device_key'], null, $this->service());
        $this->assertSame(200, $status);
        $this->assertCount(2, $body['open_findings'], 'CRITICALs group together, the HIGH stays its own row');

        $critical = $body['open_findings'][0];
        $this->assertSame('CRITICAL', $critical['severity']);
        $ids = $critical['vulnerabilities'];
        sort($ids); // SQL does not order within a tie; the set is what matters
        $this->assertSame(['CVE-2026-91097', 'CVE-2026-91098', 'CVE-2026-91099'], $ids);
        $this->assertSame('', $critical['fixed_version']);
        $this->assertEquals(9.8, (float)$critical['cvss'], 'the worst score carries over');
        $this->assertArrayNotHasKey('vulnerability_id', $critical, 'a grouped row has no single-ID field');
    }

    public function testReportDownloadsAgentReadyMarkdown(): void
    {
        $device = $this->provision('Docker Runner');
        $this->seedFindings($device);

        [$status, $body] = $this->call('GET', '/admin/trivy/report.md', null, $this->service(), ['fixable' => '1']);
        $this->assertSame(200, $status);
        $this->assertIsString($body);
        $this->assertStringContainsString('CVE-2026-0002', $body);
        $this->assertStringContainsString('upgrade `curl` to >= `8.1.0`', $body);
        $this->assertStringNotContainsString('bash', $body, 'fixable=1 excludes the finding with no fix');
        $this->assertStringNotContainsString('openssl', $body, 'the resolved finding stays out');

        // The unfiltered report splits into the two sections an agent works through.
        [$status, $body] = $this->call('GET', '/admin/trivy/report.md', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertStringContainsString('## Fix now', $body);
        $this->assertStringContainsString('## No fix reported', $body);
        $this->assertStringContainsString('bash', $body);

        // Downloadable: the response is an attachment named report.md.
        $res = $this->api->handle(new Request('GET', '/admin/trivy/report.md', [], ['x-api-key' => $this->serviceKey]));
        $this->assertSame(200, $res->status);
        $this->assertSame('attachment; filename="report.md"', $res->headers['Content-Disposition']);
    }
}