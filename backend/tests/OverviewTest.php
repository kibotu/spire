<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Alerts, Mailer, Overview};

/** The three questions. The important part: missing or old data is never shown as "fine". */
final class OverviewTest extends ApiTestCase
{
    private function report(array $device, string $endpoint, array $body, int $ago = 0): void
    {
        [$status] = $this->call('POST', "/$endpoint", $body + [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $ago),
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
    }

    /** A device with nothing to complain about. */
    private function healthy(string $name = 'Pi'): array
    {
        $device = $this->provision($name);
        $this->report($device, 'heartbeat', ['host' => ['uptime_seconds' => 864_000], 'services' => [['name' => 'ssh', 'status' => 'ok']]]);
        $this->report($device, 'updates', ['manager' => 'apt', 'packages' => [], 'index_at' => gmdate('c', time() - 600)]);
        $this->report($device, 'events', ['events' => [['event_id' => 'evt-00000001', 'event_type' => 'session.closed', 'payload' => ['user' => 'alice']]]]);
        return $device;
    }

    private function evaluate(): void
    {
        (new Alerts($this->db, new Mailer($this->config, static fn(): bool => true), $this->config))->evaluate();
    }

    private function fleet(): array
    {
        return (new Overview($this->db))->fleet();
    }

    /** @return array{string, string, string} */
    private function states(): array
    {
        return array_values(array_column($this->fleet()['verdicts'], 'state'));
    }

    public function testAHealthyDeviceIsFineAndNeedsNothing(): void
    {
        $this->healthy();
        $fleet = $this->fleet();
        $this->assertSame(['Everything is patched', 'Everything is running', 'No signs of intrusion'], array_values(array_column($fleet['verdicts'], 'text')));
        $this->assertSame([], $fleet['actions']);
        $this->assertSame('Up for 10 days', $fleet['devices'][0]['running']['detail']);
    }

    public function testNoDataIsUnknownNotFine(): void
    {
        $this->assertSame(['unknown', 'unknown', 'unknown'], $this->states(), 'no devices');
        $this->provision('New');
        $this->assertSame(['unknown', 'unknown', 'unknown'], $this->states(), 'registered, never reported');
    }

    public function testOldDataIsUnknownNotFine(): void
    {
        $this->healthy();
        $this->db->run('UPDATE {p}update_status SET index_at = DATE_SUB(NOW(), INTERVAL 4 DAY)');
        $this->assertSame(['unknown', 'ok', 'ok'], $this->states(), 'nothing pending according to old lists proves nothing');
        $this->db->run('UPDATE {p}update_status SET index_at = NOW(), observed_at = DATE_SUB(NOW(), INTERVAL 2 DAY)');
        $this->assertSame(['unknown', 'ok', 'ok'], $this->states());
    }

    public function testASilentDeviceIsBadAndItsLogUnknown(): void
    {
        $this->healthy();
        $this->db->run('UPDATE {p}devices SET last_seen_at = DATE_SUB(NOW(), INTERVAL 10 MINUTE)');
        $this->assertSame(['ok', 'bad', 'unknown'], $this->states());
    }

    public function testPendingUpdatesAndRebootAreActionItems(): void
    {
        $device = $this->healthy();
        $this->report($device, 'updates', ['manager' => 'apt', 'index_at' => gmdate('c'), 'reboot_required' => true, 'packages' => [
            ['name' => 'openssl', 'security' => true], ['name' => 'vim', 'security' => false],
        ]]);
        $action = $this->fleet()['actions'][0];
        $this->assertSame(['2 updates to install', '1 for security'], [$action['title'], $action['detail']]);
        $this->assertStringContainsString('full-upgrade', $action['advice']);
        $this->report($device, 'updates', ['manager' => 'apt', 'index_at' => gmdate('c'), 'reboot_required' => true, 'packages' => []]);
        $this->assertSame('Reboot to finish updating', $this->fleet()['actions'][0]['title']);
    }

    /** The point of the whole page: done is done, however long the list of unfixable CVEs is. */
    public function testVulnerabilitiesNobodyCanFixDoNotSpoilTheVerdict(): void
    {
        $device = $this->healthy();
        $this->report($device, 'trivy', ['scan_id' => 's1', 'findings' => [
            ['vulnerability_id' => 'CVE-1', 'package' => 'bash', 'severity' => 'CRITICAL'],
            ['vulnerability_id' => 'CVE-2', 'package' => 'zlib', 'severity' => 'CRITICAL', 'fixed_version' => '9'], // fixed upstream, not in this distribution
        ]]);
        $fleet = $this->fleet();
        $this->assertSame('ok', $fleet['verdicts']['patched']['state']);
        $this->assertSame([], $fleet['actions']);
        $this->assertSame(['scanned' => true, 'fixable' => 0, 'waiting' => 2], $fleet['devices'][0]['cves']);

        $this->report($device, 'updates', ['index_at' => gmdate('c'), 'packages' => [['name' => 'zlib', 'security' => true]]]);
        $this->assertStringContainsString('fixing 1 known vulnerability', $this->fleet()['actions'][0]['detail']);
    }

    public function testAFailedOrStaleScanIsUnknownNotPatched(): void
    {
        $device = $this->healthy();
        $this->report($device, 'trivy', ['scan_id' => 's1', 'status' => 'ok', 'findings' => []]);
        $this->assertSame('ok', $this->fleet()['verdicts']['patched']['state'], 'a good scan leaves a patched device patched');
        $this->report($device, 'trivy', ['scan_id' => 's2', 'status' => 'error', 'findings' => []]);
        $this->assertSame(['unknown', 'ok', 'ok'], $this->states(), 'a failed scan cannot prove the device is patched');
        $this->report($device, 'trivy', ['scan_id' => 's3', 'status' => 'partial', 'findings' => []]);
        $patched = $this->fleet()['verdicts']['patched'];
        $this->assertSame(['unknown', 'The last vulnerability scan is partial'], [$patched['state'], $patched['text']], 'a clipped scan is named for what it is');
        $this->db->run("UPDATE {p}trivy_scans SET status = 'ok', started_at = DATE_SUB(NOW(), INTERVAL 3 DAY), finished_at = DATE_SUB(NOW(), INTERVAL 3 DAY)");
        $this->assertSame(['unknown', 'ok', 'ok'], $this->states(), 'an old scan proves nothing either');
    }

    public function testAnOlderAgentStillGetsAnAnswer(): void
    {
        $device = $this->provision();
        $this->report($device, 'heartbeat', []);
        $this->report($device, 'trivy', ['scan_id' => 's1', 'findings' => [['vulnerability_id' => 'CVE-2', 'package' => 'zlib', 'severity' => 'HIGH', 'fixed_version' => '9']]]);
        $this->assertSame('todo', $this->fleet()['verdicts']['patched']['state']);
    }

    public function testAlertsLeadTheListAndSecurityOnesCanBeAcknowledged(): void
    {
        $device = $this->healthy();
        $this->report($device, 'updates', ['index_at' => gmdate('c'), 'packages' => [['name' => 'vim']]]);
        $this->report($device, 'events', ['events' => [['event_id' => 'evt-00000002', 'event_type' => 'sudo.denied', 'severity' => 'critical', 'payload' => ['user' => 'mallory', 'command' => '/bin/sh']]]]);
        $this->evaluate();
        $fleet = $this->fleet();
        $this->assertSame(['Refused admin rights', '1 update to install'], array_column($fleet['actions'], 'title'));
        $this->assertIsInt($fleet['actions'][0]['alert_id']);
        $this->assertNull($fleet['actions'][1]['alert_id']);
        $this->assertSame('bad', $fleet['verdicts']['access']['state']);
    }

    public function testAvailabilityCountsOnlyTheTimeWeWereWatching(): void
    {
        $device = $this->provision();
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        // Watched for two hours, silent for the second one.
        $this->db->run('UPDATE {p}devices SET first_seen_at = DATE_SUB(NOW(), INTERVAL 2 HOUR) WHERE id = ?', [$id]);
        for ($m = 120; $m > 60; $m--) {
            $this->db->run('INSERT INTO {p}heartbeats (device_id, observed_at) VALUES (?, DATE_SUB(NOW(), INTERVAL ? MINUTE))', [$id, $m]);
        }
        $availability = $this->fleet()['devices'][0]['availability'];
        $this->assertEqualsWithDelta(50, $availability['percent'], 6);
        $this->assertNull($availability['days'][0]['percent'], 'the days before it existed are not downtime');
    }

    public function testOneDeviceAmongMany(): void
    {
        $this->healthy('One');
        $two = $this->healthy('Two');
        $this->report($two, 'updates', ['index_at' => gmdate('c'), 'packages' => [['name' => 'vim']]]);
        $verdict = $this->fleet()['verdicts']['patched'];
        $this->assertSame(['1 device has updates to install', '1 of 2 fine'], [$verdict['text'], $verdict['detail']]);

        [$status, $body] = $this->call('GET', '/admin/devices/' . $two['device_key'], null, $this->service());
        $this->assertSame(200, $status);
        $this->assertSame(['vim'], array_column($body['pending'], 'package_name'));
        $this->assertSame('1 update to install', $body['verdicts']['patched']['text']);
    }
}
