<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Api, Request, Sessions};

final class AdminDevicesTest extends ApiTestCase
{
    public function testProvisionReturnsTokenOnceAndDeviceIsListed(): void
    {
        $device = $this->provision('Hermes Pi', 'ai-control');
        $this->assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $device['token'], 'the token is 192 bits of randomness, hex');
        $this->assertNotEmpty($device['device_key']);
        [$status, $body] = $this->call('GET', '/admin/devices', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertContains($device['device_key'], array_column($body['items'], 'device_key'));
    }

    public function testSameNameGetsDifferentKeys(): void
    {
        $a = $this->provision('Test Pi');
        $b = $this->provision('Test Pi');
        $this->assertNotSame($a['device_key'], $b['device_key'], 'device ids are generated, never derived from the name alone');
    }

    public function testProvisionWithoutNameIsRefused(): void
    {
        [$status] = $this->call('POST', '/admin/devices', ['name' => ''], $this->service());
        $this->assertSame(422, $status);
    }

    public function testRoleCanBeChanged(): void
    {
        $device = $this->provision('Docker Runner', 'ai-control');
        [$status] = $this->call('POST', '/admin/devices/' . $device['device_key'] . '/role', ['role' => 'web shop'], $this->service());
        $this->assertSame(204, $status);
        $this->assertSame('web shop', $this->deviceRow($device['device_key'])['role']);
        [$status] = $this->call('POST', '/admin/devices/' . $device['device_key'] . '/role', ['role' => ''], $this->service());
        $this->assertSame(204, $status);
        $this->assertSame('', $this->deviceRow($device['device_key'])['role'], 'an empty role clears it');
        [$status] = $this->call('POST', '/admin/devices/no-such-device/role', ['role' => 'x'], $this->service());
        $this->assertSame(404, $status);
    }

    public function testDeviceDetailEndpoint(): void
    {
        $device = $this->provision('Docker Runner');
        [$status, $body] = $this->call('GET', '/admin/devices/' . $device['device_key'], null, $this->service());
        $this->assertSame(200, $status);
        $this->assertArrayHasKey('verdicts', $body);
        $this->assertArrayHasKey('services', $body);
        [$status] = $this->call('GET', '/admin/devices/no-such-device', null, $this->service());
        $this->assertSame(404, $status);
    }

    /** The device payload leads with the work item: an open alert before any resolved history. */
    public function testDevicePayloadLeadsWithOpenAlerts(): void
    {
        $device = $this->provision('Docker Runner');
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $ruleId = (int)$this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'disk_space'")['id'];
        // The resolved alert opened *later* than the open one: plain chronology
        // would bury the action item under history.
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at, resolved_at)
             VALUES (?, ?, '', 'resolved', 'probe', DATE_SUB(NOW(), INTERVAL 60 SECOND), NOW())",
            [$ruleId, $deviceId],
        );
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, '', 'open', 'probe', DATE_SUB(NOW(), INTERVAL 300 SECOND))",
            [$ruleId, $deviceId],
        );
        [$status, $body] = $this->call('GET', '/admin/devices/' . $device['device_key'], null, $this->service());
        $this->assertSame(200, $status);
        $this->assertSame('open', $body['alerts'][0]['status'], 'the open alert leads');
        $this->assertSame('resolved', $body['alerts'][1]['status']);
    }

    public function testMigrateNeedsTheServiceKey(): void
    {
        [$status] = $this->call('POST', '/admin/migrate'); // no key at all
        $this->assertSame(401, $status);
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/admin/migrate', null, $this->deviceToken($device));
        $this->assertSame(401, $status, 'a device token must never reach admin endpoints');
        [$status, $body] = $this->call('POST', '/admin/migrate', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertSame([], $body['applied'], 'the schema is already applied');
    }

    public function testPurgeErasesDeviceAndItsData(): void
    {
        $device = $this->provision('Junk Pi');
        [$status] = $this->call('POST', '/heartbeat', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        [$status] = $this->call('DELETE', '/admin/devices/' . $device['device_key'] . '/purge', null, $this->service());
        $this->assertSame(204, $status);
        $this->assertNull($this->db->one('SELECT id FROM {p}devices WHERE device_key = ?', [$device['device_key']]));
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}heartbeats')['n'], 'its heartbeats go too');
        // The soft remove still keeps data, for devices that mattered:
        $keep = $this->provision('Keep Pi');
        [$status] = $this->call('DELETE', '/admin/devices/' . $keep['device_key'], null, $this->service());
        $this->assertSame(204, $status);
        $this->assertNotNull($this->db->one('SELECT id FROM {p}devices WHERE device_key = ?', [$keep['device_key']]));
    }

    public function testRemovedDevicesLeaveThePortalList(): void
    {
        $keep = $this->provision('Keep Pi');
        $gone = $this->provision('Gone Pi');
        [$status] = $this->call('DELETE', '/admin/devices/' . $gone['device_key'], null, $this->service());
        $this->assertSame(204, $status);
        [$status, $body] = $this->call('GET', '/admin/summary', null, $this->service());
        $keys = array_column($body['devices'], 'device_key');
        $this->assertContains($keep['device_key'], $keys);
        $this->assertNotContains($gone['device_key'], $keys, 'a removed device leaves the portal list');
        $this->assertCount(1, $keys);
    }

    public function testMigrateOnAFreshDatabase(): void
    {
        // A brand-new server has no tables at all; the first migrate must still answer 200.
        // (It used to 500: the audit write hit audit_log before migration 001 created it.)
        $this->db->pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
        foreach ($this->db->all('SHOW TABLES') as $row) {
            $this->db->pdo->exec('DROP TABLE `' . reset($row) . '`');
        }
        $this->db->pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
        [$status, $body] = $this->call('POST', '/admin/migrate', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertNotEmpty($body['applied'], 'the pending migrations apply on a fresh database');
        // And the registry works afterwards:
        [$status] = $this->call('POST', '/admin/devices', ['name' => 'Fresh Pi'], $this->service());
        $this->assertSame(201, $status);
    }

    public function testSessionWritesNeedCsrf(): void
    {
        $sessions = new Sessions($this->db, $this->config);
        $session = $sessions->create('phpunit');
        // Reading works with the session alone.
        [$status] = $this->call('GET', '/admin/devices', null, [], [], [Sessions::COOKIE => $session['token']]);
        $this->assertSame(200, $status);
        // Writing without the CSRF echo is refused.
        [$status, $body] = $this->call('POST', '/admin/devices', ['name' => 'CSRF Pi'], [], [], [Sessions::COOKIE => $session['token']]);
        $this->assertSame(403, $status);
        $this->assertSame('csrf_failed', $body['error']['code']);
        // With the echo, it goes through.
        [$status] = $this->call('POST', '/admin/devices', ['name' => 'CSRF Pi'], ['X-CSRF-Token' => $session['csrf']], [], [Sessions::COOKIE => $session['token']]);
        $this->assertSame(201, $status);
    }
}