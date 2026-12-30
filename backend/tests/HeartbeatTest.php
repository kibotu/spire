<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Request;

final class HeartbeatTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function fullPayload(array $device): array
    {
        return [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'agent_version' => '0.1.0',
            'observed_at' => $this->now(),
            'boot_id' => 'example-boot-id',
            'host' => [
                'hostname' => 'docker-runner',
                'os' => 'Debian',
                'os_version' => '13',
                'kernel' => '6.12.0',
                'architecture' => 'aarch64',
                'model' => 'Raspberry Pi 4 Model B Rev 1.4',
                'uptime_seconds' => 86400,
            ],
            'services' => [
                ['name' => 'docker', 'status' => 'ok', 'check' => 'daemon', 'latency_ms' => 8],
                ['name' => 'sshd', 'status' => 'error', 'error_category' => 'connection'],
            ],
        ];
    }

    public function testHeartbeatStoresAndUpdatesTheDevice(): void
    {
        $device = $this->provision('Docker Runner', 'workloads');
        [$status, $body] = $this->call('POST', '/heartbeat', $this->fullPayload($device), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $body['duplicates']);

        $row = $this->deviceRow($device['device_key']);
        $this->assertSame('docker-runner', $row['hostname']);
        $this->assertSame('Debian', $row['os']);
        $this->assertSame('aarch64', $row['architecture']);
        $this->assertSame('Raspberry Pi 4 Model B Rev 1.4', $row['model']);
        $this->assertSame('0.1.0', $row['agent_version']);
        $this->assertNotNull($row['first_seen_at']);
        $this->assertNotNull($row['last_seen_at']);

        // Embedded service checks land in the check history.
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}service_checks WHERE device_id = ?', [(int)$row['id']])['n']);
        $this->assertSame(1, (int)$this->db->one('SELECT COUNT(*) n FROM {p}heartbeats WHERE device_id = ?', [(int)$row['id']])['n']);
    }

    public function testTheBoardModelStaysUntilTheDeviceSaysOtherwise(): void
    {
        $device = $this->provision('Hermes Pi');
        $payload = $this->fullPayload($device);
        [$status] = $this->call('POST', '/heartbeat', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame('Raspberry Pi 4 Model B Rev 1.4', $this->deviceRow($device['device_key'])['model']);

        // An agent that says nothing about the model keeps what it said before.
        [$status] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $this->now()], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame('Raspberry Pi 4 Model B Rev 1.4', $this->deviceRow($device['device_key'])['model']);

        // A model too long to be one is refused, like every other host field.
        $payload['host']['model'] = str_repeat('x', 81);
        [$status] = $this->call('POST', '/heartbeat', $payload, $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testReplayDoesNotDuplicate(): void
    {
        $device = $this->provision('Hermes Pi');
        $payload = $this->fullPayload($device);
        [$status, $first] = $this->call('POST', '/heartbeat', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        [$status, $second] = $this->call('POST', '/heartbeat', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, $second['duplicates'], 'the same observed_at must not create a second heartbeat');
        $this->assertSame(1, (int)$this->db->one('SELECT COUNT(*) n FROM {p}heartbeats')['n']);
    }

    public function testMinimalPayloadIsAccepted(): void
    {
        $device = $this->provision('Display Pi');
        [$status] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $this->now()], $this->deviceToken($device));
        $this->assertSame(200, $status);
    }

    public function testUnsupportedSchemaVersionIsRefused(): void
    {
        $device = $this->provision('DNS Pi');
        [$status, $body] = $this->call('POST', '/heartbeat', ['schema_version' => 2, 'device_id' => $device['device_key'], 'observed_at' => $this->now()], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('unsupported_schema', $body['error']['code']);
    }

    public function testFarFutureTimestampIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/heartbeat', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 600),
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('clock_skew', $body['error']['code']);
    }

    public function testQueuedReplayFromAnOutageIsAccepted(): void
    {
        // The agent persists during a central outage and forwards later — old stamps are data, not errors.
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/heartbeat', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 7200),
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $body['duplicates']);
    }

    public function testMissingDeviceIdIsRefused(): void
    {
        [$status, $body] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'observed_at' => $this->now()], $this->deviceToken($this->provision('Pi One')));
        $this->assertSame(422, $status);
        $this->assertSame('validation_failed', $body['error']['code']);
    }

    public function testOversizedBodyIsRefused(): void
    {
        $res = $this->api->handle(new Request('POST', '/heartbeat', [], [], str_repeat('a', Request::MAX_BODY + 1)));
        $this->assertSame(413, $res->status);
    }

    public function testNonObjectHostIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/heartbeat', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'host' => 'Debian',
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testInvalidEmbeddedCheckRollsBackTheHeartbeat(): void
    {
        $device = $this->provision('Pi One');
        $payload = $this->fullPayload($device);
        $payload['services'][1]['status'] = 'maybe';
        [$status] = $this->call('POST', '/heartbeat', $payload, $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertNull($this->deviceRow($device['device_key'])['last_seen_at'], 'a refused heartbeat must not mark the device seen');
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}heartbeats')['n']);
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}service_checks')['n'], 'the valid check before the invalid one rolled back too');
    }
}