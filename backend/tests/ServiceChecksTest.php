<?php
declare(strict_types=1);

namespace Spire\Tests;

final class ServiceChecksTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function checks(array $device): array
    {
        return [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'checks' => [
                ['service' => 'ssh', 'status' => 'ok', 'latency_ms' => 3],
                ['service' => 'pihole-FTL', 'status' => 'error', 'error_category' => 'connection'],
            ],
        ];
    }

    public function testChecksAreStoredAndServicesRegistered(): void
    {
        $device = $this->provision('DNS Pi', 'dns');
        [$status, $body] = $this->call('POST', '/service-checks', $this->checks($device), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(2, $body['checks']);
        $row = $this->deviceRow($device['device_key']);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}services WHERE device_id = ?', [(int)$row['id']])['n']);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}service_checks WHERE device_id = ?', [(int)$row['id']])['n']);
    }

    public function testReplayIsIdempotent(): void
    {
        $device = $this->provision('DNS Pi');
        $row = $this->deviceRow($device['device_key']);
        // Build the payload once: a replay of the exact same batch must not duplicate.
        // (Two separately built payloads can straddle a second boundary and differ in
        // checked_at - which is correct data, not a duplicate.)
        $payload = $this->checks($device);
        $this->call('POST', '/service-checks', $payload, $this->deviceToken($device));
        [$status] = $this->call('POST', '/service-checks', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}service_checks WHERE device_id = ?', [(int)$row['id']])['n'], 'the same checked_at must not duplicate');
    }

    public function testInvalidStatusIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/service-checks', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'checks' => [['service' => 'ssh', 'status' => 'maybe']],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testAbsurdLatencyIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/service-checks', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'checks' => [['service' => 'ssh', 'status' => 'ok', 'latency_ms' => 99999999]],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testUnknownErrorCategoryIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/service-checks', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'checks' => [['service' => 'ssh', 'status' => 'error', 'error_category' => 'vibes']],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }
}