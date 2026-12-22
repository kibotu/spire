<?php
declare(strict_types=1);

namespace Spire\Tests;

final class MetricsTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function batch(array $device): array
    {
        return [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'metrics' => [
                ['name' => 'cpu.usage', 'value' => 0.42],
                ['name' => 'mem.used_bytes', 'value' => 123456789],
            ],
        ];
    }

    public function testBatchIsStored(): void
    {
        $device = $this->provision('Docker Runner');
        [$status, $body] = $this->call('POST', '/metrics', $this->batch($device), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(2, $body['accepted']);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}metric_samples')['n']);
    }

    public function testReplayDoesNotDuplicate(): void
    {
        $device = $this->provision('Docker Runner');
        // One payload, sent twice: a replay of the exact same batch must not duplicate.
        $payload = $this->batch($device);
        $this->call('POST', '/metrics', $payload, $this->deviceToken($device));
        [$status, $body] = $this->call('POST', '/metrics', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $body['accepted']);
        $this->assertSame(2, $body['duplicates']);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}metric_samples')['n']);
    }

    public function testInvalidMetricNameIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/metrics', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'metrics' => [['name' => 'CPU Usage!', 'value' => 1]],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('validation_failed', $body['error']['code']);
    }

    public function testNonNumericValueIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/metrics', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'metrics' => [['name' => 'cpu.usage', 'value' => 'high']],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testOversizedBatchIsRefused(): void
    {
        $device = $this->provision('Pi One');
        $metrics = [];
        for ($i = 0; $i <= 500; $i++) {
            $metrics[] = ['name' => 'm' . $i, 'value' => $i];
        }
        [$status] = $this->call('POST', '/metrics', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'metrics' => $metrics,
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testOtherDeviceTokenIsRefused(): void
    {
        $mine = $this->provision('Pi One');
        $theirs = $this->provision('Pi Two');
        [$status, $body] = $this->call('POST', '/metrics', $this->batch($theirs), $this->deviceToken($mine));
        $this->assertSame(403, $status);
        $this->assertSame('device_mismatch', $body['error']['code']);
    }
}