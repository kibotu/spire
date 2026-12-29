<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Api, Request};

final class RateLimitTest extends ApiTestCase
{
    public function testIngestionIsRateLimitedPerDevice(): void
    {
        // Ten reports in quick succession against a limit of three per minute: however the
        // wall clock splits them across minute boundaries, at least one must be refused.
        $api = new Api($this->config, $this->db, ingestPerMinute: 3);
        $device = $this->provision('Docker Runner'); // provisioning is admin side and not limited
        $refused = 0;
        $accepted = 0;
        for ($i = 0; $i < 10; $i++) {
            $res = $api->handle(new Request(
                'POST',
                '/heartbeat',
                [],
                ['x-device-token' => $device['token']],
                json_encode([
                    'schema_version' => 1,
                    'device_id' => $device['device_key'],
                    'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $i),
                ]),
            ));
            if ($res->status === 429) {
                $refused++;
            } elseif ($res->status === 200) {
                $accepted++;
            } else {
                $this->fail('unexpected status ' . $res->status);
            }
        }
        $this->assertGreaterThan(0, $refused, 'the per-device limit must bite');
        $this->assertGreaterThan(0, $accepted);
        $this->assertSame(10, $refused + $accepted);
    }

    public function testDailyByteBudgetIsEnforcedPerDevice(): void
    {
        $body = static fn(array $device): string => json_encode([
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
        $first = $this->provision('Pi One');
        $budget = strlen($body($first)) + 5;
        $api = new Api($this->config, $this->db, ingestBytesPerDay: $budget);
        $send = static fn(array $device): int => $api->handle(new Request(
            'POST',
            '/heartbeat',
            [],
            ['x-device-token' => $device['token']],
            $body($device),
        ))->status;

        $this->assertSame(200, $send($first));
        $this->assertSame(429, $send($first), 'the second report exceeds the day budget');
        $other = $this->provision('Pi Two');
        $this->assertSame(200, $send($other), 'another device has its own budget');
    }
}