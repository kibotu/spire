<?php
declare(strict_types=1);

namespace Spire\Tests;

final class EventsTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function batch(array $device): array
    {
        return [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [
                [
                    'event_id' => 'evt-ssh-0001',
                    'event_type' => 'ssh.login_failed',
                    'severity' => 'warning',
                    'source' => 'journald',
                    'payload' => ['user' => 'root', 'src_ip' => '203.0.113.9'],
                ],
                [
                    'event_id' => 'evt-sudo-0002',
                    'event_type' => 'sudo.command',
                    'severity' => 'info',
                    'source' => 'sudo',
                ],
            ],
        ];
    }

    public function testEventsAreStoredWithPayload(): void
    {
        $device = $this->provision('Docker Runner');
        [$status, $body] = $this->call('POST', '/events', $this->batch($device), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(2, $body['accepted']);
        $row = $this->db->one('SELECT payload FROM {p}security_events WHERE event_id = ?', ['evt-ssh-0001']);
        $this->assertSame(['user' => 'root', 'src_ip' => '203.0.113.9'], json_decode((string)$row['payload'], true));
    }

    public function testReplayDoesNotDuplicate(): void
    {
        $device = $this->provision('Docker Runner');
        // One payload, sent twice: a replay of the exact same batch must not duplicate.
        $payload = $this->batch($device);
        $this->call('POST', '/events', $payload, $this->deviceToken($device));
        [$status, $body] = $this->call('POST', '/events', $payload, $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $body['accepted']);
        $this->assertSame(2, $body['duplicates']);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}security_events')['n']);
    }

    public function testInvalidSeverityIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [['event_id' => 'evt-0001-aaaa', 'event_type' => 'ssh.login_failed', 'severity' => 'fatal']],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('validation_failed', $body['error']['code']);
    }

    public function testShortEventIdIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [['event_id' => 'abc', 'event_type' => 'ssh.login_failed']],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
    }

    public function testOversizedPayloadIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [['event_id' => 'evt-0001-aaaa', 'event_type' => 'file.changed', 'payload' => ['data' => str_repeat('x', 17_000)]]],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('payload_too_large', $body['error']['code']);
    }

    public function testImpersonationIsRefused(): void
    {
        $mine = $this->provision('Pi One');
        $theirs = $this->provision('Pi Two');
        [$status] = $this->call('POST', '/events', $this->batch($theirs), $this->deviceToken($mine));
        $this->assertSame(403, $status);
    }

    /** The access timeline is only truthful when every event carries its own moment,
     *  not the batch's. A per-event observed_at overrides the envelope. */
    public function testPerEventTimestampIsStored(): void
    {
        $device = $this->provision('Pi One');
        $earlier = gmdate('Y-m-d H:i:s', time() - 300);
        [$status, $body] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [
                [
                    'event_id' => 'evt-ssh-0001',
                    'event_type' => 'ssh.login_success',
                    'observed_at' => $earlier,
                    'payload' => ['user' => 'alice', 'src_ip' => '198.51.100.7'],
                ],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, $body['accepted']);
        $row = $this->db->one('SELECT observed_at FROM {p}security_events WHERE event_id = ?', ['evt-ssh-0001']);
        $this->assertSame($earlier, $row['observed_at'], 'the event time, not the batch time');
    }

    public function testInvalidPerEventTimestampIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [
                [
                    'event_id' => 'evt-ssh-0002',
                    'event_type' => 'ssh.login_failed',
                    'observed_at' => 'not-a-date',
                ],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('invalid_timestamp', $body['error']['code']); // same code the envelope uses
    }

    /** Same future-skew guard as the envelope: a broken clock cannot poison the timeline. */
    public function testFarFuturePerEventTimestampIsRefused(): void
    {
        $device = $this->provision('Pi One');
        [$status, $body] = $this->call('POST', '/events', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [
                [
                    'event_id' => 'evt-ssh-0003',
                    'event_type' => 'ssh.login_success',
                    'observed_at' => gmdate('Y-m-d H:i:s', time() + 3600),
                ],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame('clock_skew', $body['error']['code']);
    }

    public function testPayloadMustBeAnObject(): void
    {
        $device = $this->provision('Pi One');
        foreach (['not an object', ['first', 'second']] as $bad) {
            [$status, $body] = $this->call('POST', '/events', [
                'schema_version' => 1,
                'device_id' => $device['device_key'],
                'observed_at' => $this->now(),
                'events' => [['event_id' => 'evt-0001-aaaa', 'event_type' => 'file.changed', 'payload' => $bad]],
            ], $this->deviceToken($device));
            $this->assertSame(422, $status, json_encode($bad));
            $this->assertSame('validation_failed', $body['error']['code']);
        }
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}security_events')['n']);
    }

    public function testRejectedBatchLeavesNothingStored(): void
    {
        $device = $this->provision('Pi One');
        $body = $this->batch($device);
        $body['events'][1]['severity'] = 'fatal';
        [$status] = $this->call('POST', '/events', $body, $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}security_events')['n']);
    }

    public function testControlCharactersInEventSourceAreRefused(): void
    {
        $device = $this->provision('Pi One');
        $body = $this->batch($device);
        $body['events'][0]['source'] = "journald\nBcc: evil@example.test";
        [$status] = $this->call('POST', '/events', $body, $this->deviceToken($device));
        $this->assertSame(422, $status);
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}security_events')['n']);
    }
}