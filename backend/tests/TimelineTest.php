<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Portal;

/**
 * The access timeline's suspicion flags. Pattern-based on purpose: the portal
 * knows event types and payloads, not people or schedules, and it must not
 * claim more than the evidence carries (spec 5.7).
 */
final class TimelineTest extends ApiTestCase
{
    /** @return array<string,mixed> one event row as Portal::events() returns it */
    private function row(string $type, string $severity, array $payload, string $when, string $device = 'dev-a'): array
    {
        return [
            'event_type' => $type,
            'severity' => $severity,
            'source' => 'journald',
            'payload' => json_encode($payload),
            'observed_at' => $when,
            'device_key' => $device,
        ];
    }

    public function testFailedAuthenticationIsFlagged(): void
    {
        $rows = Portal::flagEvents([$this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:00:00')]);
        $this->assertTrue($rows[0]['suspicious']);
        $this->assertSame('failed authentication', $rows[0]['flag']);
    }

    public function testBruteForceThenSuccessIsFlagged(): void
    {
        // Newest first, as the query returns: the success at 03:05, the failure at 03:00.
        $rows = Portal::flagEvents([
            $this->row('ssh.login_success', 'info', ['user' => 'root', 'src_ip' => '203.0.113.9'], '2026-12-23 03:05:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'root', 'src_ip' => '203.0.113.9'], '2026-12-23 03:00:00'),
        ]);
        $this->assertSame('brute force succeeded', $rows[0]['flag'], 'the success carries the pattern');
        $this->assertTrue($rows[0]['suspicious']);
        $this->assertSame('failed authentication', $rows[1]['flag'], 'the failure is flagged on its own too');
    }

    public function testOldFailureDoesNotFlagASuccess(): void
    {
        // A failure two hours earlier is history, not a pattern.
        $rows = Portal::flagEvents([
            $this->row('ssh.login_success', 'info', ['user' => 'alice', 'src_ip' => '198.51.100.7'], '2026-12-23 05:00:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'alice', 'src_ip' => '198.51.100.7'], '2026-12-23 03:00:00'),
        ]);
        $this->assertFalse($rows[0]['suspicious'], 'a normal login from a known source stays quiet');
    }

    public function testRootLoginIsFlagged(): void
    {
        // The hardened baseline forbids root over SSH; seeing it is a red event
        // even without a failure pattern before it.
        $rows = Portal::flagEvents([$this->row('ssh.login_success', 'info', ['user' => 'root', 'src_ip' => '198.51.100.7'], '2026-12-23 03:00:00')]);
        $this->assertTrue($rows[0]['suspicious']);
        $this->assertSame('root login', $rows[0]['flag']);
    }

    public function testSudoStaysVisibleButNotFlagged(): void
    {
        // Privilege use is the admin's daily work, not an alarm: it is shown
        // (notice severity, who, what) but the flag column stays for attacks.
        $rows = Portal::flagEvents([$this->row('sudo.command', 'notice', ['user' => 'deploy', 'command' => '/usr/bin/systemctl restart x'], '2026-12-23 09:00:00')]);
        $this->assertFalse($rows[0]['suspicious']);
    }

    public function testHighSeverityIsFlagged(): void
    {
        $rows = Portal::flagEvents([$this->row('service.failed', 'error', ['unit' => 'ssh.service'], '2026-12-23 09:00:00')]);
        $this->assertTrue($rows[0]['suspicious']);
        $this->assertSame('high severity', $rows[0]['flag']);
    }

    public function testNewSourceSuccessIsFlagged(): void
    {
        // The earliest sighting of this source on this device is the success
        // itself: the address introduces itself with a login (spec 5.7).
        $rows = Portal::flagEvents(
            [$this->row('ssh.login_success', 'info', ['user' => 'pi', 'src_ip' => '203.0.113.9'], '2026-12-23 03:00:00')],
            ['dev-a|203.0.113.9' => '2026-12-23 03:00:00'],
        );
        $this->assertTrue($rows[0]['suspicious']);
        $this->assertSame('new source', $rows[0]['flag']);
    }

    public function testSourceSeenBeforeStaysQuiet(): void
    {
        // The same address logged in two hours earlier: not new, not flagged.
        $rows = Portal::flagEvents(
            [$this->row('ssh.login_success', 'info', ['user' => 'pi', 'src_ip' => '198.51.100.7'], '2026-12-23 05:00:00')],
            ['dev-a|198.51.100.7' => '2026-12-23 03:00:00'],
        );
        $this->assertFalse($rows[0]['suspicious']);
    }

    public function testNewSourceNeverOutranksTheAttackPatterns(): void
    {
        // A first-ever success that also follows failures is a brute force:
        // the stronger evidence carries the flag.
        $rows = Portal::flagEvents(
            [
                $this->row('ssh.login_success', 'info', ['user' => 'root', 'src_ip' => '203.0.113.9'], '2026-12-23 03:05:00'),
                $this->row('ssh.login_failed', 'warning', ['user' => 'root', 'src_ip' => '203.0.113.9'], '2026-12-23 03:00:00'),
            ],
            ['dev-a|203.0.113.9' => '2026-12-23 03:00:00'],
        );
        $this->assertSame('brute force succeeded', $rows[0]['flag']);
    }

    /** collapseRuns(): failed-auth runs become one row; everything else stays. */
    public function testFailedAuthRunsCollapse(): void
    {
        // Newest first, as the query returns them: the success, then three
        // failures from one source back to back.
        $rows = Portal::collapseRuns([
            $this->row('ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:06:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:05:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:04:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:00:00'),
        ]);
        $this->assertCount(2, $rows, 'the success keeps its row, the run carries one');
        $this->assertSame('ssh.login_success', $rows[0]['event_type']);
        $this->assertSame(3, (int)$rows[1]['run_count']);
        $this->assertSame('2026-12-23 03:05:00', (string)$rows[1]['observed_at'], 'the newest member of the run carries the row');
        $this->assertSame('2026-12-23 03:00:00', (string)$rows[1]['run_from'], 'the run starts at its oldest member');
    }

    public function testCollapseIsAdjacentOnlyAndNeverTouchesTheStory(): void
    {
        // A different source in between breaks the run: adjacency is the rule.
        $rows = Portal::collapseRuns([
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:05:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '198.51.100.7'], '2026-12-23 03:04:00'),
            $this->row('ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:03:00'),
        ]);
        $this->assertCount(3, $rows);

        // Successes and sudo commands are the story: they never collapse,
        // even adjacent and identical — the evidence stays exhaustive.
        $rows = Portal::collapseRuns([
            $this->row('ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:05:00'),
            $this->row('ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], '2026-12-23 03:04:00'),
            $this->row('sudo.command', 'notice', ['user' => 'admin', 'command' => '/usr/bin/true'], '2026-12-23 03:03:00'),
            $this->row('sudo.command', 'notice', ['user' => 'admin', 'command' => '/usr/bin/true'], '2026-12-23 03:02:00'),
        ]);
        $this->assertCount(4, $rows);
    }

    /** sourceHistory(): the first sighting per device+address, straight from the database. */
    public function testSourceHistoryIsPerDeviceAndEarliest(): void
    {
        $a = $this->provision('Pi A');
        $b = $this->provision('Pi B');
        $t1 = gmdate('Y-m-d H:i:s', time() - 1000);
        $t2 = gmdate('Y-m-d H:i:s', time() - 100);
        $t3 = gmdate('Y-m-d H:i:s', time() - 100);
        // Device A: a failure then a success from one address. Device B: a success
        // from another address. A sudo event without a source must not appear.
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $a['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-hist-1', 'event_type' => 'ssh.login_failed', 'severity' => 'warning', 'source' => 'journald', 'observed_at' => $t1, 'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-hist-2', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $t2, 'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-hist-3', 'event_type' => 'sudo.command', 'severity' => 'notice', 'source' => 'journald', 'observed_at' => $t2, 'payload' => ['user' => 'admin', 'command' => 'systemctl restart x']],
            ],
        ], $this->deviceToken($a));
        $this->assertSame(200, $status);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $b['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-hist-4', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $t3, 'payload' => ['user' => 'pi', 'src_ip' => '198.51.100.7']],
            ],
        ], $this->deviceToken($b));
        $this->assertSame(200, $status);

        $history = (new Portal($this->db))->sourceHistory();
        $this->assertSame($t1, $history[$a['device_key'] . '|203.0.113.9'] ?? null, 'the failure is the first sighting, not the success');
        $this->assertSame($t3, $history[$b['device_key'] . '|198.51.100.7'] ?? null);
        $this->assertCount(2, $history, 'a sourceless event contributes no address');
    }

    /** The whole path: ingest through the API, read through the portal, flag. */
    public function testTimelineFlagsSurviveTheFullPath(): void
    {
        $device = $this->provision('Pi One');
        $token = $this->deviceToken($device);
        $batch = [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
            'events' => [
                [
                    'event_id' => 'evt-0001-aaaa',
                    'event_type' => 'ssh.login_failed',
                    'severity' => 'warning',
                    'source' => 'journald',
                    'observed_at' => gmdate('Y-m-d H:i:s', time() - 300),
                    'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9', 'message' => 'Failed password for admin from 203.0.113.9'],
                ],
                [
                    'event_id' => 'evt-0002-bbbb',
                    'event_type' => 'ssh.login_success',
                    'severity' => 'info',
                    'source' => 'journald',
                    'observed_at' => $this->now(),
                    'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9', 'message' => 'Accepted password for admin from 203.0.113.9'],
                ],
            ],
        ];
        [$status] = $this->call('POST', '/events', $batch, $token);
        $this->assertSame(200, $status);

        [$status, $body] = $this->call('GET', '/admin/devices/' . $device['device_key'], null, $this->service());
        $this->assertSame(200, $status);
        // The page's call shape: events plus the device's source history.
        $rows = Portal::flagEvents($body['events'], $body['source_history']);
        // Newest first: the success carries the brute-force pattern, the failure its own flag.
        $this->assertSame('brute force succeeded', $rows[0]['flag']);
        $this->assertSame('failed authentication', $rows[1]['flag']);
    }

    /** The endpoint: every device in one view, flagged, with the spec's filters. */
    public function testTimelineEndpoint(): void
    {
        $a = $this->provision('Pi A');
        $b = $this->provision('Pi B');
        $fail = gmdate('Y-m-d H:i:s', time() - 600);
        $win = gmdate('Y-m-d H:i:s', time() - 300);
        $new = gmdate('Y-m-d H:i:s', time() - 120);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $a['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-tl-1', 'event_type' => 'ssh.login_failed', 'severity' => 'warning', 'source' => 'journald', 'observed_at' => $fail, 'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-tl-2', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $win, 'payload' => ['user' => 'admin', 'src_ip' => '203.0.113.9']],
            ],
        ], $this->deviceToken($a));
        $this->assertSame(200, $status);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $b['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-tl-3', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $new, 'payload' => ['user' => 'pi', 'src_ip' => '198.51.100.7']],
            ],
        ], $this->deviceToken($b));
        $this->assertSame(200, $status);

        [$status, $body] = $this->call('GET', '/admin/timeline', null, $this->service());
        $this->assertSame(200, $status);
        $byId = array_column($body['items'], null, 'event_id');
        $this->assertCount(3, $body['items']);
        $this->assertSame(3, $body['total']);
        $this->assertSame('brute force succeeded', $byId['evt-tl-2']['flag'], 'the success after failures carries the pattern');
        $this->assertSame('failed authentication', $byId['evt-tl-1']['flag']);
        $this->assertSame('new source', $byId['evt-tl-3']['flag'], 'an address with no earlier sighting on device B');
        $this->assertSame(3, $body['flagged']);

        // The filters: device, type, source, flagged.
        [$status, $body] = $this->call('GET', '/admin/timeline', null, $this->service(), ['device' => $b['device_key']]);
        $this->assertSame(200, $status);
        $this->assertCount(1, $body['items'], 'only device B\'s event');
        [$status, $body] = $this->call('GET', '/admin/timeline', null, $this->service(), ['type' => 'ssh.login_failed']);
        $this->assertSame(200, $status);
        $this->assertCount(1, $body['items']);
        [$status, $body] = $this->call('GET', '/admin/timeline', null, $this->service(), ['src' => '203.0.113.9']);
        $this->assertSame(200, $status);
        $this->assertCount(2, $body['items']);
        [$status, $body] = $this->call('GET', '/admin/timeline', null, $this->service(), ['flagged' => '1']);
        $this->assertSame(200, $status);
        $this->assertCount(3, $body['items']);

        // Bad inputs are errors, not empty results.
        [$status] = $this->call('GET', '/admin/timeline', null, $this->service(), ['device' => 'no-such-device']);
        $this->assertSame(404, $status);
        [$status] = $this->call('GET', '/admin/timeline', null, $this->service(), ['type' => 'SSH LOGIN']);
        $this->assertSame(422, $status);
        [$status] = $this->call('GET', '/admin/timeline', null, $this->service(), ['src' => 'not-an-ip!']);
        $this->assertSame(422, $status);
        [$status] = $this->call('GET', '/admin/timeline', null, $this->service(), ['hours' => '0']);
        $this->assertSame(422, $status);

        // The auth tiers: the read-only api key may read, a device token never gets in.
        [$status] = $this->call('GET', '/admin/timeline', null, ['X-API-Key' => 'test-api-key-not-a-service-key']);
        $this->assertSame(200, $status);
        [$status] = $this->call('GET', '/admin/timeline', null, $this->deviceToken($a));
        $this->assertSame(401, $status);
    }

    /** The charts are per device: the scope is the device key, the window the filter. */
    public function testChartCountsAreDeviceScoped(): void
    {
        $a = $this->provision('Pi A');
        $b = $this->provision('Pi B');
        $t = gmdate('Y-m-d H:i:s', time() - 300);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $a['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-ch-1', 'event_type' => 'ssh.login_failed', 'severity' => 'warning', 'source' => 'journald', 'observed_at' => $t, 'payload' => ['src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-ch-2', 'event_type' => 'ssh.login_failed', 'severity' => 'warning', 'source' => 'journald', 'observed_at' => $t, 'payload' => ['src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-ch-3', 'event_type' => 'sudo.command', 'severity' => 'notice', 'source' => 'journald', 'observed_at' => $t, 'payload' => ['user' => 'admin']],
            ],
        ], $this->deviceToken($a));
        $this->assertSame(200, $status);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $b['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-ch-4', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $t, 'payload' => ['src_ip' => '198.51.100.7']],
            ],
        ], $this->deviceToken($b));
        $this->assertSame(200, $status);

        $portal = new Portal($this->db);
        $this->assertSame(
            [['type' => 'ssh.login_failed', 'count' => 2], ['type' => 'sudo.command', 'count' => 1]],
            $portal->typeCounts($a['device_key']),
            'most common first, this device only',
        );
        // The hour chart follows the same scope: device A's hour holds three events.
        $this->assertSame(3, array_sum(array_column($portal->hourActivity($a['device_key']), 'count')));
        $this->assertSame(1, $portal->hourActivity($b['device_key'])[(int)gmdate('G', time() - 300)]['count']);
        // Unscoped reads the whole fleet: four events.
        $this->assertSame(4, array_sum(array_column($portal->hourActivity(), 'count')));
    }

    /** The chart buckets read the database: events land in their hour of day. */
    public function testHourActivityBuckets(): void
    {
        $device = $this->provision('Pi One');
        $older = gmdate('Y-m-d H:i:s', time() - 3700);
        $newer = gmdate('Y-m-d H:i:s', time() - 300);
        [$status] = $this->call('POST', '/events', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $this->now(),
            'events' => [
                ['event_id' => 'evt-ha-1', 'event_type' => 'ssh.login_failed', 'severity' => 'warning', 'source' => 'journald', 'observed_at' => $older, 'payload' => ['src_ip' => '203.0.113.9']],
                ['event_id' => 'evt-ha-2', 'event_type' => 'ssh.login_success', 'severity' => 'info', 'source' => 'journald', 'observed_at' => $newer, 'payload' => ['src_ip' => '203.0.113.9']],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);

        $activity = (new Portal($this->db))->hourActivity();
        $this->assertCount(24, $activity, 'every hour of the day is a bar, empty or not');
        $sum = array_sum(array_column($activity, 'count'));
        $this->assertSame(2, $sum, 'the two reported events, and nothing invented');
        $this->assertGreaterThanOrEqual(1, $activity[(int)gmdate('G', time() - 300)]['count']);
        $this->assertGreaterThanOrEqual(1, $activity[(int)gmdate('G', time() - 3700)]['count']);
    }
}