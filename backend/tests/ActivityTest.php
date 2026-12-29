<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Activity;

/** Events as sentences, grouped by whoever is behind them. */
final class ActivityTest extends ApiTestCase
{
    private static function event(string $type, array $payload, string $severity = 'info', int $ts = 1_766_400_000): array
    {
        return ['event_type' => $type, 'severity' => $severity, 'payload' => $payload, 'ts' => $ts, 'device_key' => 'pi-1', 'device_name' => 'Pi'];
    }

    public function testEventsReadLikeSentences(): void
    {
        $cases = [
            ['ssh.login_success', ['user' => 'alice', 'src_ip' => '198.51.100.7'], 'info', 'person', 'normal', 'logged in from 198.51.100.7', ''],
            ['ssh.login_success', ['user' => 'root', 'src_ip' => '198.51.100.7'], 'info', 'person', 'warn', 'logged in from 198.51.100.7', ''],
            ['ssh.login_failed', ['user' => 'admin', 'src_ip' => '203.0.113.9'], 'warning', 'stranger', 'warn', 'failed to log in as admin', ''],
            ['sudo.command', ['user' => 'alice', 'command' => '/usr/bin/systemctl restart nginx'], 'notice', 'person', 'normal', 'ran as root', 'systemctl restart nginx'],
            ['sudo.command', ['user' => 'ansible', 'command' => "/bin/sh -c 'echo BECOME-SUCCESS-abc ; python3'"], 'notice', 'automation', 'quiet', 'ran an Ansible task as root', ''],
            ['sudo.denied', ['user' => 'mallory', 'command' => '/bin/sh'], 'critical', 'person', 'bad', 'was refused sudo', 'sh'],
            ['log.spoofed', ['user' => 'mallory', 'claims' => 'sshd'], 'critical', 'person', 'bad', 'forged a log line that pretends to be sshd', ''],
            ['account.created', ['user' => 'backdoor', 'uid' => '0'], 'critical', 'system', 'bad', 'account backdoor was created with root rights', ''],
            ['service.failed', ['unit' => 'nginx.service'], 'error', 'system', 'warn', 'nginx failed', ''],
            // A dead link is not a broken service.
            ['service.failed', ['unit' => 'backup.service', 'cause' => 'network'], 'error', 'system', 'normal', 'backup failed because the network was down', ''],
            ['router.reboot', [], 'info', 'system', 'normal', 'router.reboot', ''],
        ];
        foreach ($cases as [$type, $payload, $severity, $actor, $tone, $text, $code]) {
            $e = Activity::describe(self::event($type, $payload, $severity), [], ['ansible']);
            $this->assertSame([$actor, $tone, $text, $code], [$e['actor']['type'], $e['tone'], $e['text'], $e['code']], $type);
        }
    }

    public function testATypoIsYoursAndAGuessIsNot(): void
    {
        $failed = self::event('ssh.login_failed', ['user' => 'alice', 'src_ip' => '198.51.100.7'], 'warning');
        $this->assertSame('alice', Activity::describe($failed, ['alice|198.51.100.7' => 1])['actor']['name']);
        $this->assertSame('Someone at 198.51.100.7', Activity::describe($failed, ['alice|192.0.2.1' => 1])['actor']['name'], 'typing a name does not make you that person');
        $this->assertSame('stranger', Activity::describe($failed, ['alice|198.51.100.7' => $failed['ts'] + 60])['actor']['type'], 'getting in later does not make the guesses yours');
    }

    public function testHostilePayloadsDoNotBreakThePage(): void
    {
        foreach ([null, 'not json', '[]', '{"user":{"a":1},"command":["x"]}'] as $payload) {
            $e = Activity::describe(['payload' => $payload] + self::event('sudo.command', []));
            $this->assertSame('system', $e['actor']['type']);
        }
    }

    public function testRepeatedActionsBecomeOneLineAndTroubleComesFirst(): void
    {
        $describe = static fn(array $e): array => Activity::describe($e, [], ['ansible']);
        $groups = Activity::group(array_map($describe, [
            self::event('sudo.command', ['user' => 'ansible', 'command' => '/bin/ls'], 'notice', 500),
            self::event('sudo.command', ['user' => 'alice', 'command' => '/bin/ls'], 'notice', 400),
            self::event('sudo.command', ['user' => 'alice', 'command' => '/bin/ls'], 'notice', 300),
            self::event('ssh.login_failed', ['user' => 'root', 'src_ip' => '203.0.113.9'], 'warning', 200),
        ]));
        $this->assertSame(['Strangers', 'alice', 'ansible'], array_column($groups, 'name'));
        $this->assertCount(1, $groups[1]['lines']);
        $this->assertSame([2, 300, 400], [$groups[1]['lines'][0]['count'], $groups[1]['lines'][0]['first'], $groups[1]['lines'][0]['last']]);
    }

    public function testStrangersShareOneEntryWithALinePerAddress(): void
    {
        $tries = [['root', '203.0.113.9'], ['admin', '203.0.113.9'], ['root', '203.0.113.9'], ['pi', '198.51.100.7']];
        $groups = Activity::group(array_map(static fn(array $t): array => Activity::describe(self::event('ssh.login_failed', ['user' => $t[0], 'src_ip' => $t[1]], 'warning')), $tries));
        $this->assertCount(1, $groups);
        $this->assertSame([['failed to log in from 203.0.113.9', 'as root, admin', 3], ['failed to log in from 198.51.100.7', 'as pi', 1]],
            array_map(static fn(array $l): array => [$l['text'], $l['note'], $l['count']], $groups[0]['lines']));
    }

    public function testAGuessedLoginLooksAlarming(): void
    {
        $pi = $this->provision('Pi');
        $this->db->run('UPDATE {p}devices SET first_seen_at = DATE_SUB(NOW(), INTERVAL 2 DAY)');
        $event = static fn(int $n, string $type, string $ip, int $ago): array => ['event_id' => "evt-0000000$n", 'event_type' => $type, 'severity' => 'info', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $ago), 'payload' => ['user' => 'alice', 'src_ip' => $ip]];
        $events = array_map(static fn(int $n): array => $event($n, 'ssh.login_failed', '203.0.113.9', 600 - $n), range(1, 5));
        array_push($events, $event(6, 'ssh.login_success', '203.0.113.9', 500), $event(7, 'ssh.login_success', '198.51.100.7', 400), $event(8, 'ssh.login_success', '198.51.100.7', 300));
        $this->call('POST', '/events', ['schema_version' => 1, 'device_id' => $pi['device_key'], 'observed_at' => $this->now(), 'events' => $events], $this->deviceToken($pi));

        // The answer must not depend on whether the failures are part of the filter.
        [, $body] = $this->call('GET', '/admin/activity', null, $this->service(), ['who' => 'user:alice']);
        $this->assertSame(['normal', 'warn', 'bad'], array_column($body['events'], 'tone'), 'newest first: known address, new address, guessed');
    }

    public function testAFloodDrawsAsAFewDots(): void
    {
        $events = [];
        for ($i = 0; $i < 1000; $i++) {
            $events[] = Activity::describe(self::event('ssh.login_failed', ['user' => "u$i", 'src_ip' => '203.0.113.9'], 'warning', 1_766_400_000 + $i));
        }
        $marks = Activity::marks($events, 1_766_400_000 - 86_400, 1_766_400_000);
        $this->assertLessThan(5, count($marks));
        $this->assertSame(1000, array_sum(array_column($marks, 'n')));
    }

    public function testHugeHistorySaysWhatTheFilterMatched(): void
    {
        $device = $this->provision('Pi');
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $at = $this->now();
        $tuples = [];
        $params = [];
        for ($i = 1; $i <= 5001; $i++) {
            $ssh = $i <= 11;
            $tuples[] = "(?, ?, ?, ?, 'journald', ?, ?)";
            array_push(
                $params,
                $id,
                'evt-' . str_pad((string)$i, 8, '0', STR_PAD_LEFT),
                $ssh ? 'ssh.login_failed' : 'sudo.command',
                $ssh ? 'warning' : 'notice',
                $ssh ? '{"user":"root","src_ip":"203.0.113.9"}' : '{"user":"alice","command":"/bin/true"}',
                $at,
            );
        }
        for ($offset = 0; $offset < 5001; $offset += 500) {
            $this->db->run(
                'INSERT INTO {p}security_events (device_id, event_id, event_type, severity, source, payload, observed_at) VALUES '
                    . implode(', ', array_slice($tuples, $offset, 500)),
                array_slice($params, $offset * 6, 500 * 6),
            );
        }

        [$status, $body] = $this->call('GET', '/admin/activity', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertSame(5000, $body['shown']);
        $this->assertSame(5001, $body['total']);
        $this->assertTrue($body['truncated']);

        [, $body] = $this->call('GET', '/admin/activity', null, $this->service(), ['who' => 'user:alice']);
        $this->assertSame(4990, $body['shown']);
        $this->assertSame(4990, $body['total'], 'total counts what the filter matched');
        $this->assertTrue($body['truncated']);

        [, $body] = $this->call('GET', '/admin/activity', null, $this->service(), ['attention' => '1']);
        $this->assertSame(10, $body['shown']);
        $this->assertSame(10, $body['total']);
        $this->assertTrue($body['truncated']);
    }

    public function testFilters(): void
    {
        $a = $this->provision('A');
        $b = $this->provision('B');
        $send = function (array $device, string $type, array $payload, int $n): void {
            [$status] = $this->call('POST', '/events', ['schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $this->now(),
                'events' => [['event_id' => "evt-0000000$n", 'event_type' => $type, 'severity' => 'info', 'payload' => $payload]]], $this->deviceToken($device));
            $this->assertSame(200, $status);
        };
        $send($a, 'ssh.login_success', ['user' => 'alice', 'src_ip' => '198.51.100.7'], 1);
        $send($a, 'sudo.command', ['user' => 'alice', 'command' => '/bin/cat 100%_sure'], 2);
        $send($b, 'ssh.login_failed', ['user' => 'root', 'src_ip' => '203.0.113.9'], 3);
        $send($b, 'router.reboot', [], 4);

        $shown = function (array $query): int {
            [$status, $body] = $this->call('GET', '/admin/activity', null, $this->service(), $query);
            $this->assertSame(200, $status, json_encode($query));
            return $body['shown'];
        };
        $this->assertSame(4, $shown([]));
        $this->assertSame(2, $shown(['device' => $a['device_key']]));
        $this->assertSame(2, $shown(['who' => 'user:alice']));
        $this->assertSame(2, $shown(['kind' => 'login']));
        $this->assertSame(1, $shown(['kind' => 'other']));
        $this->assertSame(1, $shown(['src' => '203.0.113.9']));
        $this->assertSame(2, $shown(['attention' => '1']), 'the failed login, and the first one from a new address');
        $this->assertSame(1, $shown(['q' => '100%_sure']));
        $this->assertSame(0, $shown(['q' => '%%']), 'wildcards are searched for, not executed');

        foreach ([[['device' => 'nope'], 404], [['kind' => 'nope'], 422], [['src' => 'nope'], 422], [['hours' => '0'], 422], [['hours' => '99999'], 422]] as [$query, $want]) {
            [$status] = $this->call('GET', '/admin/activity', null, $this->service(), $query);
            $this->assertSame($want, $status, json_encode($query));
        }
        [$status] = $this->call('GET', '/admin/activity', null, $this->deviceToken($a));
        $this->assertSame(401, $status, 'a device never reads what the others do');
    }
}
