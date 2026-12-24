<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Alerts, Api, Mailer, Request};

/** Signs of an intruder: what raises an alert, what does not, and that only a person closes it. */
final class SecurityAlertsTest extends ApiTestCase
{
    /** A virtual clock, an hour ahead, so no test races the real one. */
    private int $t;
    /** @var list<string> */
    private array $mails = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = time() + 3600;
    }

    private function alerts(): Alerts
    {
        return new Alerts($this->db, new Mailer(
            $this->config->with('production.admin_email', 'admin@example.com'),
            function (string $to, string $subject, array $headers, string $message): bool {
                $this->mails[] = "$subject\n$message";
                return true;
            },
        ), $this->config);
    }

    private function event(array $device, string $type, string $severity, array $payload, int $at): void
    {
        $this->db->run(
            "INSERT INTO {p}security_events (device_id, event_id, event_type, severity, source, payload, observed_at, received_at)
             VALUES (?, ?, ?, ?, 'journald', ?, FROM_UNIXTIME(?), FROM_UNIXTIME(?))",
            [(int)$this->deviceRow($device['device_key'])['id'], 'evt-' . bin2hex(random_bytes(6)), $type, $severity, json_encode($payload), $at, $at],
        );
    }

    private function login(array $device, string $ip, int $at, string $user = 'alice'): void
    {
        $this->event($device, 'ssh.login_success', 'info', ['user' => $user, 'src_ip' => $ip], $at);
    }

    /** @return list<string> "rule/subject" of every alert open after an evaluation at $at */
    private function openAt(int $at): array
    {
        $this->alerts()->evaluate($at);
        return array_map(
            static fn(array $a): string => $a['name'] . '/' . $a['service_name'],
            $this->db->all("SELECT r.name, a.service_name FROM {p}alerts a JOIN {p}alert_rules r ON r.id = a.rule_id WHERE a.status = 'open' ORDER BY r.name, a.service_name"),
        );
    }

    private function acknowledgeAll(int $at): void
    {
        foreach ($this->db->all("SELECT id FROM {p}alerts WHERE status = 'open'") as $alert) {
            $this->assertTrue($this->alerts()->acknowledge((int)$alert['id'], $at));
        }
    }

    public function testLoginFromANewAddressStaysOpenUntilSomeoneAnswers(): void
    {
        $device = $this->provision();
        $this->login($device, '203.0.113.9', $this->t - 60);
        $this->assertSame(['unknown_ssh_login/203.0.113.9'], $this->openAt($this->t));

        // The intruder comes back: that must not close the alert, and must not mail again.
        $this->login($device, '203.0.113.9', $this->t + 10);
        $this->assertSame(['unknown_ssh_login/203.0.113.9'], $this->openAt($this->t + 20));
        $this->assertCount(1, $this->mails);

        // "That was me": the address is familiar from now on.
        $this->acknowledgeAll($this->t + 30);
        $this->login($device, '203.0.113.9', $this->t + 40);
        $this->assertSame([], $this->openAt($this->t + 50));

        // Another address is news, and so is root from the familiar one.
        $this->login($device, '198.51.100.7', $this->t + 60);
        $this->login($device, '203.0.113.9', $this->t + 60, 'root');
        $this->assertSame(['unknown_ssh_login/198.51.100.7', 'unknown_ssh_login/root@203.0.113.9'], $this->openAt($this->t + 70));
    }

    public function testFailedAttemptsDoNotMakeAnAddressFamiliar(): void
    {
        $device = $this->provision();
        $this->event($device, 'ssh.login_failed', 'warning', ['user' => 'alice', 'src_ip' => '203.0.113.9'], $this->t - 120);
        $this->login($device, '203.0.113.9', $this->t - 60);
        $this->assertSame(['unknown_ssh_login/203.0.113.9'], $this->openAt($this->t));
    }

    public function testAGuessedPasswordAlertsEvenFromAFamiliarAddress(): void
    {
        $device = $this->provision();
        $this->login($device, '203.0.113.9', $this->t - 90_000);
        foreach (range(1, 5) as $i) {
            $this->event($device, 'ssh.login_failed', 'warning', ['user' => 'alice', 'src_ip' => '203.0.113.9'], $this->t - 1200 - $i);
        }
        $this->login($device, '203.0.113.9', $this->t - 1000);
        $this->assertSame(['login_after_failures/203.0.113.9'], $this->openAt($this->t));
    }

    public function testSettingUpADeviceIsNotAnIncident(): void
    {
        $device = $this->provision();
        $this->db->run('UPDATE {p}devices SET first_seen_at = FROM_UNIXTIME(?), last_seen_at = FROM_UNIXTIME(?)', [$this->t - 86_400, $this->t]);
        $this->login($device, '198.51.100.7', $this->t - 85_800);
        $this->event($device, 'sudo.command', 'notice', ['user' => 'alice', 'command' => '/bin/ls'], $this->t - 85_800);
        $this->assertSame([], $this->openAt($this->t));
    }

    public function testPrivilegeAndAccountEvidence(): void
    {
        $device = $this->provision();
        $at = $this->t - 60;
        $this->event($device, 'sudo.command', 'notice', ['user' => 'alice', 'command' => '/bin/ls'], $at);
        $this->event($device, 'sudo.denied', 'critical', ['user' => 'mallory', 'command' => '/bin/cat /etc/shadow'], $at);
        $this->event($device, 'sudo.login_failed', 'warning', ['user' => 'carol', 'attempts' => 3], $at);
        $this->event($device, 'account.created', 'critical', ['user' => 'backdoor', 'uid' => '0'], $at);
        $this->event($device, 'account.group_added', 'critical', ['user' => 'mallory', 'group' => 'sudo'], $at);
        $this->event($device, 'log.spoofed', 'critical', ['user' => 'mallory', 'claims' => 'sshd'], $at);
        // Neither of these is worth a mail: a typo, and a package creating its own account.
        $this->event($device, 'sudo.login_failed', 'warning', ['user' => 'dave', 'attempts' => 1], $at);
        $this->event($device, 'account.created', 'notice', ['user' => '_chrony', 'uid' => '104'], $at);
        $this->assertSame([
            'account_change/backdoor', 'account_change/mallory', 'forged_log/mallory', 'new_sudo_user/alice',
            'sudo_denied/carol', 'sudo_denied/mallory',
        ], $this->openAt($this->t));
        $this->assertStringContainsString('/etc/shadow', implode('', $this->mails));

        // Acknowledged means acknowledged, but the next attempt is new evidence.
        $this->acknowledgeAll($this->t + 10);
        $this->assertSame([], $this->openAt($this->t + 20));
        $this->event($device, 'sudo.denied', 'critical', ['user' => 'mallory', 'command' => '/bin/sh'], $this->t + 30);
        $this->assertSame(['sudo_denied/mallory'], $this->openAt($this->t + 40));
    }

    public function testOnlySecurityAlertsCanBeAcknowledged(): void
    {
        $this->provision();
        $this->db->run('UPDATE {p}devices SET last_seen_at = FROM_UNIXTIME(?)', [$this->t - 400]);
        $this->assertSame(['device_unreachable/'], $this->openAt($this->t));
        $id = (int)$this->db->one("SELECT id FROM {p}alerts WHERE status = 'open'")['id'];
        [$status] = $this->call('POST', "/admin/alerts/$id/acknowledge", null, $this->service());
        $this->assertSame(409, $status, 'a silent device does not start talking because someone clicked');
        [$status] = $this->call('POST', '/admin/alerts/999999/acknowledge', null, $this->service());
        $this->assertSame(404, $status);
        [$status] = $this->call('POST', "/admin/alerts/$id/acknowledge", null, ['X-API-Key' => 'test-api-key-not-a-service-key']);
        $this->assertSame(403, $status, 'the read-only key must not silence alerts');
    }

    public function testBruteForceMailsOncePerDeviceAndDay(): void
    {
        $device = $this->provision();
        foreach (['203.0.113.9', '203.0.113.10'] as $ip) {
            foreach (range(1, 5) as $i) {
                $this->event($device, 'ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => $ip], $this->t - 100 - $i);
            }
        }
        $this->assertCount(2, $this->openAt($this->t), 'both are visible');
        $this->assertCount(1, $this->mails, 'a botnet must not fill your inbox');
        $this->openAt($this->t + 400);
        $this->assertCount(1, $this->mails, 'a muted alert is not a failed delivery');
    }

    public function testAHeartbeatRunsTheEvaluationAtMostOnceAMinute(): void
    {
        $api = new Api($this->config->with('app.piggyback.enabled', true), $this->db);
        $silent = $this->provision('Silent');
        $this->db->run('UPDATE {p}devices SET last_seen_at = DATE_SUB(NOW(), INTERVAL 1 HOUR) WHERE device_key = ?', [$silent['device_key']]);
        $alive = $this->provision('Alive');
        $beat = function () use ($api, $alive): int {
            $body = json_encode(['schema_version' => 1, 'device_id' => $alive['device_key'], 'observed_at' => $this->now()]);
            $this->assertSame(200, $api->handle(new Request('POST', '/heartbeat', [], ['x-device-token' => $alive['token']], $body))->status);
            return (int)$this->db->one("SELECT COUNT(*) n FROM {p}alerts WHERE status = 'open'")['n'];
        };
        $this->assertSame(1, $beat(), 'one living device is enough to notice a dead one');
        $this->db->run('DELETE FROM {p}alerts');
        $this->assertSame(0, $beat(), 'the second heartbeat comes too soon');
    }
}
