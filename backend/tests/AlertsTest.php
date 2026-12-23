<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Alerts, Config, Mailer};

final class AlertsTest extends ApiTestCase
{
    /** A virtual clock, an hour ahead: every timestamp the test writes is derived from it, so no test races the wall clock. */
    private int $t;
    /** @var list<array{subject: string, message: string}> every mail the recording transport saw */
    private array $mails = [];
    private bool $mailFails = false;

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = time() + 3600;
    }

    /** A Mailer whose transport records instead of sending: tests assert behavior, not mail servers. */
    private function mailer(): Mailer
    {
        return new Mailer(
            $this->config->with('production.admin_email', 'admin@example.com'),
            function (string $to, string $subject, array $headers, string $message): bool {
                $this->mails[] = ['subject' => $subject, 'message' => $message];
                return !$this->mailFails;
            },
        );
    }

    private function evaluator(?Config $config = null): Alerts
    {
        return new Alerts($this->db, $this->mailer(), $config ?? $this->config);
    }

    /** One security event as the journal bridge would write it: its own moment, its payload. */
    private function eventAt(array $device, string $type, string $severity, array $payload, int $at): void
    {
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run(
            'INSERT INTO {p}security_events (device_id, event_id, event_type, severity, source, payload, observed_at, received_at)
             VALUES (?, ?, ?, ?, ?, ?, FROM_UNIXTIME(?), FROM_UNIXTIME(?))',
            [
                $id,
                'evt-' . $at . '-' . substr(md5(json_encode($payload)), 0, 8),
                $type,
                $severity,
                'journald',
                json_encode($payload),
                $at,
                $at,
            ],
        );
    }

    /** One metric sample as a collector would write it. */
    private function metricAt(array $device, string $name, float $value, int $at): void
    {
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run(
            'INSERT INTO {p}metric_samples (device_id, metric_name, value, observed_at) VALUES (?, ?, ?, FROM_UNIXTIME(?))',
            [$id, $name, $value, $at],
        );
    }

    /** Marks a device as last seen at the given virtual time (as a heartbeat would). */
    private function markSeen(array $device, int $secondsAgo): void
    {
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run(
            'UPDATE {p}devices SET first_seen_at = FROM_UNIXTIME(?), last_seen_at = FROM_UNIXTIME(?) WHERE id = ?',
            [$this->t - 86400, $this->t - $secondsAgo, $id],
        );
    }

    /** Drops a heartbeat row received at the given virtual time. */
    private function heartbeatAt(array $device, int $at): void
    {
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run(
            'INSERT INTO {p}heartbeats (device_id, observed_at, received_at) VALUES (?, FROM_UNIXTIME(?), FROM_UNIXTIME(?))',
            [$id, $at - 60, $at],
        );
    }

    private function checkAt(array $device, string $service, string $status, int $at): void
    {
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run(
            'INSERT INTO {p}service_checks (device_id, service_name, status, checked_at, received_at) VALUES (?, ?, ?, FROM_UNIXTIME(?), FROM_UNIXTIME(?))',
            [$id, $service, $status, $at, $at],
        );
    }

    public function testUnreachableDeviceAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 400); // last heartbeat 400 s ago: past the 180 s stale threshold

        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened']);
        $alert = $this->db->one("SELECT * FROM {p}alerts WHERE status = 'open'");
        $this->assertNotNull($alert);
        $this->assertSame('device_unreachable', $this->db->one('SELECT name FROM {p}alert_rules WHERE id = ?', [(int)$alert['rule_id']])['name']);
        $this->assertSame((int)$this->deviceRow($device['device_key'])['id'], (int)$alert['device_id']);

        // The delivery record exists and the mail landed (spec 10).
        $this->assertNotNull($this->db->one("SELECT * FROM {p}alert_deliveries WHERE alert_id = ? AND sent = 1", [(int)$alert['id']]));

        // One fresh heartbeat is not enough: recovery needs two (spec 5.1).
        $this->heartbeatAt($device, $this->t + 10);
        $this->assertSame(0, $this->evaluator()->evaluate($this->t + 20)['resolved']);
        $this->assertNotNull($this->db->one("SELECT id FROM {p}alerts WHERE status = 'open'"));

        $this->heartbeatAt($device, $this->t + 30);
        $result = $this->evaluator()->evaluate($this->t + 40);
        $this->assertSame(1, $result['resolved']);
        $this->assertNotNull($this->db->one("SELECT resolved_at FROM {p}alerts WHERE id = ?", [(int)$alert['id']]));
    }

    public function testNeverSeenDeviceDoesNotAlert(): void
    {
        $this->provision('MagicMirror'); // registered but never reported: no false alarm
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(0, $result['opened']);
    }

    public function testRepeatedEvaluationDoesNotDoubleAlert(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 400);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t)['opened']);
        $this->assertSame(0, $this->evaluator()->evaluate($this->t + 60)['opened'], 'deduplication: one open alert per rule and device');
    }

    public function testServiceFailuresAlertAndRecover(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 0); // host is online; only the service is down

        $this->checkAt($device, 'docker', 'error', $this->t - 120);
        $this->checkAt($device, 'docker', 'error', $this->t - 60);
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened']);
        $alert = $this->db->one("SELECT * FROM {p}alerts WHERE status = 'open'");
        $this->assertSame('service_down', $this->db->one('SELECT name FROM {p}alert_rules WHERE id = ?', [(int)$alert['rule_id']])['name']);
        $this->assertSame('docker', $alert['service_name']);

        // Two ok checks recover it.
        $this->checkAt($device, 'docker', 'ok', $this->t + 10);
        $this->checkAt($device, 'docker', 'ok', $this->t + 20);
        $result = $this->evaluator()->evaluate($this->t + 30);
        $this->assertSame(1, $result['resolved']);
    }

    public function testOpenAlertDeliversEmail(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 400);

        $this->evaluator()->evaluate($this->t);
        $this->assertCount(1, $this->mails, 'one notification on the transition to active');
        $this->assertStringContainsString('device_unreachable', $this->mails[0]['subject']);
        $this->assertStringContainsString('Docker Runner', $this->mails[0]['subject']);
        $row = $this->db->one(
            "SELECT d.sent, d.result FROM {p}alert_deliveries d JOIN {p}alerts a ON a.id = d.alert_id WHERE a.status = 'open'"
        );
        $this->assertSame(1, (int)$row['sent']);
        $this->assertSame('sent', $row['result']);
        $this->assertStringContainsString('no heartbeat since', $this->mails[0]['message']);
    }

    /** Spec 10: bounded retry — five attempts, exponential spacing, then it stops. */
    public function testFailedDeliveryIsRetriedWithBackoff(): void
    {
        $this->mailFails = true;
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 400);

        $this->evaluator()->evaluate($this->t); // attempt 1
        $this->assertCount(1, $this->mails);
        $row = $this->db->one('SELECT sent, result FROM {p}alert_deliveries');
        $this->assertSame(0, (int)$row['sent'], 'a failed delivery is recorded, not hidden');
        $this->assertSame('failed', $row['result']);

        $this->evaluator()->evaluate($this->t + 120);
        $this->assertCount(1, $this->mails, 'no retry inside the 5-minute backoff window');

        $this->evaluator()->evaluate($this->t + 600);  // attempt 2
        $this->assertCount(2, $this->mails);
        $this->evaluator()->evaluate($this->t + 1500); // attempt 3 (10 min after the last)
        $this->assertCount(3, $this->mails);
        $this->evaluator()->evaluate($this->t + 3300); // attempt 4 (20 min)
        $this->assertCount(4, $this->mails);
        $this->evaluator()->evaluate($this->t + 5700); // attempt 5 (40 min)
        $this->assertCount(5, $this->mails);
        // Five attempts is the cap: no sixth, however long the outage.
        $this->evaluator()->evaluate($this->t + 86400);
        $this->assertCount(5, $this->mails);
        $this->assertSame(5, (int)$this->db->one('SELECT COUNT(*) n FROM {p}alert_deliveries')['n']);
    }

    public function testRecoveryNotifiesToo(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 400);
        $this->evaluator()->evaluate($this->t);

        $this->heartbeatAt($device, $this->t + 10);
        $this->heartbeatAt($device, $this->t + 20);
        $this->evaluator()->evaluate($this->t + 40);
        $this->assertCount(2, $this->mails, 'open notification, then the recovery one');
        $this->assertStringContainsString('recovered', $this->mails[1]['subject']);
        $this->assertSame(
            ['sent', 'sent'],
            array_column($this->db->all('SELECT result FROM {p}alert_deliveries ORDER BY id'), 'result'),
        );
    }

    public function testSingleFailureDoesNotAlert(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 0);
        $this->checkAt($device, 'sshd', 'error', $this->t - 60);
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(0, $result['opened'], 'one transient failure is not an alert (spec 10)');
    }

    public function testBruteForceAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        // Five failures from one address inside the window (spec 10 default: 5 in 600 s).
        foreach (range(1, 5) as $i) {
            $this->eventAt($device, 'ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t - 100 - $i);
        }
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened']);
        $alert = $this->db->one("SELECT service_name FROM {p}alerts WHERE status = 'open'");
        $this->assertSame('203.0.113.9', $alert['service_name'], 'the source carries the alert');

        // Inside the window: the pattern is not over.
        $this->assertSame(0, $this->evaluator()->evaluate($this->t + 300)['resolved']);
        // Past the window with no new failures: recovered.
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 700)['resolved']);
    }

    public function testUnknownLoginAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        // A failure first, then a success from an address the device has seen:
        // not unknown. And a success from an address it has never seen: unknown.
        $this->eventAt($device, 'ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '198.51.100.7'], $this->t - 120);
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '198.51.100.7'], $this->t - 60);
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t - 60);
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened'], 'only the unseen source raises the alert');
        $this->assertSame('203.0.113.9', $this->db->one("SELECT service_name FROM {p}alerts WHERE status = 'open'")['service_name']);

        // The address is seen again: no longer unknown.
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t + 10);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 20)['resolved']);
    }

    /**
     * The churn fix (owner report 2026-12-23): the first-sighting query keeps
     * returning every historical first login, so the old rule re-opened the
     * same alert after every recovery — open → resolve → open, at every
     * evaluation, mailing each time. A source is alerted on once, then it is
     * known.
     */
    public function testUnknownLoginAlertsOncePerSource(): void
    {
        $device = $this->provision('Docker Runner');
        // A first login from a new source: the alert.
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t - 60);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t)['opened']);

        // The source is seen again: it resolves - and that is the end of it.
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t + 10);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 20)['resolved']);

        // The same source logs in again: no re-alert.
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t + 30);
        $result = $this->evaluator()->evaluate($this->t + 40);
        $this->assertSame(0, $result['opened'], 'the historical first sighting must not re-fire after recovery');
        $this->assertNull($this->db->one("SELECT id FROM {p}alerts WHERE status = 'open'"));

        // A genuinely new source still alerts.
        $this->eventAt($device, 'ssh.login_success', 'info', ['user' => 'admin', 'src_ip' => '198.51.100.7'], $this->t + 50);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 60)['opened']);
    }

    /** An alert is an action item: a finding without a known fix raises none. */
    public function testVulnerabilityAlertsRequireAFix(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-fix-1',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [
                ['vulnerability_id' => 'CVE-2026-0001', 'package' => 'bash', 'installed_version' => '5.0', 'severity' => 'HIGH'],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(0, $this->evaluator()->evaluate($this->t)['opened'], 'no fix reported, no action item');

        // A fix published: the alert appears, naming the upgrade.
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-fix-2',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [
                ['vulnerability_id' => 'CVE-2026-0002', 'package' => 'openssl', 'installed_version' => '3.0.0', 'fixed_version' => '3.0.2', 'severity' => 'HIGH'],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $result = $this->evaluator()->evaluate($this->t + 10);
        $this->assertSame(1, $result['opened']);
        $detail = (string)$this->db->one("SELECT detail FROM {p}alerts WHERE status = 'open'")['detail'];
        $this->assertStringContainsString('openssl', $detail);
        $this->assertStringContainsString('3.0.2', $detail, 'the upgrade is the action item');
        $this->assertCount(1, $this->mails);
    }

    /**
     * The one-time migration close: alerts opened before fix-gating (their
     * detail names no upgrade) close silently — 137 "recovered!" mails at once
     * would be noise of a different kind. A genuine recovery still notifies.
     */
    public function testStaleNoFixAlertsCloseSilently(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-stale',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [
                ['vulnerability_id' => 'CVE-2026-0001', 'package' => 'bash', 'installed_version' => '5.0', 'severity' => 'HIGH'],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);

        // The alert as the pre-gating evaluator would have opened it: no fix named.
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $ruleId = (int)$this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'high_vulnerability'")['id'];
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, FROM_UNIXTIME(?))",
            [$ruleId, $deviceId, 'bash', 'CVE-2026-0001 on bash (installed 5.0)', $this->t - 60],
        );

        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['resolved'], 'the stale alert closes: the package has no fixable finding');
        $this->assertSame(0, $result['opened'], 'and the no-fix finding opens no alert');
        $this->assertCount(0, $this->mails, 'the migration close does not mail');
        $this->assertNotNull($this->db->one("SELECT resolved_at FROM {p}alerts")['resolved_at']);
    }

    public function testDiskAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        $this->metricAt($device, 'disk.free_percent', 10.0, $this->t - 30);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t)['opened']);
        $detail = (string)$this->db->one("SELECT detail FROM {p}alerts WHERE status = 'open'")['detail'];
        $this->assertStringContainsString('critical below 5%', $detail, 'the critical threshold rides in the detail');
        $this->metricAt($device, 'disk.free_percent', 50.0, $this->t - 10);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 10)['resolved']);
    }

    public function testCpuAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        $this->metricAt($device, 'cpu.util_percent', 95.0, $this->t - 200);
        $this->metricAt($device, 'cpu.util_percent', 95.0, $this->t - 100);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t)['opened'], 'mean 95 inside the window, above 90');
        // A quiet sample pulls the mean to 70: recovered.
        $this->metricAt($device, 'cpu.util_percent', 20.0, $this->t - 50);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 10)['resolved']);
    }

    public function testTemperatureAlertsAndRecovers(): void
    {
        $device = $this->provision('Docker Runner');
        $this->metricAt($device, 'hw.temp_celsius', 80.0, $this->t - 30);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t)['opened'], '80°C is above the default 70 ceiling');
        $this->metricAt($device, 'hw.temp_celsius', 60.0, $this->t - 10);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 10)['resolved']);

        // Spec 5.1: the ceiling is device-specific - 90 keeps 80 quiet on this one.
        $other = $this->provision('Warm Pi');
        $otherKey = (string)$this->deviceRow($other['device_key'])['device_key'];
        $this->metricAt($other, 'hw.temp_celsius', 80.0, $this->t - 30);
        $this->assertSame(
            0,
            $this->evaluator($this->config->with('alerts.temperature.devices.' . $otherKey, 90))->evaluate($this->t + 20)['opened'],
            'a per-device ceiling wins over the global default',
        );
    }

    public function testVulnerabilityAlertsAndResolve(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-vuln-1',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [
                ['vulnerability_id' => 'CVE-2026-0001', 'package' => 'openssl', 'installed_version' => '3.0.0', 'fixed_version' => '3.0.1', 'severity' => 'CRITICAL'],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);

        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened'], 'a new critical finding raises an alert');
        $alert = $this->db->one("SELECT service_name, detail FROM {p}alerts WHERE status = 'open'");
        $this->assertSame('openssl', $alert['service_name'], 'one alert per device and package');
        $this->assertStringContainsString('CVE-2026-0001', (string)$alert['detail']);
        $this->assertStringContainsString('3.0.1', (string)$alert['detail'], 'the fixed version travels with the alert');

        // A successful comparable scan without the finding: resolved (spec 5.4/10).
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-vuln-2',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame(1, $this->evaluator()->evaluate($this->t + 10)['resolved']);
    }

    public function testMalformedSourceAddressIsIgnoredAndValidOneStillAlerts(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 0);
        // Payload text must never become an alert key or crash the rule.
        foreach (range(1, 5) as $i) {
            $this->eventAt($device, 'ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => str_repeat('x', 70) . "\nBcc: x@example.test"], $this->t - 100 - $i);
        }
        foreach (range(1, 5) as $i) {
            $this->eventAt($device, 'ssh.login_failed', 'warning', ['user' => 'admin', 'src_ip' => '203.0.113.9'], $this->t - 100 - $i);
        }
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(1, $result['opened'], 'only the real address raises an alert');
        $this->assertSame(
            ['203.0.113.9'],
            array_column($this->db->all("SELECT service_name FROM {p}alerts WHERE status = 'open'"), 'service_name'),
        );
    }

    public function testRetryFlattensLegacyControlCharactersInTheStoredAlert(): void
    {
        $device = $this->provision('Docker Runner');
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $ruleId = (int)$this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'ssh_brute_force'")['id'];
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, FROM_UNIXTIME(?))",
            [$ruleId, $deviceId, "203.0.113.9\r\nBcc: evil@example.test", "failed\nmore", $this->t - 60],
        );
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(0, $result['opened']);
        $this->assertCount(1, $this->mails);
        $this->assertStringNotContainsString("\n", $this->mails[0]['subject']);
        $this->assertStringNotContainsString("\r", $this->mails[0]['subject']);
        $this->assertStringContainsString('203.0.113.9 Bcc: evil@example.test', $this->mails[0]['subject']);
        $this->assertStringContainsString("Detail:   failed more\n", $this->mails[0]['message']);
    }

    public function testDatabaseRejectsASecondOpenAlertButAllowsResolvedHistory(): void
    {
        $device = $this->provision('Docker Runner');
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $ruleId = (int)$this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'disk_space'")['id'];
        $insert = fn(string $status): int => $this->db->run(
            'INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at, resolved_at)
             VALUES (?, ?, ?, ?, ?, NOW(), ?)',
            [$ruleId, $deviceId, '', $status, 'probe', $status === 'resolved' ? $this->now() : null],
        );
        $this->assertSame(1, $insert('open'));
        try {
            $insert('open');
            $this->fail('a second open alert for the same rule, device and service must be rejected');
        } catch (\PDOException $e) {
            $this->assertStringContainsString('Duplicate entry', $e->getMessage());
        }
        $this->assertSame(1, $insert('resolved'));
        $this->assertSame(1, $insert('resolved'), 'resolved history is not constrained');
        $this->assertSame(3, (int)$this->db->one('SELECT COUNT(*) n FROM {p}alerts')['n']);
    }

    public function testEvaluateEndpointNeedsAdmin(): void
    {
        $device = $this->provision('Pi One');
        [$status] = $this->call('POST', '/admin/evaluate', null, $this->deviceToken($device));
        $this->assertSame(401, $status);
        [$status, $body] = $this->call('POST', '/admin/evaluate', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertArrayHasKey('opened', $body);
        $this->assertArrayHasKey('resolved', $body);
    }
}