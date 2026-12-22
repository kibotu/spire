<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Alerts;

final class AlertsTest extends ApiTestCase
{
    /** A virtual clock, an hour ahead: every timestamp the test writes is derived from it, so no test races the wall clock. */
    private int $t;

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = time() + 3600;
    }

    private function evaluator(): Alerts
    {
        return new Alerts($this->db);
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

        // The delivery record exists even though no mail was sent (spec 10).
        $this->assertNotNull($this->db->one('SELECT * FROM {p}alert_deliveries WHERE alert_id = ?', [(int)$alert['id']]));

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

    public function testSingleFailureDoesNotAlert(): void
    {
        $device = $this->provision('Docker Runner');
        $this->markSeen($device, 0);
        $this->checkAt($device, 'sshd', 'error', $this->t - 60);
        $result = $this->evaluator()->evaluate($this->t);
        $this->assertSame(0, $result['opened'], 'one transient failure is not an alert (spec 10)');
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