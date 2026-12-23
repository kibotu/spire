<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Alerts, Digest, Mailer};

/**
 * The daily digest (spec 10): one per day, whenever it runs. The guard is a row
 * in digest_log, so the test proves the guard and the content without a clock.
 */
final class DigestTest extends ApiTestCase
{
    /** @var list<array{subject: string, message: string}> every mail the recorder saw */
    private array $mails = [];

    private function mailer(): Mailer
    {
        return new Mailer(
            $this->config->with('production.admin_email', 'admin@example.com'),
            function (string $to, string $subject, array $headers, string $message): bool {
                $this->mails[] = ['subject' => $subject, 'message' => $message];
                return true;
            },
        );
    }

    private function digest(): Digest
    {
        return new Digest($this->db, $this->mailer(), $this->config);
    }

    /** A device whose last heartbeat is past the stale threshold: one open alert. */
    private function staleDevice(): void
    {
        $device = $this->provision('Docker Runner');
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run('UPDATE {p}devices SET last_seen_at = FROM_UNIXTIME(?) WHERE id = ?', [time() - 400, $id]);
        (new Alerts($this->db, $this->mailer(), $this->config))->evaluate();
    }

    public function testDigestSendsOncePerDay(): void
    {
        $this->assertTrue($this->digest()->maybe(), 'a fresh day has no digest yet');
        $this->assertCount(1, $this->mails);
        $this->assertStringContainsString('daily digest', $this->mails[0]['subject']);

        // The same day: the guard holds, however often traffic touches the server.
        $this->assertNull($this->digest()->maybe());
        $this->assertCount(1, $this->mails, 'no second mail on the same day');

        $row = $this->db->one('SELECT sent, open_alerts FROM {p}digest_log');
        $this->assertSame(1, (int)$row['sent'], 'the row records that mail landed');
        $this->assertSame(0, (int)$row['open_alerts'], 'nothing to say yet');
    }

    public function testDigestCarriesTheOpenAlerts(): void
    {
        $this->staleDevice();
        $this->assertTrue($this->digest()->maybe());
        $this->assertStringContainsString('device_unreachable', $this->mails[0]['message']);
        $this->assertStringContainsString('Docker Runner', $this->mails[0]['message']);
        $row = $this->db->one('SELECT open_alerts FROM {p}digest_log');
        $this->assertSame(1, (int)$row['open_alerts'], 'the row counts what the digest counted');
    }

    public function testReentrantDigestDuringSendDoesNotSendTwice(): void
    {
        $inner = 'not-called';
        $digest = null;
        $mailer = new Mailer(
            $this->config->with('production.admin_email', 'admin@example.com'),
            function (string $to, string $subject, array $headers, string $message) use (&$inner, &$digest): bool {
                $this->mails[] = ['subject' => $subject, 'message' => $message];
                $inner = $digest->maybe(); // another request arrives while this one sends
                return true;
            },
        );
        $digest = new Digest($this->db, $mailer, $this->config);
        $this->assertTrue($digest->maybe());
        $this->assertNull($inner, 'the claimed day blocks a second digest before mail goes out');
        $this->assertCount(1, $this->mails);
        $this->assertSame(1, (int)$this->db->one('SELECT sent FROM {p}digest_log')['sent'], 'the outer run records the send');
    }

    public function testDigestFlattensControlCharactersInLegacyRows(): void
    {
        $device = $this->provision('Docker Runner');
        $deviceId = (int)$this->deviceRow($device['device_key'])['id'];
        $this->db->run('UPDATE {p}devices SET name = ? WHERE id = ?', ["Docker\nRunner", $deviceId]);
        $ruleId = (int)$this->db->one("SELECT id FROM {p}alert_rules WHERE name = 'disk_space'")['id'];
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, service_name, status, detail, opened_at)
             VALUES (?, ?, ?, 'open', ?, NOW())",
            [$ruleId, $deviceId, "svc\nX", "line1\r\nline2"],
        );
        $this->assertTrue($this->digest()->maybe());
        $this->assertStringContainsString('disk_space / svc X on Docker Runner: line1 line2', $this->mails[0]['message']);
    }

    public function testDigestCountsFindings(): void
    {
        $device = $this->provision('Docker Runner');
        [$status] = $this->call('POST', '/trivy', [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'scan_id' => 'scan-digest',
            'observed_at' => $this->now(), 'target' => 'filesystem', 'status' => 'ok',
            'findings' => [
                ['vulnerability_id' => 'CVE-2026-9999', 'package' => 'openssl', 'installed_version' => '3.0.0', 'severity' => 'CRITICAL'],
                ['vulnerability_id' => 'CVE-2026-9998', 'package' => 'zlib', 'installed_version' => '1.3', 'severity' => 'HIGH'],
            ],
        ], $this->deviceToken($device));
        $this->assertSame(200, $status);

        $this->assertTrue($this->digest()->maybe());
        $this->assertStringContainsString('Open findings: 2 (CRITICAL 1, HIGH 1)', $this->mails[0]['message']);
    }
}
