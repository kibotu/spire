<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Digest, Mailer};

/** One mail a day with everything that could wait, and silence when there is nothing to say. */
final class DigestTest extends ApiTestCase
{
    /** @var list<array{subject: string, message: string}> */
    private array $mails = [];

    private function digest(?callable $during = null, bool $sent = true): Digest
    {
        return new Digest($this->db, new Mailer(
            $this->config->with('production.admin_email', 'admin@example.com'),
            function (string $to, string $subject, array $headers, string $message) use ($during, $sent): bool {
                $this->mails[] = ['subject' => $subject, 'message' => $message];
                $during === null || $during();
                return $sent;
            },
        ), $this->config);
    }

    /** 2026-12-21 is a Monday. */
    private static function at(string $day, int $hour = 12): int
    {
        return (int)strtotime(sprintf('%s %02d:00:00 UTC', $day, $hour));
    }

    private function alert(string $name, string $detail): void
    {
        $id = (int)$this->deviceRow($this->provision('Pi')['device_key'])['id'];
        $this->db->run('UPDATE {p}devices SET name = ? WHERE id = ?', [$name, $id]);
        $this->db->run(
            "INSERT INTO {p}alerts (rule_id, device_id, status, detail, opened_at) SELECT id, ?, 'open', ?, NOW() FROM {p}alert_rules WHERE name = 'disk_space'",
            [$id, $detail],
        );
    }

    public function testItCarriesTheActionItemsOncePerDay(): void
    {
        $this->alert('Docker Runner', '3.0% free');
        $this->assertNull($this->digest()->maybe(self::at('2026-12-22', 3)), 'not in the middle of the night');
        $this->assertTrue($this->digest()->maybe(self::at('2026-12-22')));
        $this->assertStringContainsString('1 thing to look at', $this->mails[0]['subject']);
        $this->assertStringContainsString('- Docker Runner: Disk is nearly full, 3.0% free', $this->mails[0]['message']);
        $this->assertNull($this->digest()->maybe(self::at('2026-12-22', 18)), 'once a day');
        $this->assertCount(1, $this->mails);
    }

    public function testAQuietDaySaysNothingButAQuietWeekDoes(): void
    {
        $this->assertFalse($this->digest()->maybe(self::at('2026-12-22')));
        $this->assertCount(0, $this->mails);
        $this->assertTrue($this->digest()->maybe(self::at('2026-12-21')), 'a sign of life every Monday');
        $this->assertStringContainsString('All quiet', $this->mails[0]['subject']);
    }

    public function testARequestDuringTheSendDoesNotSendTwice(): void
    {
        $inner = 'not called';
        $digest = $this->digest(function () use (&$inner): void {
            $inner = $this->digest()->maybe(self::at('2026-12-21'));
        });
        $this->assertTrue($digest->maybe(self::at('2026-12-21')));
        $this->assertNull($inner);
        $this->assertCount(1, $this->mails);
    }

    public function testAFailedSendIsTriedAgain(): void
    {
        $this->alert('Docker Runner', '3.0% free');
        $this->assertFalse($this->digest(sent: false)->maybe(self::at('2026-12-22')));
        $this->assertTrue($this->digest()->maybe(self::at('2026-12-22')), 'a failed mail must not claim the day');
        $this->assertCount(2, $this->mails);
        $row = $this->db->one('SELECT sent, open_alerts FROM {p}digest_log WHERE sent_on = ?', ['2026-12-22']);
        $this->assertSame([1, 1], [(int)$row['sent'], (int)$row['open_alerts']]);
        $this->assertNull($this->digest()->maybe(self::at('2026-12-22', 18)), 'once it lands, the day is done');
        $this->assertCount(2, $this->mails);
    }

    public function testControlCharactersCannotForgeLines(): void
    {
        $this->alert("Docker\nRunner", "line1\r\nline2");
        $this->assertTrue($this->digest()->maybe(self::at('2026-12-22')));
        $this->assertStringContainsString('- Docker Runner: Disk is nearly full, line1 line2', $this->mails[0]['message']);
    }
}
