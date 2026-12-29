<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\Schedules;

/**
 * The next-run calculator, at fixed moments: the five cron fields with lists,
 * ranges, steps and names; vixie's day rule; the @words and the anacron
 * keywords with their delay; the device's timezone, across a DST change; and
 * "unknown" for everything the portal must not guess.
 */
final class ScheduleSpecTest extends TestCase
{
    /** 2026-01-15 10:00 UTC: a Thursday, winter time in Europe/Berlin (UTC+1). */
    private const WINTER = 1768471200;

    private function at(string $spec, string $tz = 'Europe/Berlin', ?int $now = null): ?int
    {
        return Schedules::nextRun($spec, $tz, $now ?? self::WINTER);
    }

    private function iso(?int $ts): ?string
    {
        return $ts === null ? null : gmdate('Y-m-d H:i:s', $ts);
    }

    public function testCronFields(): void
    {
        // Thursday 11:00 local: the next quarter hour is 11:15.
        $this->assertSame('2026-01-15 10:15:00', $this->iso($this->at('*/15 * * * *')));
        // 9, 11, 13, 15, 17 minutes past every hour; 10:09 has passed, 11:09 has not.
        $this->assertSame('2026-01-15 10:09:00', $this->iso($this->at('9-17/2 * * * *')));
        // Monday and Thursday at 3; today's 3 is past, and Monday comes first.
        $this->assertSame('2026-01-19 02:00:00', $this->iso($this->at('0 3 * * 1,4')));
        // Weekday and month names are cron names.
        $this->assertSame('2026-01-19 08:00:00', $this->iso($this->at('0 9 * * mon')));
        $this->assertSame('2026-01-31 23:00:00', $this->iso($this->at('0 0 1 feb *')));
        // 7 counts as Sunday.
        $this->assertSame('2026-01-17 23:00:00', $this->iso($this->at('0 0 * * 7')));
    }

    public function testBothDayFieldsRestrictedMeansEither(): void
    {
        // The 13th, or any Friday: Friday the 16th comes first.
        $this->assertSame('2026-01-15 23:00:00', $this->iso($this->at('0 0 13 * 5')));
        // February 30th never comes.
        $this->assertNull($this->at('0 0 30 2 *'));
        // A typo is not a schedule.
        $this->assertNull($this->at('every day at nine'));
        $this->assertNull($this->at('70 * * * *'));
    }

    public function testKeywordsAndAnacronDelay(): void
    {
        $this->assertSame('2026-01-15 11:00:00', $this->iso($this->at('hourly')));
        $this->assertSame('2026-01-15 23:00:00', $this->iso($this->at('daily')));
        $this->assertSame('2026-01-15 23:00:00', $this->iso($this->at('@daily')));
        $this->assertSame('2026-01-17 23:00:00', $this->iso($this->at('weekly')));
        $this->assertSame('2026-01-31 23:00:00', $this->iso($this->at('monthly')));
        $this->assertSame('2026-12-31 23:00:00', $this->iso($this->at('@annually')));
        // anacron's "daily +5m": five past the daily boundary.
        $this->assertSame('2026-01-15 23:05:00', $this->iso($this->at('daily +5m')));
        // A period in days has no anchor: the portal must not guess.
        $this->assertNull($this->at('every 10d'));
        $this->assertNull($this->at('@reboot'));
        $this->assertNull($this->at('once'));
        $this->assertNull($this->at(''));
    }

    public function testTheHourBoundaryRollover(): void
    {
        // 23:30 local: the next hour is midnight, tomorrow.
        $this->assertSame('2026-01-15 23:00:00', $this->iso($this->at('hourly', 'Europe/Berlin', 1768516200)));
    }

    public function testTheDeviceTimezoneDecidesAndDaylightSaves(): void
    {
        // Winter: 9 o'clock Berlin is 8 o'clock UTC.
        $this->assertSame('2026-01-16 08:00:00', $this->iso($this->at('0 9 * * *')));
        // 2026-03-29 10:00 UTC, after the spring switch: 9 o'clock Berlin is 7 o'clock UTC.
        $this->assertSame('2026-03-30 07:00:00', $this->iso($this->at('0 9 * * *', 'Europe/Berlin', 1774778400)));
        // An unknown zone falls back to UTC rather than guessing.
        $this->assertSame('2026-01-16 09:00:00', $this->iso($this->at('0 9 * * *', 'Mars/Olympus')));
    }
}