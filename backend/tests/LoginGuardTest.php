<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\LoginGuard;

/** The brute-force guard: per-minute burst cap, per-hour cap, reset on success, cleanup. */
final class LoginGuardTest extends ApiTestCase
{
    private int $t;
    private LoginGuard $guard;

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = 1700000000; // fixed virtual clock: deterministic windows, no races
        $this->config = $this->config
            ->with('security.rate_limit.enabled', true)
            ->with('security.rate_limit.requests_per_minute', 5)
            ->with('security.rate_limit.requests_per_hour', 20);
        $this->guard = new LoginGuard($this->config, $this->db);
    }

    public function testCleanSlateIsNotThrottled(): void
    {
        $this->assertFalse($this->guard->throttled('1.2.3.4', $this->t));
    }

    public function testDisabledConfigNeverThrottles(): void
    {
        $guard = new LoginGuard($this->config->with('security.rate_limit.enabled', false), $this->db);
        for ($i = 0; $i < 50; $i++) {
            $guard->recordFailure('1.2.3.4', $this->t + $i * 90);
        }
        $this->assertFalse($guard->throttled('1.2.3.4', $this->t + 4500));
    }

    public function testPerMinuteBurstIsThrottled(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->guard->recordFailure('9.9.9.9', $this->t + $i); // one minute, five failures
        }
        $this->assertTrue($this->guard->throttled('9.9.9.9', $this->t + 5), 'five failures in one minute hit the per-minute cap');
        $this->assertFalse($this->guard->throttled('8.8.8.8', $this->t + 5), 'other IPs are unaffected');
    }

    public function testPerHourCapAcrossManyMinutes(): void
    {
        // Five minutes with four failures each: the per-minute cap (5) never trips,
        // the per-hour cap (20) does - a slow brute force is still caught.
        for ($m = 0; $m < 5; $m++) {
            for ($i = 0; $i < 4; $i++) {
                $this->guard->recordFailure('7.7.7.7', $this->t + $m * 120 + $i);
            }
        }
        $this->assertTrue($this->guard->throttled('7.7.7.7', $this->t + 600), 'twenty failures inside one hour hit the per-hour cap');
    }

    public function testSuccessResetsTheCounters(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->guard->recordFailure('6.6.6.6', $this->t + $i);
        }
        $this->assertTrue($this->guard->throttled('6.6.6.6', $this->t + 5));
        $this->guard->recordSuccess('6.6.6.6', $this->t + 5);
        $this->assertFalse($this->guard->throttled('6.6.6.6', $this->t + 5), 'a successful login clears the failure counters');
    }

    public function testStaleBucketsAreCleanedUp(): void
    {
        $this->guard->recordFailure('5.5.5.5', $this->t);
        // Ten hours later, for the same IP: the old buckets are gone, not piled up.
        $this->guard->recordFailure('5.5.5.5', $this->t + 10 * 3600);
        $stale = $this->db->one(
            "SELECT COUNT(*) n FROM {p}rate_limits WHERE bucket = 'login|5.5.5.5|m" . intdiv($this->t, 60) . "'",
        );
        $this->assertSame(0, (int)$stale['n'], 'stale login buckets do not accumulate');
    }
}