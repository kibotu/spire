<?php
declare(strict_types=1);

namespace Spire;

/**
 * The schedule read model: what the Schedules tab and the device page list.
 *
 * The device reports the facts. "Next run" for cron-style entries is computed
 * here from the spec, in the device's own timezone: only the device knows when
 * its cron fires, and a guess in the wrong zone is worse than "unknown".
 * Entries whose next moment the machine itself reports (timers, at jobs) keep
 * it. A spec that names no moment (@reboot, "every 10d", a typo) stays null.
 */
final class Schedules
{
    public function __construct(private readonly Db $db) {}

    /**
     * Every job, worst first: a failed last run, then a job with no evidence
     * of ever having run, then the oldest run. Ties by name, so the list is
     * stable between loads.
     *
     * @return list<array<string,mixed>>
     */
    public function all(?string $deviceKey = null): array
    {
        $rows = $this->db->all(
            "SELECT d.device_key, d.name AS device_name, s.schedule_key AS job, s.kind, s.source, s.schedule, s.command, s.run_as,
                s.next_run_at, s.last_run_at, s.last_result, s.first_seen_at, d.timezone
             FROM {p}schedules s JOIN {p}devices d ON d.id = s.device_id"
            . ($deviceKey === null ? '' : ' WHERE d.device_key = ?') .
            // COALESCE: a NULL result is not an error, and in a DESC order it must not sink.
            " ORDER BY COALESCE(s.last_result = 'error', 0) DESC, (s.last_run_at IS NULL) DESC, s.last_run_at ASC, d.name ASC, s.schedule_key ASC",
            $deviceKey === null ? [] : [$deviceKey],
        );
        $now = time();
        foreach ($rows as &$row) {
            if ($row['next_run_at'] === null) {
                $next = self::nextRun((string)$row['schedule'], (string)$row['timezone'], $now);
                $row['next_run_at'] = $next === null ? null : gmdate('Y-m-d H:i:s', $next);
            }
        }
        return $rows;
    }

    /**
     * The next moment a schedule spec fires, as a UTC timestamp, or null when
     * the spec names none. Understands the five cron fields (lists, ranges,
     * steps, month and weekday names, and vixie's rule that a day matching
     * either restricted day-field runs), the @words, and the anacron keywords
     * with their "daily +5m" delay.
     */
    public static function nextRun(string $spec, string $timezone, ?int $now = null): ?int
    {
        $spec = trim((string)preg_replace('/\s+/', ' ', $spec));
        if ($spec === '' || $spec === 'once' || strcasecmp($spec, '@reboot') === 0) {
            return null;
        }
        // anacron delays, like "daily +5m"
        $delay = 0;
        if (preg_match('/^(?<base>.*?) \+(?<delay>\d+)m$/', $spec, $m) === 1) {
            $spec = $m['base'];
            $delay = (int)$m['delay'] * 60;
        }
        $keyword = match (ltrim(strtolower($spec), '@')) {
            'hourly' => 'hourly',
            'daily', 'midnight' => 'daily',
            'weekly' => 'weekly',
            'monthly' => 'monthly',
            'yearly', 'annually' => 'yearly',
            default => null,
        };
        if ($keyword !== null) {
            $run = self::keywordRun($keyword, $timezone, $now ?? time());
            return $run === null ? null : $run->getTimestamp() + $delay;
        }
        if (preg_match('/^(\S+) (\S+) (\S+) (\S+) (\S+)$/', $spec, $f) === 1) {
            $months = ['jan' => 1, 'feb' => 2, 'mar' => 3, 'apr' => 4, 'may' => 5, 'jun' => 6, 'jul' => 7, 'aug' => 8, 'sep' => 9, 'oct' => 10, 'nov' => 11, 'dec' => 12];
            $days = ['sun' => 0, 'mon' => 1, 'tue' => 2, 'wed' => 3, 'thu' => 4, 'fri' => 5, 'sat' => 6];
            $minutes = self::field($f[1], 0, 59);
            $hours = self::field($f[2], 0, 23);
            $dom = self::field($f[3], 1, 31);
            $month = self::field($f[4], 1, 12, $months);
            $dow = self::field($f[5], 0, 7, $days);
            if ($minutes === false || $hours === false || $dom === false || $month === false || $dow === false) {
                return null;
            }
            $run = self::cronRun($minutes, $hours, $dom, $month, $dow, $timezone, $now ?? time());
            return $run === null ? null : $run->getTimestamp() + $delay;
        }
        return null;
    }

    /** The next boundary of an hourly/daily/weekly/monthly/yearly keyword. */
    private static function keywordRun(string $keyword, string $timezone, int $now): ?\DateTimeImmutable
    {
        $tz = self::zone($timezone);
        $today = new \DateTimeImmutable('@' . $now)->setTimezone($tz);
        return match ($keyword) {
            'hourly' => $today->setTime((int)$today->format('G'), 0, 0)->modify('+1 hour'),
            'daily' => $today->modify('+1 day')->setTime(0, 0, 0),
            // always strictly in the future, even on the day itself
            'weekly' => $today->modify(((7 - (int)$today->format('N')) % 7 ?: 7) . ' days')->setTime(0, 0, 0),
            'monthly' => $today->modify('first day of next month')->setTime(0, 0, 0),
            'yearly' => $today->modify('first day of january next year')->setTime(0, 0, 0),
        };
    }

    /**
     * The first allowed moment after $now, walking day by day. A spec no
     * calendar can satisfy (February 30th) gives up after a year.
     *
     * @param int[]|null $minutes null: every minute, as with "*"
     * @param int[]|null $dom, $month, $dow likewise; 7 counts as Sunday
     */
    private static function cronRun(?array $minutes, ?array $hours, ?array $dom, ?array $month, ?array $dow, string $timezone, int $now): ?\DateTimeImmutable
    {
        $tz = self::zone($timezone);
        $cursor = new \DateTimeImmutable('@' . $now)->setTimezone($tz);
        for ($day = 0; $day <= 371; $day++) {
            if ($day > 0) {
                $cursor = $cursor->modify('+1 day')->setTime(0, 0, 0);
            }
            if ($month !== null && !in_array((int)$cursor->format('n'), $month, true)) {
                continue;
            }
            $domOk = $dom === null || in_array((int)$cursor->format('j'), $dom, true);
            $week = (int)$cursor->format('w');
            $dowOk = $dow === null || in_array($week, $dow, true) || in_array($week + 7, $dow, true);
            // vixie cron: when both day fields are restricted, either may match
            if (($dom !== null && $dow !== null) ? !($domOk || $dowOk) : !($domOk && $dowOk)) {
                continue;
            }
            foreach ($hours ?? range(0, 23) as $hour) {
                foreach ($minutes ?? range(0, 59) as $minute) {
                    $candidate = $cursor->setTime($hour, $minute, 0);
                    if ($candidate->getTimestamp() > $now) {
                        return $candidate;
                    }
                }
            }
        }
        return null;
    }

    /**
     * One cron field: null for "*" (any), the allowed numbers when it lists
     * them, false when it cannot be understood.
     *
     * @param array<string,int> $names month or weekday names, to their numbers
     * @return int[]|null|false
     */
    private static function field(string $field, int $min, int $max, array $names = []): array|false|null
    {
        if ($field === '*') {
            return null;
        }
        $values = [];
        foreach (explode(',', $field) as $part) {
            $step = 1;
            if (preg_match('#^(?<range>[^/]*)/(?<step>\d+)$#', $part, $m) === 1) {
                $part = $m['range'];
                $step = (int)$m['step'];
                if ($step < 1) {
                    return false;
                }
            }
            if ($part === '' || $part === '*') {
                $from = $min;
                $to = $max;
            } elseif (preg_match('/^(?<a>[^-,]+)-(?<b>[^-,]+)$/', $part, $m) === 1) {
                $from = self::valueOf($m['a'], $names);
                $to = self::valueOf($m['b'], $names);
                if ($from === false || $to === false) {
                    return false;
                }
            } else {
                $from = self::valueOf($part, $names);
                if ($from === false) {
                    return false;
                }
                $to = $step > 1 ? $max : $from;
            }
            if ($from < $min || $to > $max || $from > $to) {
                return false;
            }
            for ($v = $from; $v <= $to; $v += $step) {
                $values[] = $v;
            }
        }
        sort($values);
        return array_values(array_unique($values));
    }

    /** A number or a name (jan, mon, sun, case aside) as its number. */
    private static function valueOf(string $part, array $names): int|false
    {
        if (preg_match('/^\d+$/', $part) === 1) {
            return (int)$part;
        }
        return $names[strtolower($part)] ?? false;
    }

    private static function zone(string $timezone): \DateTimeZone
    {
        static $known = null;
        $known ??= array_flip(\DateTimeZone::listIdentifiers());
        return isset($known[$timezone]) ? new \DateTimeZone($timezone) : new \DateTimeZone('UTC');
    }
}