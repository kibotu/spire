<?php
declare(strict_types=1);

namespace Spire;

/**
 * Brute-force guard for the portal login. Failed attempts per IP are counted in fixed
 * per-minute and per-hour windows (the `security.rate_limit` block in secrets.yml);
 * hitting either cap throttles the next attempt. A successful login clears the
 * counters, so a few typos never lock anybody out. Stale buckets are cleaned as
 * failures arrive, so a rotating-IP attacker cannot grow the table forever.
 */
final class LoginGuard
{
    public function __construct(private readonly Config $config, private readonly Db $db) {}

    /** True when this IP has hit either failure cap; disabled in config => never. */
    public function throttled(string $ip, ?int $now = null): bool
    {
        if (!$this->config->get('security.rate_limit.enabled', false)) {
            return false;
        }
        $now ??= time();
        foreach ($this->buckets($ip, $now) as $bucket) {
            $row = $this->db->one('SELECT hits FROM {p}rate_limits WHERE bucket = ? AND `window` = ?', [$bucket['bucket'], $bucket['window']]);
            if ($row !== null && (int)$row['hits'] >= $bucket['cap']) {
                return true;
            }
        }
        return false;
    }

    public function recordFailure(string $ip, ?int $now = null): void
    {
        if (!$this->config->get('security.rate_limit.enabled', false)) {
            return;
        }
        $now ??= time();
        foreach ($this->buckets($ip, $now) as $bucket) {
            // hits must be seeded to 1 on insert - the ON DUPLICATE branch only
            // increments, and a 0 would make the first failure of a window free.
            $this->db->run(
                'INSERT INTO {p}rate_limits (bucket, `window`, hits) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE hits = hits + 1',
                [$bucket['bucket'], $bucket['window']],
            );
        }
        // Failures are the rare path, so cleaning here is cheap and keeps the table bounded.
        $this->db->run("DELETE FROM {p}rate_limits WHERE bucket LIKE 'login|%' AND `window` < ?", [intdiv($now, 3600) - 2]);
        $this->db->run("DELETE FROM {p}rate_limits WHERE bucket LIKE 'login|%|m%' AND `window` < ?", [intdiv($now, 60) - 120]);
    }

    public function recordSuccess(string $ip, ?int $now = null): void
    {
        $now ??= time();
        foreach ($this->buckets($ip, $now) as $bucket) {
            $this->db->run('DELETE FROM {p}rate_limits WHERE bucket = ? AND `window` = ?', [$bucket['bucket'], $bucket['window']]);
        }
    }

    /** @return list<array{bucket:string, window:int, cap:int}> */
    private function buckets(string $ip, int $now): array
    {
        return [
            [
                'bucket' => 'login|' . $ip . '|m' . intdiv($now, 60),
                'window' => intdiv($now, 60),
                'cap' => max(1, (int)$this->config->get('security.rate_limit.requests_per_minute', 5)),
            ],
            [
                'bucket' => 'login|' . $ip . '|h' . intdiv($now, 3600),
                'window' => intdiv($now, 3600),
                'cap' => max(1, (int)$this->config->get('security.rate_limit.requests_per_hour', 20)),
            ],
        ];
    }
}