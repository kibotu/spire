<?php
declare(strict_types=1);

namespace Spire;

/**
 * Browser sessions for the portal. One admin account (from secrets.yml), so there is no users table:
 *  - the cookie holds 256 random bits; the database holds only their SHA-256
 *  - every login mints a new id (a planted or stale cookie never becomes a session)
 *  - fixed lifetime (`session.days`), at most 10 sessions, expired rows pruned as they pile up
 *  - writes from the browser must echo `csrf($token)`, an HMAC only this session's cookie can produce
 */
final class Sessions
{
    public const COOKIE = 'spire_session';
    public const CSRF_COOKIE = 'spire_csrf';
    private const MAX_SESSIONS = 10;

    public function __construct(private readonly Db $db, private readonly Config $config) {}

    public function lifetime(): int
    {
        return max(1, (int)$this->config->get('session.days', 30)) * 86400;
    }

    /** @return array{token:string,csrf:string,expires:int} */
    public function create(?string $userAgent = null, ?string $replacing = null): array
    {
        if ($replacing !== null) {
            $this->destroy($replacing);
        }
        $token = bin2hex(random_bytes(32));
        $expires = time() + $this->lifetime();
        $this->db->run(
            'INSERT INTO {p}sessions (token_hash, user_agent, expires_at) VALUES (?, ?, FROM_UNIXTIME(?))',
            [self::hash($token), $userAgent === null ? null : mb_substr($userAgent, 0, 160), $expires],
        );
        $this->db->run(
            'DELETE FROM {p}sessions WHERE id NOT IN (SELECT id FROM (SELECT id FROM {p}sessions ORDER BY id DESC LIMIT ' . self::MAX_SESSIONS . ') keep)',
        );
        if (random_int(1, 20) === 1) {
            $this->db->run('DELETE FROM {p}sessions WHERE expires_at < NOW()');
        }
        return ['token' => $token, 'csrf' => $this->csrf($token), 'expires' => $expires];
    }

    /** The session behind a cookie value, or null for anything that is not live. */
    public function token(?string $cookie): ?string
    {
        if ($cookie === null || !preg_match('/^[a-f0-9]{64}$/', $cookie)) {
            return null;
        }
        $row = $this->db->one('SELECT token_hash FROM {p}sessions WHERE token_hash = ? AND expires_at > NOW()', [self::hash($cookie)]);
        if ($row !== null) {
            $this->db->run(
                'UPDATE {p}sessions SET last_seen_at = NOW() WHERE token_hash = ? AND last_seen_at < NOW() - INTERVAL 10 MINUTE',
                [self::hash($cookie)],
            );
        }
        return $row === null ? null : $cookie;
    }

    public function destroy(string $token): void
    {
        $this->db->run('DELETE FROM {p}sessions WHERE token_hash = ?', [self::hash($token)]);
    }

    public function csrf(string $token): string
    {
        return hash_hmac('sha256', 'csrf|' . $token, $this->config->key('app.encryption_key'));
    }

    public function csrfValid(string $token, ?string $given): bool
    {
        return $given !== null && hash_equals($this->csrf($token), $given);
    }

    /** @return list<string> Set-Cookie values that sign the browser in. */
    public function loginCookies(array $session, bool $secure): array
    {
        $age = $session['expires'] - time();
        return [
            Cookies::set(self::COOKIE, $session['token'], $age, $secure),
            Cookies::set(self::CSRF_COOKIE, $session['csrf'], $age, $secure, httpOnly: false),
        ];
    }

    /** @return list<string> */
    public function logoutCookies(bool $secure): array
    {
        return [Cookies::clear(self::COOKIE, $secure), Cookies::clear(self::CSRF_COOKIE, $secure, httpOnly: false)];
    }

    private static function hash(string $token): string
    {
        return hash('sha256', $token);
    }
}