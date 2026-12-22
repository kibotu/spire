<?php
declare(strict_types=1);

namespace Spire;

/** Set-Cookie header values. One place, so every cookie gets the same flags. */
final class Cookies
{
    public static function set(string $name, string $value, int $maxAge, bool $secure, string $path = '/', bool $httpOnly = true, string $sameSite = 'Lax'): string
    {
        return sprintf(
            '%s=%s; Path=%s; Max-Age=%d; Expires=%s; SameSite=%s%s%s',
            $name, $value, $path, $maxAge, gmdate('D, d M Y H:i:s', time() + $maxAge) . ' GMT', $sameSite,
            $httpOnly ? '; HttpOnly' : '', $secure ? '; Secure' : '',
        );
    }

    /** Same name, path and flags with a date in the past: the only way a browser drops it. */
    public static function clear(string $name, bool $secure, string $path = '/', bool $httpOnly = true, string $sameSite = 'Lax'): string
    {
        return sprintf(
            '%s=; Path=%s; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=%s%s%s',
            $name, $path, $sameSite, $httpOnly ? '; HttpOnly' : '', $secure ? '; Secure' : '',
        );
    }
}