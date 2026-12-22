<?php
declare(strict_types=1);

namespace Spire;

/** Who is calling: a monitored device (its token), the portal admin (browser session), or our own scripts (service key). */
final class Caller
{
    /** @param array<string,mixed>|null $device devices row when X-Device-Token matched a live credential */
    public function __construct(
        public readonly bool $isService = false,
        public readonly bool $isAdminSession = false,
        public readonly bool $isApiKey = false,
        public readonly ?array $device = null,
        public readonly ?string $sessionToken = null,
    ) {}

    /** The deploy script and cron jobs: the service key acts as the admin. */
    public static function service(): self
    {
        return new self(isService: true);
    }
}