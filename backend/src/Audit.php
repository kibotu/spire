<?php
declare(strict_types=1);

namespace Spire;

/** Who did what, when — admin logins, device provisioning, migrations. Evidence quality is a design concern (spec §6). */
final class Audit
{
    public function __construct(private readonly Db $db) {}

    public function write(string $actor, string $action, string $target = '', string $result = ''): void
    {
        $this->db->run(
            'INSERT INTO {p}audit_log (actor, action, target, result, at) VALUES (?, ?, ?, ?, NOW())',
            [mb_substr($actor, 0, 80), mb_substr($action, 0, 60), mb_substr($target, 0, 120), mb_substr($result, 0, 60)],
        );
    }
}