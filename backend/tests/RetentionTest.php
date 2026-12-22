<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Retention;

/** Failed-login noise in the audit trail expires; the evidence around it does not. */
final class RetentionTest extends ApiTestCase
{
    public function testFailedLoginAuditRowsExpireButEvidenceDoesNot(): void
    {
        $old = gmdate('Y-m-d H:i:s', time() - 40 * 86400);
        $this->db->run(
            "INSERT INTO {p}audit_log (actor, action, target, result, at) VALUES ('admin', 'login.failed', 'x@evil.example', '', ?)",
            [$old],
        );
        $this->db->run(
            "INSERT INTO {p}audit_log (actor, action, target, result, at) VALUES ('admin', 'login.ok', '', '', ?)",
            [$old],
        );
        $deleted = (new Retention($this->db, $this->config))->expire();
        $this->assertSame(1, $deleted['audit_log'], 'the old failed login must expire');
        $this->assertNull($this->db->one("SELECT id FROM {p}audit_log WHERE action = 'login.failed'"));
        $this->assertNotNull($this->db->one("SELECT id FROM {p}audit_log WHERE action = 'login.ok'"), 'login evidence stays');
    }
}
