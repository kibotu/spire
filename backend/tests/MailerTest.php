<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\{Config, Mailer};

/**
 * The mail shape and the recipient rules — asserted without a mail server: the
 * transport is injectable, so the multipart body, the headers and the failure
 * paths are all testable (spec 10; reference-app way: PHP mail(), not SMTP).
 */
final class MailerTest extends TestCase
{
    private function config(): Config
    {
        return Config::load(env: 'local')
            ->with('app.base_url', 'https://spire.example.com/')
            ->with('production.admin_email', 'admin@example.com');
    }

    public function testMultipartCarriesBothPartsAndTheTrailHeaders(): void
    {
        $captured = null;
        $mailer = new Mailer($this->config(), function (string $to, string $subject, array $headers, string $message) use (&$captured): bool {
            $captured = ['to' => $to, 'subject' => $subject, 'headers' => $headers, 'message' => $message];
            return true;
        });

        $this->assertTrue($mailer->send('Subject line', 'the text body', '<b>the html body</b>'));
        $this->assertSame('admin@example.com', $captured['to'], 'the portal admin account is the recipient');
        $this->assertSame('Subject line', $captured['subject']);
        $this->assertContains('MIME-Version: 1.0', $captured['headers']);
        $this->assertContains('From: Spire <alerts@spire.example.com>', $captured['headers'], 'From derives from the portal host');
        $this->assertContains('Reply-To: Spire <alerts@spire.example.com>', $captured['headers']);
        $this->assertStringContainsString('multipart/alternative', implode("\r\n", $captured['headers']));
        $this->assertStringContainsString('Content-Type: text/plain', $captured['message']);
        $this->assertStringContainsString('Content-Type: text/html', $captured['message']);
        $this->assertStringContainsString('the text body', $captured['message']);
        $this->assertStringContainsString('<b>the html body</b>', $captured['message']);
    }

    public function testNoRecipientMeansNoSend(): void
    {
        $called = false;
        $mailer = new Mailer(
            Config::load(env: 'local')->with('app.base_url', 'https://spire.example.com/')->with('production.admin_email', ''),
            function () use (&$called): bool { $called = true; return true; },
        );
        $this->assertFalse($mailer->send('x', 'y', 'z'), 'no admin email configured: nothing to send to');
        $this->assertFalse($called, 'the transport is not even reached');

        $mailer2 = new Mailer(
            Config::load(env: 'local')->with('production.admin_email', 'not-an-email'),
            function () use (&$called): bool { $called = true; return true; },
        );
        $this->assertFalse($mailer2->send('x', 'y', 'z'), 'a malformed address is refused, not mailed blindly');
    }

    public function testTransportFailureIsFalseNotAnException(): void
    {
        $mailer = new Mailer($this->config(), function (): bool { throw new \RuntimeException('sendmail is down'); });
        $this->assertFalse($mailer->send('x', 'y', 'z'), 'a broken mail path is a false, never a crash of the evaluator');
    }
}
