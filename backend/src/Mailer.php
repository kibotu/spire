<?php
declare(strict_types=1);

namespace Spire;

/**
 * Alert mail, the trail-app way (D:\repositories\trail\backend EmailService):
 * PHP's mail() with a multipart/alternative body - text and HTML - no SMTP
 * client and no dependency; the host's sendmail path does the delivering.
 * The transport is a constructor argument so tests assert the message without
 * a mail server; the default is the trail's shape: mail(), bool, log on failure.
 */
final class Mailer
{
    /** @var \Closure(string,string,list<string>,string):bool */
    private readonly \Closure $transport;

    public function __construct(private readonly Config $config, ?\Closure $transport = null)
    {
        $this->transport = $transport ?? self::phpMail();
    }

    /** True when there is a valid recipient to send to. */
    public function canSend(): bool
    {
        $to = trim((string)$this->config->get('production.admin_email', ''));
        return $to !== '' && filter_var($to, FILTER_VALIDATE_EMAIL) !== false;
    }

    /** @return bool whether the mail left the building */
    public function send(string $subject, string $textBody, string $htmlBody): bool
    {
        if (!$this->canSend()) {
            return false;
        }
        [$headers, $message] = $this->build($subject, $textBody, $htmlBody);
        try {
            return (bool)($this->transport)($this->recipient(), $subject, $headers, $message);
        } catch (\Throwable $e) {
            error_log('Spire Mailer: exception sending: ' . $e->getMessage());
            return false;
        }
    }

    private function recipient(): string
    {
        return trim((string)$this->config->get('production.admin_email', ''));
    }

    /** The trail's header set and multipart body: both parts, UTF-8, CRLF. */
    private function build(string $subject, string $text, string $html): array
    {
        $host = preg_replace('#^https?://#', '', trim((string)$this->config->get('app.base_url', '')));
        $host = $host === '' ? 'spire.local' : explode('/', $host)[0];
        $from = 'Spire <alerts@' . $host . '>';
        $boundary = md5(uniqid((string)time()));
        $headers = [
            'MIME-Version: 1.0',
            'Content-Type: multipart/alternative; boundary="' . $boundary . '"',
            'From: ' . $from,
            'Reply-To: ' . $from,
            'X-Mailer: PHP/' . phpversion(),
        ];
        $message = "--{$boundary}\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: 7bit\r\n\r\n"
            . $text . "\r\n\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: text/html; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: 7bit\r\n\r\n"
            . $html . "\r\n\r\n"
            . "--{$boundary}--";
        return [$headers, $message];
    }

    /** The default transport: PHP mail(), the trail app's shape — bool plus a log line. */
    private static function phpMail(): \Closure
    {
        return function (string $to, string $subject, array $headers, string $message): bool {
            // A host without sendmail makes mail() warn and fail anyway: say no
            // without touching the mail path. The delivery record tells the truth
            // either way (spec 10).
            $sendmail = trim(explode(' ', (string)ini_get('sendmail_path'))[0]);
            if ($sendmail === '' || !is_file($sendmail)) {
                return false;
            }
            try {
                $result = mail($to, $subject, $message, implode("\r\n", $headers));
                if (!$result) {
                    error_log('Spire Mailer: mail() refused for ' . $to);
                }
                return (bool)$result;
            } catch (\Throwable $e) {
                error_log('Spire Mailer: exception: ' . $e->getMessage());
                return false;
            }
        };
    }
}
