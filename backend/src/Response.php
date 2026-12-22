<?php
declare(strict_types=1);

namespace Spire;

final class Response
{
    /** @param array<string,string|list<string>> $headers a list repeats the header (several Set-Cookie) @param bool $raw body is bytes, sent as is (set Content-Type in $headers) */
    public function __construct(
        public readonly int $status,
        public readonly mixed $body = null,
        public readonly array $headers = [],
        public readonly bool $raw = false,
    ) {}

    public function send(): void
    {
        http_response_code($this->status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        foreach ($this->headers as $k => $v) {
            foreach ((array)$v as $i => $value) {
                header("$k: $value", $i === 0);
            }
        }
        if ($this->raw) {
            header('Content-Length: ' . strlen((string)$this->body));
            echo $this->body;
        } elseif ($this->body !== null) {
            echo json_encode($this->body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        }
    }
}