<?php
declare(strict_types=1);

namespace Spire;

final class Request
{
    /** Largest body we read; bounds memory (spec §6). Real Trivy reports run MB-scale —
     *  navi shipped 11,566 findings (~3 MB) on 2026-12-22 — so this is a guard rail. */
    public const MAX_BODY = 8 * 1024 * 1024;

    /** @param array<string,mixed> $query @param array<string,string> $headers @param array<string,string> $params */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly array $query = [],
        public readonly array $headers = [],
        public readonly string $rawBody = '',
        public readonly string $ip = '0.0.0.0',
        /** @var array<string,string> */
        public readonly array $cookies = [],
        public array $params = [],
    ) {}

    /** Set by Api once the caller is known. */
    public ?Caller $caller = null;

    public static function fromGlobals(string $basePath): self
    {
        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (str_starts_with($k, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = (string)$v;
            }
        }
        $path = (string)parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
        $path = str_starts_with($path, $basePath) ? substr($path, strlen($basePath)) : $path;
        return new self(
            $_SERVER['REQUEST_METHOD'] ?? 'GET',
            '/' . trim($path, '/'),
            array_filter($_GET, 'is_string'), // ?q[]=x is never a valid parameter here
            $headers,
            (string)file_get_contents('php://input', false, null, 0, self::MAX_BODY + 1),
            $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
            array_filter($_COOKIE, 'is_string'),
        );
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }

    /** @return array<string,mixed> */
    public function json(): array
    {
        $data = json_decode($this->rawBody, true);
        if (!is_array($data)) {
            throw new HttpError(400, 'invalid_json', 'Body must be a JSON object or array.');
        }
        return $data;
    }
}