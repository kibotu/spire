<?php
declare(strict_types=1);

namespace Spire;

final class HttpError extends \RuntimeException
{
    /** @param array<string,string|list<string>> $headers */
    public function __construct(
        public readonly int $status,
        public readonly string $errorCode,
        string $message,
        public readonly array $headers = [],
    ) {
        parent::__construct($message);
    }
}