<?php
declare(strict_types=1);

namespace Spire;

use Symfony\Component\Yaml\Yaml;

/**
 * secrets.yml is the single source of truth. With SPIRE_ENV=local its `local:` block
 * is laid over the production values; the block never reaches callers otherwise.
 */
final class Config
{
    /** @param array<string,mixed> $values */
    public function __construct(private readonly array $values) {}

    public static function load(?string $file = null, ?string $env = null): self
    {
        $file ??= dirname(__DIR__) . '/secrets.yml';
        if (!is_file($file)) {
            throw new \RuntimeException("secrets.yml not found at $file");
        }
        $values = Yaml::parseFile($file);
        $local = $values['local'] ?? [];
        unset($values['local']);
        $isLocal = ($env ?? getenv('SPIRE_ENV')) === 'local';
        $config = new self($isLocal ? array_replace_recursive($values, $local) : $values);
        // Inside docker-compose the database is reachable as `db`, not 127.0.0.1.
        foreach ($isLocal ? ['host' => 'SPIRE_DB_HOST', 'port' => 'SPIRE_DB_PORT'] : [] as $k => $var) {
            if (($v = getenv($var)) !== false) {
                $config = $config->with("database.$k", $v);
            }
        }
        return $config;
    }

    public function with(string $path, mixed $value): self
    {
        $values = $this->values;
        $node = &$values;
        foreach (explode('.', $path) as $key) {
            $node = &$node[$key];
        }
        $node = $value;
        return new self($values);
    }

    public function get(string $path, mixed $default = null): mixed
    {
        $node = $this->values;
        foreach (explode('.', $path) as $key) {
            if (!is_array($node) || !array_key_exists($key, $node)) {
                return $default;
            }
            $node = $node[$key];
        }
        return $node;
    }

    /** Trusted reverse-proxy IPs whose X-Forwarded-* headers may be believed. Empty by default. @return list<string> */
    public function trustedProxies(): array
    {
        $v = $this->get('security.trusted_proxies', []);
        if (is_string($v)) {
            $v = explode(',', $v);
        }
        if (!is_array($v)) {
            return [];
        }
        $out = [];
        foreach ($v as $proxy) {
            $proxy = is_string($proxy) ? trim($proxy) : '';
            if ($proxy !== '' && filter_var($proxy, FILTER_VALIDATE_IP) !== false) {
                $out[] = $proxy;
            }
        }
        return $out;
    }

    /** Secret as raw bytes: `base64:...` values are decoded. */
    public function key(string $path): string
    {
        $v = (string)$this->get($path, '');
        return str_starts_with($v, 'base64:') ? base64_decode(substr($v, 7), true) ?: '' : $v;
    }
}