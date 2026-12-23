<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\{Api, Config, Db, Migrator, Request};

/** Runs against `spire_test` (see docker-compose.yml), reset before every test. */
abstract class ApiTestCase extends TestCase
{
    protected Config $config;
    protected Db $db;
    protected Api $api;
    protected string $serviceKey;

    protected function setUp(): void
    {
        $this->config = Config::load(env: 'local')
            ->with('database.name', 'spire_test')
            ->with('production.service_key', 'test-service-key-not-a-device-token')
            ->with('production.api_key', 'test-api-key-not-a-service-key')
            ->with('security.rate_limit.enabled', false)
            // The random maintenance piggyback rides production traffic; in the
            // suite it raced the tests' own assertions (a piggybacked digest
            // claimed the day mid-test). Off here, on in production.
            ->with('app.piggyback.enabled', false);
        $this->serviceKey = (string)$this->config->get('production.service_key');
        $this->db = new Db($this->config);
        $this->db->pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
        foreach ($this->db->all('SHOW TABLES') as $row) {
            $this->db->pdo->exec('DROP TABLE `' . reset($row) . '`');
        }
        $this->db->pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
        (new Migrator($this->db, dirname(__DIR__) . '/migrations'))->run();
        $this->api = new Api($this->config, $this->db);
    }

    /**
     * @param array<string,mixed>|null $body
     * @param array<string,string> $headers
     * @param array<string,mixed> $query
     * @param array<string,string> $cookies
     * @return array{int, array<string,mixed>} status and decoded body
     */
    protected function call(string $method, string $path, ?array $body = null, array $headers = [], array $query = [], array $cookies = []): array
    {
        $res = $this->api->handle(new Request(
            $method,
            $path,
            $query,
            array_change_key_case($headers),
            $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR),
            '127.0.0.1',
            $cookies,
        ));
        return [$res->status, json_decode(json_encode($res->body), true) ?? []];
    }

    /** Headers of our own scripts (deploy, cron): the service key acts as the admin. @return array<string,string> */
    protected function service(array $headers = []): array
    {
        return ['X-API-Key' => $this->serviceKey] + $headers;
    }

    /** @return array<string,string> */
    protected function deviceToken(array $device): array
    {
        return ['X-Device-Token' => $device['token']];
    }

    /** @return array{device_key:string, token:string} */
    protected function provision(string $name = 'Test Pi', string $role = ''): array
    {
        [$status, $body] = $this->call('POST', '/admin/devices', ['name' => $name, 'role' => $role], $this->service());
        $this->assertSame(201, $status, 'provisioning must succeed');
        return $body;
    }

    protected function now(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    /** @return array<string,mixed> */
    protected function deviceRow(string $deviceKey): array
    {
        $row = $this->db->one('SELECT * FROM {p}devices WHERE device_key = ?', [$deviceKey]);
        $this->assertNotNull($row, "device $deviceKey must exist");
        return $row;
    }
}