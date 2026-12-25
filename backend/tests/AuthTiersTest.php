<?php
declare(strict_types=1);

namespace Spire\Tests;

/**
 * The auth tiers: nobody is anonymous. production.api_key is read-only (health + admin
 * reads); writes and migrations need the service key or an admin session; ingestion needs
 * the device's own token.
 */
final class AuthTiersTest extends ApiTestCase
{
    /** @return array<string,string> */
    private function apiKeyHeaders(): array
    {
        return ['X-API-Key' => (string)$this->config->get('production.api_key')];
    }

    public function testHealthIsNoLongerAnonymous(): void
    {
        [$status] = $this->call('GET', '/health');
        $this->assertSame(401, $status, 'health without any credential must be refused');
    }

    public function testHealthAnswersForEveryCredentialTier(): void
    {
        [$status] = $this->call('GET', '/health', null, $this->apiKeyHeaders());
        $this->assertSame(200, $status, 'the read-only api key opens health');
        [$status] = $this->call('GET', '/health', null, $this->service());
        $this->assertSame(200, $status);
        $device = $this->provision('Tier Pi');
        [$status] = $this->call('GET', '/health', null, $this->deviceToken($device));
        $this->assertSame(200, $status, 'a device token is a credential too');
    }

    public function testApiKeyReadsButNeverWrites(): void
    {
        [$status, $body] = $this->call('GET', '/admin/summary', null, $this->apiKeyHeaders());
        $this->assertSame(200, $status);
        $this->assertArrayHasKey('devices', $body);
        [$status] = $this->call('GET', '/admin/devices', null, $this->apiKeyHeaders());
        $this->assertSame(200, $status);
        [$status] = $this->call('GET', '/admin/alerts', null, $this->apiKeyHeaders());
        $this->assertSame(200, $status);
        // Writes: refused outright - the api key is read-only.
        [$status] = $this->call('POST', '/admin/devices', ['name' => 'Nope'], $this->apiKeyHeaders());
        $this->assertSame(403, $status);
        [$status] = $this->call('POST', '/admin/evaluate', null, $this->apiKeyHeaders());
        $this->assertSame(403, $status);
        [$status] = $this->call('POST', '/admin/migrate', null, $this->apiKeyHeaders());
        $this->assertSame(403, $status);
        [$status] = $this->call('DELETE', '/admin/devices/whatever/purge', null, $this->apiKeyHeaders());
        $this->assertSame(403, $status);
        [$status] = $this->call('POST', '/admin/devices/whatever/role', ['role' => 'x'], $this->apiKeyHeaders());
        $this->assertSame(403, $status);
    }

    public function testApiKeyCannotIngest(): void
    {
        $device = $this->provision('Tier Pi');
        [$status] = $this->call('POST', '/heartbeat', [
            'schema_version' => 1,
            'device_id' => $device['device_key'],
            'observed_at' => $this->now(),
        ], $this->apiKeyHeaders());
        $this->assertSame(401, $status, 'ingestion still needs the device\'s own token');
    }

    public function testAnonymousIsRefusedEverywhere(): void
    {
        foreach ([['GET', '/health'], ['GET', '/admin/summary'], ['GET', '/admin/devices'], ['POST', '/heartbeat'], ['POST', '/admin/migrate']] as [$method, $path]) {
            [$status] = $this->call($method, $path);
            $this->assertSame(401, $status, "$method $path must not be anonymous");
        }
    }
}