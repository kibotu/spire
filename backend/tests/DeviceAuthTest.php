<?php
declare(strict_types=1);

namespace Spire\Tests;

final class DeviceAuthTest extends ApiTestCase
{
    /** @return array<string,mixed> */
    private function heartbeat(array $device): array
    {
        return ['schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => $this->now(), 'agent_version' => '0.1.0'];
    }

    public function testIngestionWithoutTokenIsRefused(): void
    {
        [$status, $body] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'device_id' => 'anything', 'observed_at' => $this->now()]);
        $this->assertSame(401, $status);
        $this->assertSame('unauthorized', $body['error']['code']);
    }

    public function testWrongTokenIsRefused(): void
    {
        [$status] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'device_id' => 'x', 'observed_at' => $this->now()], ['X-Device-Token' => str_repeat('a', 48)]);
        $this->assertSame(401, $status);
    }

    public function testDeviceIsAcceptedWithItsOwnToken(): void
    {
        $device = $this->provision('Hermes Pi');
        [$status, $body] = $this->call('POST', '/heartbeat', $this->heartbeat($device), $this->deviceToken($device));
        $this->assertSame(200, $status);
        $this->assertSame('accepted', $body['status']);
    }

    public function testRotatedTokenStopsWorking(): void
    {
        $device = $this->provision('Docker Runner');
        [$status, $rotated] = $this->call('POST', '/admin/devices/' . $device['device_key'] . '/rotate', null, $this->service());
        $this->assertSame(200, $status);
        // The old token is dead at once.
        [$old] = $this->call('POST', '/heartbeat', $this->heartbeat($device), $this->deviceToken($device));
        $this->assertSame(401, $old);
        // The new one works.
        [$fresh] = $this->call('POST', '/heartbeat', $this->heartbeat($device), ['X-Device-Token' => $rotated['token']]);
        $this->assertSame(200, $fresh);
    }

    public function testDeviceCannotImpersonateAnotherDevice(): void
    {
        $mine = $this->provision('Pi One');
        $theirs = $this->provision('Pi Two');
        [$status, $body] = $this->call('POST', '/heartbeat', ['schema_version' => 1, 'device_id' => $theirs['device_key'], 'observed_at' => $this->now()], $this->deviceToken($mine));
        $this->assertSame(403, $status);
        $this->assertSame('device_mismatch', $body['error']['code']);
    }

    public function testDeviceTokenDoesNotOpenTheAdminSide(): void
    {
        $device = $this->provision('Pi Hole');
        [$status] = $this->call('GET', '/admin/devices', null, $this->deviceToken($device));
        $this->assertSame(401, $status);
        [$status] = $this->call('POST', '/admin/migrate', null, $this->deviceToken($device));
        $this->assertSame(401, $status);
    }

    public function testServiceKeyOpensTheAdminSide(): void
    {
        [$status, $body] = $this->call('GET', '/admin/devices', null, $this->service());
        $this->assertSame(200, $status);
        $this->assertIsArray($body['items']);
    }

    public function testDisabledDeviceStopsReporting(): void
    {
        $device = $this->provision('MagicMirror');
        [$status] = $this->call('DELETE', '/admin/devices/' . $device['device_key'], null, $this->service());
        $this->assertSame(204, $status);
        [$after] = $this->call('POST', '/heartbeat', $this->heartbeat($device), $this->deviceToken($device));
        $this->assertSame(401, $after, 'a revoked device must not be able to report, even with its old token');
    }
}