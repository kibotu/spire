<?php
declare(strict_types=1);

namespace Spire;

/**
 * The device registry: stable generated IDs (never derived from hostname or IP), one credential
 * per device with only its SHA-256 at rest, rotation and revocation.
 */
final class Devices
{
    public function __construct(private readonly Db $db, private readonly Audit $audit) {}

    /** Admin provisioning: creates the device and its first credential. The token is returned once and never stored. */
    public function provision(string $name, string $role = ''): array
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 80) {
            throw new HttpError(422, 'validation_failed', '"name" is required (max 80 characters).');
        }
        $key = $this->uniqueKey($name);
        $token = bin2hex(random_bytes(24));
        $this->db->run('INSERT INTO {p}devices (device_key, name, role, tags, enabled) VALUES (?, ?, ?, \'[]\', 1)', [$key, $name, mb_substr($role, 0, 40)]);
        $id = $this->db->lastId();
        $this->db->run('INSERT INTO {p}device_credentials (device_id, token_hash, label) VALUES (?, ?, ?)', [$id, hash('sha256', $token), 'provisioned']);
        $this->audit->write('admin', 'device.provision', $key);
        return ['device_key' => $key, 'token' => $token];
    }

    /** Change what the device is for. An empty role clears it. */
    public function updateRole(string $deviceKey, string $role): bool
    {
        $device = $this->findByKey($deviceKey);
        if ($device === null) {
            return false;
        }
        $this->db->run('UPDATE {p}devices SET role = ? WHERE id = ?', [mb_substr($role, 0, 40), (int)$device['id']]);
        $this->audit->write('admin', 'device.role', $deviceKey);
        return true;
    }

    /** Rotation: the current credential stops working at once, a new one is issued (also once). */
    public function rotate(string $deviceKey): ?array
    {
        $device = $this->findByKey($deviceKey);
        if ($device === null || !isset($device['enabled']) || !($device['enabled'] ?? false)) {
            return null;
        }
        $token = bin2hex(random_bytes(24));
        return $this->db->transaction(function () use ($device, $deviceKey, $token): array {
            $this->db->run(
                'UPDATE {p}device_credentials SET revoked_at = NOW(), rotated_at = NOW() WHERE device_id = ? AND revoked_at IS NULL',
                [(int)$device['id']],
            );
            $this->db->run('INSERT INTO {p}device_credentials (device_id, token_hash, label) VALUES (?, ?, ?)', [(int)$device['id'], hash('sha256', $token), 'rotated']);
            $this->audit->write('admin', 'device.rotate', $deviceKey);
            return ['device_key' => $deviceKey, 'token' => $token];
        });
    }

    /** Disable the device and revoke every credential. Its data stays for the investigation. */
    public function revoke(string $deviceKey): bool
    {
        $device = $this->findByKey($deviceKey);
        if ($device === null) {
            return false;
        }
        return $this->db->transaction(function () use ($device, $deviceKey): bool {
            $this->db->run('UPDATE {p}devices SET enabled = 0 WHERE id = ?', [(int)$device['id']]);
            $this->db->run('UPDATE {p}device_credentials SET revoked_at = NOW() WHERE device_id = ? AND revoked_at IS NULL', [(int)$device['id']]);
            $this->audit->write('admin', 'device.revoke', $deviceKey);
            return true;
        });
    }

    /** Hard delete: the device and every row of its data. For test junk or after an
        investigation is closed - the soft "remove" (revoke) keeps data for the record. */
    public function purge(string $deviceKey): bool
    {
        $device = $this->findByKey($deviceKey);
        if ($device === null) {
            return false;
        }
        $id = (int)$device['id'];
        return $this->db->transaction(function () use ($id, $deviceKey): bool {
            // FK cascades take inventory and trivy scans+findings with the device row;
            // these tables have no FK, so they go first.
            foreach (['heartbeats', 'service_checks', 'security_events', 'metric_samples', 'alerts'] as $table) {
                $this->db->run("DELETE FROM {p}{$table} WHERE device_id = ?", [$id]);
            }
            $this->db->run('DELETE FROM {p}devices WHERE id = ?', [$id]);
            $this->audit->write('admin', 'device.purge', $deviceKey);
            return true;
        });
    }

    /** Resolve a device token to its device. Only live (unrevoked) credentials of enabled devices count. */
    public function authenticate(string $token): ?array
    {
        if ($token === '' || strlen($token) > 128) {
            return null;
        }
        return $this->db->one(
            'SELECT d.* FROM {p}device_credentials c JOIN {p}devices d ON d.id = c.device_id
             WHERE c.token_hash = ? AND c.revoked_at IS NULL AND d.enabled = 1',
            [hash('sha256', $token)],
        );
    }

    /** @return array<string,mixed>|null */
    public function findByKey(string $deviceKey): ?array
    {
        return $this->db->one('SELECT * FROM {p}devices WHERE device_key = ?', [$deviceKey]);
    }

    /** @return list<array<string,mixed>> */
    public function list(): array
    {
        return $this->db->all(
            'SELECT id, device_key, name, role, hostname, os, os_version, kernel, architecture, boot_id, agent_version, enabled, first_seen_at, last_seen_at
             FROM {p}devices ORDER BY device_key'
        );
    }

    /** A heartbeat refreshes identity and liveness; fields the agent omits keep their previous value. */
    public function touch(int $deviceId, array $identity): void
    {
        $this->db->run(
            'UPDATE {p}devices SET last_seen_at = NOW(),
                first_seen_at = COALESCE(first_seen_at, NOW()),
                hostname = COALESCE(NULLIF(?, \'\'), hostname),
                os = COALESCE(NULLIF(?, \'\'), os),
                os_version = COALESCE(NULLIF(?, \'\'), os_version),
                kernel = COALESCE(NULLIF(?, \'\'), kernel),
                architecture = COALESCE(NULLIF(?, \'\'), architecture),
                model = COALESCE(NULLIF(?, \'\'), model),
                boot_id = COALESCE(NULLIF(?, \'\'), boot_id),
                agent_version = COALESCE(NULLIF(?, \'\'), agent_version)
             WHERE id = ?',
            [
                $identity['hostname'] ?? '',
                $identity['os'] ?? '',
                $identity['os_version'] ?? '',
                $identity['kernel'] ?? '',
                $identity['architecture'] ?? '',
                $identity['model'] ?? '',
                $identity['boot_id'] ?? '',
                $identity['agent_version'] ?? '',
                $deviceId,
            ],
        );
    }

    /** Generated, stable and collision-free: a slug of the name plus a random suffix. */
    private function uniqueKey(string $name): string
    {
        $slug = trim((string)preg_replace('/[^a-z0-9]+/', '-', mb_strtolower($name)), '-');
        $slug = mb_substr($slug === '' ? 'device' : $slug, 0, 60);
        do {
            $key = $slug . '-' . bin2hex(random_bytes(2));
        } while ($this->findByKey($key) !== null);
        return $key;
    }
}
