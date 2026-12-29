<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\{Alerts, Mailer};

/** What agent 2.x sends on top: updates, listening ports, uptime, complete container lists. */
final class AgentReportsTest extends ApiTestCase
{
    private function report(array $device, string $endpoint, array $body, int $ago = 0): int
    {
        return $this->call('POST', "/$endpoint", $body + [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $ago),
        ], $this->deviceToken($device))[0];
    }

    private function package(string $name, bool $security = false): array
    {
        return ['name' => $name, 'installed' => '1.0', 'available' => '1.1', 'security' => $security];
    }

    public function testAnUpdateReportReplacesThePreviousOne(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, 'updates', ['packages' => [$this->package('openssl', true), $this->package('libc6:armhf')]], 7200));
        $this->assertSame(200, $this->report($device, 'updates', ['packages' => [$this->package('openssl', true)], 'reboot_required' => true]));
        $rows = $this->db->all('SELECT package_name, security, TIMESTAMPDIFF(MINUTE, first_seen_at, NOW()) AS age FROM {p}pending_updates');
        $this->assertSame(['openssl'], array_column($rows, 'package_name'));
        $this->assertGreaterThan(100, (int)$rows[0]['age'], 'how long it has been waiting survives the next report');

        // A late delivery must not bring back what is installed already.
        $this->assertSame(200, $this->report($device, 'updates', ['packages' => []]));
        $this->assertSame(200, $this->report($device, 'updates', ['packages' => [$this->package('openssl', true)]], 3600));
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}pending_updates')['n']);
    }

    public function testNeverAndUnknownStayEmpty(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, 'updates', ['manager' => 'apt', 'packages' => [], 'index_at' => null, 'last_full_upgrade_at' => null, 'last_run_at' => null]));
        $row = $this->db->one('SELECT index_at, last_full_upgrade_at, last_run_at FROM {p}update_status');
        $this->assertNull($row['index_at']);
        $this->assertNull($row['last_full_upgrade_at']);
        $this->assertNull($row['last_run_at']);
    }

    public function testTheLastUpdateRunIsRemembered(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, 'updates', ['packages' => [], 'last_run_at' => gmdate('c', time() - 3 * 3600)]));
        $row = $this->db->one('SELECT last_run_at FROM {p}update_status');
        $this->assertGreaterThan(time() - 4 * 3600, strtotime($row['last_run_at'] . ' UTC'), 'when the daily job last finished cleanly');
    }

    public function testBadUpdateReportsAreRefusedWhole(): void
    {
        $device = $this->provision();
        foreach ([
            ['packages' => null],
            ['packages' => [['name' => "openssl\nx"]]],
            ['packages' => [$this->package('ok'), ['name' => 'x', 'security' => 'yes']]],
            ['packages' => [], 'index_at' => 'yesterday-ish?'],
            ['packages' => [], 'last_upgrade_at' => gmdate('c', time() + 86_400)],
            ['packages' => [], 'last_run_at' => 'not a time'],
            ['packages' => [], 'reboot_required' => 'no'],
        ] as $bad) {
            $this->assertSame(422, $this->report($device, 'updates', $bad), json_encode($bad));
        }
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}update_status')['n']);
    }

    /** @return list<string> */
    private function unexpected(): array
    {
        $mailer = new Mailer($this->config, static fn(): bool => true);
        (new Alerts($this->db, $mailer, $this->config))->evaluate();
        return array_column($this->db->all("SELECT service_name FROM {p}alerts WHERE status = 'open' ORDER BY id"), 'service_name');
    }

    public function testANewPortIsNewsUntilSomeoneApprovesIt(): void
    {
        $device = $this->provision();
        $ssh = ['proto' => 'tcp', 'port' => 22, 'process' => 'sshd'];
        $web = ['proto' => 'tcp', 'port' => 8080, 'process' => 'python3'];
        $this->assertSame(200, $this->report($device, 'listeners', ['listeners' => [$ssh]], 120));
        $this->assertSame([], $this->unexpected(), 'the first report is the normal state');

        $this->report($device, 'listeners', ['listeners' => [$ssh, $web]], 60);
        $this->assertSame(['tcp/8080 python3'], $this->unexpected());
        $this->report($device, 'listeners', ['listeners' => [$ssh]], 30);
        $this->assertSame(['tcp/8080 python3'], $this->unexpected(), 'closing the port again does not hide that it was open');

        $id = (int)$this->db->one("SELECT id FROM {p}alerts WHERE status = 'open'")['id'];
        [$status] = $this->call('POST', "/admin/alerts/$id/acknowledge", null, $this->service());
        $this->assertSame(204, $status);
        $this->report($device, 'listeners', ['listeners' => [$ssh, $web]]);
        $this->assertSame([], $this->unexpected());
    }

    public function testUnapprovedListenersAreCapped(): void
    {
        $device = $this->provision();
        $id = (int)$this->deviceRow($device['device_key'])['id'];
        $this->assertSame(200, $this->report($device, 'listeners', ['listeners' => [['proto' => 'tcp', 'port' => 22, 'process' => 'sshd']]], 7200));
        for ($i = 0; $i < 3; $i++) {
            $batch = [];
            for ($j = 1; $j <= 200; $j++) {
                $batch[] = ['proto' => 'tcp', 'port' => 1000 + $i * 200 + $j, 'process' => 'churn'];
            }
            $this->assertSame(200, $this->report($device, 'listeners', ['listeners' => $batch], 3600 - $i * 600));
        }
        $pending = $this->db->all('SELECT port FROM {p}listeners WHERE device_id = ? AND approved_at IS NULL ORDER BY port', [$id]);
        $this->assertCount(500, $pending);
        $this->assertSame(100, count(array_filter($pending, static fn(array $r): bool => (int)$r['port'] <= 1200)), 'the oldest batch was trimmed');
        $this->assertSame(1600, (int)$pending[499]['port'], 'the newest ones stay');
        $this->assertSame(1, (int)$this->db->one('SELECT COUNT(*) n FROM {p}listeners WHERE device_id = ? AND approved_at IS NOT NULL', [$id])['n'], 'approved rows are never pruned');
    }

    public function testAServiceThatRollsItsPortIsTheSameService(): void
    {
        $device = $this->provision();
        $this->report($device, 'listeners', ['listeners' => [['proto' => 'tcp', 'port' => 41001, 'process' => 'tailscaled']]], 60);
        $this->report($device, 'listeners', ['listeners' => [['proto' => 'tcp', 'port' => 52002, 'process' => 'tailscaled'], ['proto' => 'tcp', 'port' => 52003, 'process' => 'nc']]]);
        $this->assertSame(['tcp/52003 nc'], $this->unexpected());
    }

    public function testBadListenersAreRefused(): void
    {
        $device = $this->provision();
        foreach ([['proto' => 'icmp', 'port' => 1], ['proto' => 'tcp', 'port' => 0], ['proto' => 'tcp', 'port' => '22'], 'x'] as $bad) {
            $this->assertSame(422, $this->report($device, 'listeners', ['listeners' => [$bad]]));
        }
    }

    public function testUptimeBecomesTheBootTime(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, 'heartbeat', ['host' => ['uptime_seconds' => 7200]]));
        $this->assertEqualsWithDelta(time() - 7200, strtotime($this->deviceRow($device['device_key'])['booted_at'] . ' UTC'), 5);
        $this->assertSame(422, $this->report($device, 'heartbeat', ['host' => ['uptime_seconds' => -1]]));
    }

    public function testAContainerThatIsGoneLeavesTheList(): void
    {
        $device = $this->provision();
        $container = static fn(string $name): array => ['id' => $name, 'name' => $name, 'state' => 'running'];
        $this->report($device, 'inventory', ['containers' => [$container('web'), $container('old')]], 60);
        $this->report($device, 'inventory', ['packages' => []], 30);
        $this->assertSame(2, (int)$this->db->one('SELECT COUNT(*) n FROM {p}container_inventory')['n'], 'a report without a container list says nothing about them');
        $this->report($device, 'inventory', ['containers' => [$container('web')]]);
        $this->assertSame(['web'], array_column($this->db->all('SELECT name FROM {p}container_inventory'), 'name'));
    }

    public function testDevicesSeeOnlyTheirOwnDoor(): void
    {
        $a = $this->provision('A');
        $b = $this->provision('B');
        [$status] = $this->call('POST', '/updates', ['schema_version' => 1, 'device_id' => $b['device_key'], 'observed_at' => $this->now(), 'packages' => []], $this->deviceToken($a));
        $this->assertSame(403, $status);
        [$status] = $this->call('POST', '/listeners', ['listeners' => []], $this->service());
        $this->assertSame(401, $status);
    }
}
