<?php
declare(strict_types=1);

namespace Spire\Tests;

use Spire\Schedules;

/** What the agent's hourly schedule report must do: store, replace, refuse, and read back worst-first. */
final class SchedulesTest extends ApiTestCase
{
    private function report(array $device, array $body, int $ago = 0): int
    {
        return $this->call('POST', '/schedules', $body + [
            'schema_version' => 1, 'device_id' => $device['device_key'], 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - $ago),
        ], $this->deviceToken($device))[0];
    }

    /** @return array<string,mixed> */
    private function entry(string $key, string $kind = 'cron', array $extra = []): array
    {
        return array_merge(['key' => $key, 'kind' => $kind, 'source' => '/etc/cron.d/test', 'schedule' => '0 3 * * *',
                'command' => '/usr/local/bin/test.sh', 'run_as' => 'root'], $extra);
    }

    public function testAReportStoresWhatRuns(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, [
            'timezone' => 'Europe/Berlin',
            'schedules' => [
                $this->entry('cron:/etc/cron.d/backup:1'),
                $this->entry('timer:apt-daily.timer', 'timer', ['source' => 'apt-daily.timer', 'command' => 'apt-daily.service',
                    'schedule' => '', 'next_run_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'last_run_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 7200), 'last_result' => 'ok']),
            ],
        ]));
        $this->assertSame('Europe/Berlin', $this->deviceRow($device['device_key'])['timezone']);
        $rows = (new Schedules($this->db))->all($device['device_key']);
        $this->assertCount(2, $rows);
        $timer = $rows[1]['job'] === 'timer:apt-daily.timer' ? $rows[1] : $rows[0];
        $this->assertSame('apt-daily.service', $timer['command']);
        $this->assertSame('ok', $timer['last_result']);
        // The cron entry has no moment of its own: the portal works it out.
        $cron = $rows[1]['job'] === 'cron:/etc/cron.d/backup:1' ? $rows[1] : $rows[0];
        $this->assertNotNull($cron['next_run_at'], 'a cron spec names a time, the portal may compute it');
        $this->assertNull($cron['last_run_at'], 'never proven to run is not a time');
    }

    public function testTheReportReplacesTheList(): void
    {
        $device = $this->provision();
        $this->report($device, ['schedules' => [$this->entry('cron:/a:1'), $this->entry('cron:/b:1')]], 7200);
        $this->report($device, ['schedules' => [$this->entry('cron:/b:1')]], 3600);
        $rows = (new Schedules($this->db))->all($device['device_key']);
        $this->assertSame(['cron:/b:1'], array_column($rows, 'job'));
        $this->assertGreaterThan(60, (int)$this->db->one('SELECT TIMESTAMPDIFF(MINUTE, first_seen_at, NOW()) AS age FROM {p}schedules')['age'],
            'how long the job has been known survives the next report');
        // An empty list means the device really has nothing.
        $this->report($device, ['schedules' => []]);
        $this->assertSame([], (new Schedules($this->db))->all($device['device_key']));
    }

    public function testALateDeliveryCannotBringJobsBack(): void
    {
        $device = $this->provision();
        $this->report($device, ['schedules' => [$this->entry('cron:/new:1')]]);
        $this->report($device, ['schedules' => [$this->entry('cron:/old:1')]], 3600);
        $this->assertSame(['cron:/new:1'], array_column((new Schedules($this->db))->all($device['device_key']), 'job'));
    }

    public function testBadReportsAreRefusedWhole(): void
    {
        $device = $this->provision();
        foreach ([
            ['schedules' => null],
            ['schedules' => 'x'],
            ['schedules' => ['nope']],
            ['schedules' => [$this->entry('has spaces')]],
            ['schedules' => [$this->entry(str_repeat('k', 161))]],
            ['schedules' => [$this->entry('k', 'systemd')]],
            ['schedules' => [$this->entry('k', 'cron', ['last_result' => 'yes'])]],
            ['schedules' => [$this->entry('k', 'cron', ['command' => "ls\nx"])]],
            ['schedules' => [$this->entry('k', 'cron', ['next_run_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 401 * 86_400)])]],
            ['schedules' => [$this->entry('k', 'cron', ['last_run_at' => 'yesterday-ish'])]],
            ['schedules' => array_map(fn(int $i): array => $this->entry("cron:/f:$i"), range(1, 201))],
        ] as $bad) {
            $what = $bad['schedules'] ?? null;
            $this->assertSame(422, $this->report($device, $bad), json_encode(is_array($what) ? array_slice($what, 0, 1) : $what));
        }
        $this->assertSame(0, (int)$this->db->one('SELECT COUNT(*) n FROM {p}schedules')['n']);
    }

    public function testAnUnknownTimezoneFallsBackToUtc(): void
    {
        $device = $this->provision();
        $this->assertSame(200, $this->report($device, ['timezone' => 'Mars/Olympus', 'schedules' => [$this->entry('cron:/a:1')]]));
        $this->assertSame('UTC', $this->deviceRow($device['device_key'])['timezone']);
        // A device that says nothing keeps the default rather than being refused.
        $this->assertSame(200, $this->report($device, ['schedules' => []]));
        $this->assertSame('UTC', $this->deviceRow($device['device_key'])['timezone']);
    }

    public function testWorstFirstAndOneDeviceAtATime(): void
    {
        $a = $this->provision('Atlas');
        $b = $this->provision('Backup');
        $this->report($a, ['schedules' => [
            $this->entry('cron:/failed:1', 'timer', ['last_result' => 'error']),
            $this->entry('cron:/never:1'),
            $this->entry('cron:/stale:1', 'cron', ['last_run_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 30 * 86400)]),
            $this->entry('cron:/fine:1', 'cron', ['last_run_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'last_result' => 'ok']),
        ]]);
        $this->report($b, ['schedules' => [$this->entry('cron:/b:1')]]);
        $this->assertSame(
            ['cron:/failed:1', 'cron:/never:1', 'cron:/stale:1', 'cron:/fine:1'],
            array_column((new Schedules($this->db))->all($a['device_key']), 'job'),
        );
        $this->assertSame(['cron:/b:1'], array_column((new Schedules($this->db))->all($b['device_key']), 'job'));
        // A device token may only ever see its own device's schedules.
        [$status] = $this->call('POST', '/schedules', ['schema_version' => 1, 'device_id' => $b['device_key'],
            'observed_at' => $this->now(), 'schedules' => []], $this->deviceToken($a));
        $this->assertSame(403, $status);
    }
}