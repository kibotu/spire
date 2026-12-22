<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\{Config, Db, Migrator};

final class ConfigAndMigrationsTest extends TestCase
{
    private function yaml(): string
    {
        $f = tempnam(sys_get_temp_dir(), 'spire') ?: throw new \RuntimeException();
        file_put_contents($f, "app:\n  environment: production\n  encryption_key: base64:AAEC\ndatabase:\n  host: localhost\nlocal:\n  database:\n    host: 127.0.0.1\n");
        return $f;
    }

    public function testLocalBlockOnlyAppliesInLocalEnv(): void
    {
        $f = $this->yaml();
        $before = getenv('SPIRE_DB_HOST');
        putenv('SPIRE_DB_HOST');
        $this->assertSame('localhost', Config::load($f, 'production')->get('database.host'));
        $local = Config::load($f, 'local');
        $this->assertSame('127.0.0.1', $local->get('database.host'));
        $this->assertNull($local->get('local'), 'the override block itself is not exposed');
        $this->assertSame("\x00\x01\x02", $local->key('app.encryption_key'));
        $this->assertSame('dflt', $local->get('a.b.c', 'dflt'));
        putenv('SPIRE_DB_HOST=db');
        $this->assertSame('db', Config::load($f, 'local')->get('database.host'), 'docker-compose points the host at the db container');
        $this->assertSame('localhost', Config::load($f, 'production')->get('database.host'), 'but never in production');
        $before === false ? putenv('SPIRE_DB_HOST') : putenv("SPIRE_DB_HOST=$before");
        unlink($f);
    }

    public function testMigrationsRunOnce(): void
    {
        $config = Config::load(env: 'local')->with('database.name', 'spire_test');
        $db = new Db($config);
        $db->pdo->exec('DROP TABLE IF EXISTS ' . $db->prefix . 'migrations');
        $dir = sys_get_temp_dir() . '/spire-mig-' . uniqid();
        mkdir($dir);
        file_put_contents("$dir/001.sql", "-- comment; with semicolon\nCREATE TABLE {p}probe (a INT);\nINSERT INTO {p}probe VALUES (1);\n");
        $m = new Migrator($db, $dir);
        $this->assertSame(['001.sql'], $m->run());
        $this->assertSame([], $m->run());
        $this->assertSame(1, (int)$db->one('SELECT COUNT(*) n FROM {p}probe')['n']);
        $db->pdo->exec('DROP TABLE ' . $db->prefix . 'probe');
        $db->pdo->exec('DROP TABLE ' . $db->prefix . 'migrations');
        unlink("$dir/001.sql");
        rmdir($dir);
    }
}