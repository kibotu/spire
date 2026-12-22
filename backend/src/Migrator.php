<?php
declare(strict_types=1);

namespace Spire;

/** Applies migrations/*.sql in name order, once each. DDL commits implicitly in MySQL, so no transactions. */
final class Migrator
{
    public function __construct(private readonly Db $db, private readonly string $dir) {}

    /** @return list<string> migration files not applied yet */
    public function pending(): array
    {
        $this->db->run('CREATE TABLE IF NOT EXISTS {p}migrations (
            name VARCHAR(190) NOT NULL PRIMARY KEY,
            applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
        $done = array_column($this->db->all('SELECT name FROM {p}migrations'), 'name');
        $files = array_map('basename', glob($this->dir . '/*.sql') ?: []);
        sort($files);
        return array_values(array_diff($files, $done));
    }

    /** @return list<string> migrations applied by this call */
    public function run(): array
    {
        $applied = [];
        foreach ($this->pending() as $name) {
            $sql = (string)file_get_contents($this->dir . '/' . $name);
            $sql = preg_replace('/^\s*--.*$/m', '', $sql) ?? $sql;
            foreach (preg_split('/;\s*\n/', $sql) ?: [] as $statement) {
                if (trim($statement) !== '') {
                    $this->db->run($statement);
                }
            }
            $this->db->run('INSERT INTO {p}migrations (name) VALUES (?)', [$name]);
            $applied[] = $name;
        }
        return $applied;
    }
}