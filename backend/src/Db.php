<?php
declare(strict_types=1);

namespace Spire;

final class Db
{
    public readonly \PDO $pdo;
    public readonly string $prefix;

    public function __construct(Config $c)
    {
        $this->prefix = (string)$c->get('database.prefix', '');
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $c->get('database.host', 'localhost'),
            (int)$c->get('database.port', 3306),
            (string)$c->get('database.name'),
            (string)$c->get('database.charset', 'utf8mb4'),
        );
        $this->pdo = new \PDO($dsn, (string)$c->get('database.user'), (string)$c->get('database.password'), [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            \PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        $this->pdo->exec("SET time_zone = '+00:00'");
    }

    /** Replaces `{p}` with the table prefix. Only ever applied to our own SQL, never to user input. */
    public function sql(string $sql): string
    {
        return str_replace('{p}', $this->prefix, $sql);
    }

    /** @param list<mixed> $params @return list<array<string,mixed>> */
    public function all(string $sql, array $params = []): array
    {
        $st = $this->pdo->prepare($this->sql($sql));
        $st->execute($params);
        return $st->fetchAll();
    }

    /** @param list<mixed> $params @return array<string,mixed>|null */
    public function one(string $sql, array $params = []): ?array
    {
        return $this->all($sql, $params)[0] ?? null;
    }

    /** @param list<mixed> $params */
    public function run(string $sql, array $params = []): int
    {
        $st = $this->pdo->prepare($this->sql($sql));
        $st->execute($params);
        return $st->rowCount();
    }

    public function lastId(): int
    {
        return (int)$this->pdo->lastInsertId();
    }

    /** Run $fn in one transaction; any throwable rolls the whole unit back. @template T @param callable(): T $fn @return T */
    public function transaction(callable $fn): mixed
    {
        $this->pdo->beginTransaction();
        try {
            $result = $fn();
            $this->pdo->commit();
            return $result;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }
}