<?php
declare(strict_types=1);

namespace Spire;

final class Router
{
    /** @var list<array{string,string,callable,string}> */
    private array $routes = [];

    public function add(string $method, string $pattern, callable $handler): void
    {
        $regex = '#^' . preg_replace('#\{(\w+)\}#', '(?P<$1>[^/]+)', $pattern) . '$#';
        $this->routes[] = [$method, $regex, $handler, $pattern];
    }

    /** @return list<string> "METHOD /pattern" for every route */
    public function describe(): array
    {
        return array_map(fn($r) => $r[0] . ' ' . $r[3], $this->routes);
    }

    public function dispatch(Request $r): Response
    {
        $pathMatched = false;
        foreach ($this->routes as [$method, $regex, $handler]) {
            if (!preg_match($regex, $r->path, $m)) {
                continue;
            }
            $pathMatched = true;
            if ($method === $r->method) {
                $r->params = array_filter($m, 'is_string', ARRAY_FILTER_USE_KEY);
                return $handler($r);
            }
        }
        throw $pathMatched
            ? new HttpError(405, 'method_not_allowed', 'Method not allowed.')
            : new HttpError(404, 'not_found', 'No such endpoint.');
    }
}