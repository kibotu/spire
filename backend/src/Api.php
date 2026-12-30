<?php
declare(strict_types=1);

namespace Spire;

/**
 * The API front controller: three ways in — a device token opens ingestion, an admin browser
 * session or the service key opens the portal side. Nothing throws out of here: every failure
 * becomes a JSON error.
 */
final class Api
{
    public const VERSION = '2.6.0';
    public const BASE = '/api/v1';

    public readonly Router $router;
    private readonly Devices $devices;
    private readonly Ingestion $ingestion;
    private readonly Alerts $alerts;
    private readonly Overview $overview;
    private readonly Activity $activity;
    private readonly Findings $findings;
    private readonly Sessions $sessions;
    private readonly Audit $audit;
    private readonly Migrator $migrator;
    private readonly Retention $retention;
    private readonly Digest $digest;

    /** @param int|null $ingestPerMinute lowers the per-device ingestion limit (tests); null = production default
     *  @param int|null $ingestBytesPerDay lowers the per-device daily byte budget (tests); null = production default */
    public function __construct(private readonly Config $config, private readonly Db $db, ?string $migrationsDir = null, ?int $ingestPerMinute = null, ?int $ingestBytesPerDay = null)
    {
        $this->audit = new Audit($db);
        $this->devices = new Devices($db, $this->audit);
        $this->ingestion = new Ingestion($db, $this->devices, $ingestPerMinute ?? 120, 2000, $ingestBytesPerDay ?? Ingestion::MAX_BYTES_PER_DAY);
        $this->alerts = new Alerts($db, new Mailer($config), $config);
        $this->overview = new Overview($db);
        $this->activity = new Activity($db, $config);
        $this->findings = new Findings($db);
        $this->sessions = new Sessions($db, $config);
        $this->retention = new Retention($db, $config);
        $this->digest = new Digest($db, new Mailer($config), $config);
        $this->migrator = new Migrator($db, $migrationsDir ?? dirname(__DIR__) . '/migrations');
        $this->router = new Router();
        $this->routes();
    }

    /** Never throws: every failure becomes a JSON error. */
    public function handle(Request $r): Response
    {
        try {
            if (strlen($r->rawBody) > Request::MAX_BODY) {
                throw new HttpError(413, 'payload_too_large', 'The request body is too large.');
            }
            // A device token opens ingestion; an admin session, the service key, or the read-only
            // api key opens the portal side. Nothing here is anonymous.
            $device = $this->devices->authenticate((string)$r->header('X-Device-Token'));
            $sessionToken = $this->sessions->token($r->cookies[Sessions::COOKIE] ?? null);
            $r->caller = new Caller(
                isService: $this->hasServiceKey($r),
                isAdminSession: $sessionToken !== null,
                isApiKey: $this->hasApiKey($r),
                device: $device,
                sessionToken: $sessionToken,
            );
            $response = $this->router->dispatch($r);
            // A heartbeat keeps the clock: with devices reporting every minute there is always
            // one to evaluate on, and no cron to set up. Cron adds only the case where every
            // device goes silent at once (bin/evaluate-alerts.php).
            if ($r->path === '/heartbeat' && $response->status === 200 && $this->config->get('app.piggyback.enabled', true)) {
                $this->background('evaluate', 50, fn() => $this->alerts->evaluate());
                $this->background('digest', 600, fn() => $this->digest->maybe());
                $this->background('expire', 86_400, fn() => $this->retention->expire());
            }
            return $response;
        } catch (HttpError $e) {
            return new Response($e->status, ['error' => ['code' => $e->errorCode, 'message' => $e->getMessage()]], $e->headers);
        } catch (\Throwable $e) {
            error_log((string)$e);
            return new Response(500, ['error' => ['code' => 'internal', 'message' => 'Something went wrong on our side.']]);
        }
    }

    /** Runs a job if its interval has passed. The UPDATE is the lock: only one request wins it. */
    private function background(string $name, int $interval, callable $job): void
    {
        try {
            if ($this->db->run('UPDATE {p}jobs SET ran_at = NOW() WHERE name = ? AND ran_at <= DATE_SUB(NOW(), INTERVAL ? SECOND)', [$name, $interval]) === 1) {
                $job();
            }
        } catch (\Throwable $e) {
            error_log("job $name: $e"); // maintenance must never turn a good heartbeat into an error
        }
    }

    /** The service key never leaves our machines; shorter keys are simply absent. */
    private function hasServiceKey(Request $r): bool
    {
        $key = (string)$this->config->get('production.service_key', '');
        return strlen($key) >= 32 && hash_equals($key, (string)$r->header('X-API-Key'));
    }

    /** production.api_key opens the read-only tier: health plus admin reads. One leaked
        read key must never be able to provision devices or change the schema. */
    private function hasApiKey(Request $r): bool
    {
        $key = (string)$this->config->get('production.api_key', '');
        return strlen($key) >= 16 && hash_equals($key, (string)$r->header('X-API-Key'));
    }

    private function routes(): void
    {
        $r = $this->router;

        // The device whose token opened this request, or 401. Impersonation is caught per endpoint (403).
        $device = fn(Request $q): array => $q->caller?->device ?? throw new HttpError(401, 'unauthorized', 'Missing or invalid device token (X-Device-Token).');
        // Admin side: portal session, service key, or the read-only api key. A device token must never open it.
        $admin = fn(Request $q): Caller => ($q->caller !== null && ($q->caller->isService || $q->caller->isAdminSession || $q->caller->isApiKey))
            ? $q->caller
            : throw new HttpError(401, 'unauthorized', 'Admin sign-in required.');
        // Writes: service key or admin session only - never the api key, never anonymous.
        // Browser writes must additionally echo the CSRF token (a foreign page cannot set that header).
        $write = function (Request $q) use ($admin): Caller {
            $caller = $admin($q);
            if (!$caller->isService && !$caller->isAdminSession) {
                throw new HttpError(403, 'forbidden', 'This action needs the service key or an admin sign-in.');
            }
            if (!$caller->isService && !$this->sessions->csrfValid((string)$caller->sessionToken, $q->header('X-CSRF-Token'))) {
                throw new HttpError(403, 'csrf_failed', 'State-changing request without a valid CSRF token.');
            }
            return $caller;
        };
        // Health: any valid credential - the server answers nothing to anonymous callers.
        $anyCredential = fn(Request $q): Caller => ($q->caller !== null && ($q->caller->isService || $q->caller->isApiKey || $q->caller->isAdminSession || $q->caller->device !== null))
            ? $q->caller
            : throw new HttpError(401, 'unauthorized', 'Missing credentials.');

        // Health and version (the footer and the deploy check both read it) - behind a credential.
        $r->add('GET', '/health', function (Request $q) use ($anyCredential) {
            $anyCredential($q);
            return new Response(200, [
                'status' => 'ok',
                'version' => self::VERSION,
            ]);
        });

        // Ingestion: every call needs the calling device's own token.
        $r->add('POST', '/heartbeat', fn(Request $q) => $this->ingestion->heartbeat($q, $device($q)));
        $r->add('POST', '/metrics', fn(Request $q) => $this->ingestion->metrics($q, $device($q)));
        $r->add('POST', '/inventory', fn(Request $q) => $this->ingestion->inventory($q, $device($q)));
        $r->add('POST', '/updates', fn(Request $q) => $this->ingestion->updates($q, $device($q)));
        $r->add('POST', '/listeners', fn(Request $q) => $this->ingestion->listeners($q, $device($q)));
        $r->add('POST', '/schedules', fn(Request $q) => $this->ingestion->schedules($q, $device($q)));
        $r->add('POST', '/service-checks', fn(Request $q) => $this->ingestion->serviceChecks($q, $device($q)));
        $r->add('POST', '/events', fn(Request $q) => $this->ingestion->events($q, $device($q)));
        $r->add('POST', '/trivy', fn(Request $q) => $this->ingestion->trivy($q, $device($q)));

        // Portal side (admin session, service key, or the read-only api key).
        $r->add('GET', '/admin/summary', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, $this->overview->fleet());
        });
        $r->add('GET', '/admin/devices', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, ['items' => $this->devices->list()]);
        });
        $r->add('GET', '/admin/devices/{key}', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, $this->overview->device($q->params['key']) ?? throw new HttpError(404, 'not_found', 'No such device.'));
        });
        $r->add('POST', '/admin/devices', function (Request $q) use ($write) {
            $write($q);
            $body = $q->json();
            return new Response(201, $this->devices->provision((string)($body['name'] ?? ''), (string)($body['role'] ?? '')));
        });
        $r->add('POST', '/admin/devices/{key}/role', function (Request $q) use ($write) {
            $write($q);
            $body = $q->json();
            $this->devices->updateRole($q->params['key'], (string)($body['role'] ?? '')) || throw new HttpError(404, 'not_found', 'No such device.');
            return new Response(204);
        });
        $r->add('POST', '/admin/devices/{key}/rotate', function (Request $q) use ($write) {
            $write($q);
            return new Response(200, $this->devices->rotate($q->params['key']) ?? throw new HttpError(404, 'not_found', 'No such device.'));
        });
        $r->add('DELETE', '/admin/devices/{key}', function (Request $q) use ($write) {
            $write($q);
            $this->devices->revoke($q->params['key']) || throw new HttpError(404, 'not_found', 'No such device.');
            return new Response(204);
        });
        // Hard delete - test junk, or after an investigation is closed. The portal's Remove
        // button stays soft: data is evidence until someone says otherwise.
        $r->add('DELETE', '/admin/devices/{key}/purge', function (Request $q) use ($write) {
            $write($q);
            $this->devices->purge($q->params['key']) || throw new HttpError(404, 'not_found', 'No such device.');
            return new Response(204);
        });
        // Trivy findings, admin side: filtered JSON, or the same data as report.md —
        // the markdown is written for coding agents ("show only fixable, fix all now").
        $r->add('GET', '/admin/trivy/findings', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, $this->findings->findings($q->query));
        });
        $r->add('GET', '/admin/trivy/report.md', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, $this->findings->report($q->query), [
                'Content-Type' => 'text/markdown; charset=utf-8',
                'Content-Disposition' => 'attachment; filename="report.md"',
            ], true);
        });
        $r->add('GET', '/admin/alerts', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, ['items' => $this->overview->alerts((int)($q->query['limit'] ?? 50))]);
        });
        $r->add('POST', '/admin/alerts/{id}/acknowledge', function (Request $q) use ($write) {
            $write($q);
            $id = (int)$q->params['id'];
            $this->alerts->acknowledge($id) || throw new HttpError(404, 'not_found', 'No such open alert.');
            $this->audit->write('admin', 'alert.acknowledge', (string)$id);
            return new Response(204);
        });
        // Who did what. Filters: device, who, kind, src, q, hours, attention=1.
        $r->add('GET', '/admin/activity', function (Request $q) use ($admin) {
            $admin($q);
            return new Response(200, $this->activity->feed($q->query));
        });
        $r->add('POST', '/admin/evaluate', function (Request $q) use ($write) {
            $write($q);
            return new Response(200, $this->alerts->evaluate());
        });
        $r->add('POST', '/admin/expire', function (Request $q) use ($write) {
            $write($q);
            return new Response(200, ['deleted' => $this->retention->expire()]);
        });
        // Migrations: the service key only — a browser session must never change the schema.
        $r->add('POST', '/admin/migrate', function (Request $q) use ($admin) {
            $caller = $admin($q);
            if (!$caller->isService) {
                throw new HttpError(403, 'service_key_required', 'Migrations need the service key.');
            }
            // Audit after running, not before: audit_log is created by migration 001, so
            // on a fresh database it does not exist yet when the first migrate arrives.
            $applied = $this->migrator->run();
            $this->audit->write('service', 'migrate', implode(',', $applied) ?: 'up to date');
            return new Response(200, ['applied' => $applied]);
        });
    }
}