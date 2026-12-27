<?php

declare(strict_types=1);

namespace WebhookBox\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use WebhookBox\Config;
use WebhookBox\Database;
use WebhookBox\HttpRouter;
use WebhookBox\ReplayClient;
use WebhookBox\SignatureVerifier;
use WebhookBox\View;
use WebhookBox\WebhookRepository;

final class HttpRouterTest extends TestCase
{
    /**
     * @param (callable(string, array<int, string>, string, int): array{status: ?int, body: string, error: ?string})|null $transport
     * @return array{0: HttpRouter, 1: WebhookRepository}
     */
    private function createRouter(
        string $secret = 'test-secret',
        string $adminToken = '',
        int $maxBodyBytes = 1048576,
        ?callable $transport = null,
    ): array {
        $config = new Config(
            databasePath: ':memory:',
            webhookSecret: $secret,
            signatureProvider: 'auto',
            stripeToleranceSeconds: 300,
            adminToken: $adminToken,
            maxBodyBytes: $maxBodyBytes,
            replayTimeoutSeconds: 5,
            allowInsecureReplay: false,
        );
        $database = Database::fromPath(':memory:');
        $repository = new WebhookRepository($database);
        $verifier = new SignatureVerifier(300);
        $replayClient = new ReplayClient(5, false, $transport);
        $view = new View();

        return [new HttpRouter($config, $repository, $verifier, $replayClient, $view), $repository];
    }

    public function testHealthAndWebhookIngestValidAndInvalidAndDuplicate(): void
    {
        [$router, $repository] = $this->createRouter('my-secret');
        $session = [];

        $health = $router->dispatch('GET', '/health', session: $session);
        self::assertSame(200, $health['status']);
        self::assertJson($health['body']);

        $payload = '{"id":"evt_gh_1","action":"opened"}';
        $validSig = 'sha256=' . hash_hmac('sha256', $payload, 'my-secret');

        $ok = $router->dispatch(
            method: 'POST',
            path: '/webhook/github',
            headers: [
                'Content-Type' => 'application/json',
                'X-GitHub-Event' => 'pull_request',
                'X-GitHub-Delivery' => 'deliv-100',
                'X-Hub-Signature-256' => $validSig,
            ],
            rawBody: $payload,
            session: $session,
        );
        self::assertSame(202, $ok['status']);
        self::assertSame(1, $repository->count());

        $dup = $router->dispatch(
            method: 'POST',
            path: '/webhook/github',
            headers: [
                'Content-Type' => 'application/json',
                'X-GitHub-Delivery' => 'deliv-100',
                'X-Hub-Signature-256' => $validSig,
            ],
            rawBody: $payload,
            session: $session,
        );
        self::assertSame(409, $dup['status']);

        $bad = $router->dispatch(
            method: 'POST',
            path: '/webhook/github',
            headers: [
                'Content-Type' => 'application/json',
                'X-GitHub-Delivery' => 'deliv-101',
                'X-Hub-Signature-256' => 'sha256=' . str_repeat('b', 64),
            ],
            rawBody: $payload,
            session: $session,
        );
        self::assertSame(401, $bad['status']);
        self::assertSame(2, $repository->count());
    }

    public function testPayloadSizeLimitReturns413(): void
    {
        [$router] = $this->createRouter('my-secret', '', 16);
        $session = [];

        $res = $router->dispatch(
            method: 'POST',
            path: '/webhook',
            rawBody: str_repeat('x', 32),
            session: $session,
        );

        self::assertSame(413, $res['status']);
    }

    public function testInspectorEscapesXssPayloads(): void
    {
        [$router] = $this->createRouter('my-secret');
        $session = [];

        $xssPayload = '{"msg":"<script>alert(1)</script>"}';
        $sig = 'sha256=' . hash_hmac('sha256', $xssPayload, 'my-secret');

        $ingest = $router->dispatch(
            method: 'POST',
            path: '/webhook/github',
            headers: [
                'Content-Type' => 'application/json',
                'X-GitHub-Event' => '<img src=x onerror=alert(1)>',
                'X-GitHub-Delivery' => 'deliv-xss',
                'X-Hub-Signature-256' => $sig,
            ],
            rawBody: $xssPayload,
            session: $session,
        );
        $decoded = json_decode($ingest['body'], true);
        self::assertIsArray($decoded);
        $id = (int) $decoded['id'];

        $detail = $router->dispatch('GET', '/webhooks/' . $id, session: $session);
        self::assertSame(200, $detail['status']);
        self::assertStringNotContainsString('<script>alert(1)</script>', $detail['body']);
        self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $detail['body']);
        self::assertStringNotContainsString('<img src=x onerror=alert(1)>', $detail['body']);
        self::assertSame('DENY', $detail['headers']['X-Frame-Options']);
        self::assertSame('nosniff', $detail['headers']['X-Content-Type-Options']);
    }

    public function testCsrfProtectionAndMockReplayTransport(): void
    {
        $calledUrl = null;
        /** @var (callable(string, array<int, string>, string, int): array{status: ?int, body: string, error: ?string}) $transport */
        $transport = static function (string $url, array $headers, string $body, int $timeout) use (&$calledUrl): array {
            /** @var list<string> $headers */
            unset($headers, $body, $timeout);
            $calledUrl = $url;
            return ['status' => 200, 'body' => 'replayed-ok', 'error' => null];
        };

        [$router, $repository] = $this->createRouter('my-secret', '', 1048576, $transport);
        $session = [];

        $payload = '{"hello":"world"}';
        $sig = 'sha256=' . hash_hmac('sha256', $payload, 'my-secret');
        $ingest = $router->dispatch(
            method: 'POST',
            path: '/webhook/github',
            headers: [
                'Content-Type' => 'application/json',
                'X-GitHub-Delivery' => 'deliv-replay',
                'X-Hub-Signature-256' => $sig,
            ],
            rawBody: $payload,
            session: $session,
        );
        $id = (int) (json_decode($ingest['body'], true)['id'] ?? 0);

        $blocked = $router->dispatch(
            method: 'POST',
            path: '/webhooks/' . $id . '/replay',
            post: ['target_url' => 'http://127.0.0.1:9000/hook', 'csrf_token' => 'wrong'],
            session: $session,
        );
        self::assertSame(403, $blocked['status']);
        self::assertNull($calledUrl);

        $csrf = (string) $session['webhookbox_csrf'];
        $replayed = $router->dispatch(
            method: 'POST',
            path: '/webhooks/' . $id . '/replay',
            post: ['target_url' => 'http://127.0.0.1:9000/hook', 'csrf_token' => $csrf],
            session: $session,
        );
        self::assertSame(302, $replayed['status']);
        self::assertSame('http://127.0.0.1:9000/hook', $calledUrl);
        self::assertCount(1, $repository->listReplays($id));

        $deleteBlocked = $router->dispatch(
            method: 'POST',
            path: '/webhooks/' . $id . '/delete',
            post: ['csrf_token' => 'wrong'],
            session: $session,
        );
        self::assertSame(403, $deleteBlocked['status']);

        $deleted = $router->dispatch(
            method: 'POST',
            path: '/webhooks/' . $id . '/delete',
            post: ['csrf_token' => $csrf],
            session: $session,
        );
        self::assertSame(302, $deleted['status']);
        self::assertSame(0, $repository->count());
    }

    public function testAdminTokenGateAndApiAuth(): void
    {
        [$router] = $this->createRouter('my-secret', 'super-admin-token');
        $session = [];

        $dashboardRedirect = $router->dispatch('GET', '/', session: $session);
        self::assertSame(302, $dashboardRedirect['status']);
        self::assertSame('/login', $dashboardRedirect['headers']['Location']);

        $apiDenied = $router->dispatch('GET', '/api/webhooks', session: $session);
        self::assertSame(401, $apiDenied['status']);

        $apiBearer = $router->dispatch(
            method: 'GET',
            path: '/api/stats',
            headers: ['Authorization' => 'Bearer super-admin-token'],
            session: $session,
        );
        self::assertSame(200, $apiBearer['status']);

        $apiHeader = $router->dispatch(
            method: 'GET',
            path: '/api/webhooks',
            headers: ['X-Admin-Token' => 'super-admin-token'],
            session: $session,
        );
        self::assertSame(200, $apiHeader['status']);

        $loginPage = $router->dispatch('GET', '/login', session: $session);
        self::assertSame(200, $loginPage['status']);
        $csrf = (string) $session['webhookbox_csrf'];

        $loginOk = $router->dispatch(
            method: 'POST',
            path: '/login',
            post: ['token' => 'super-admin-token', 'csrf_token' => $csrf],
            session: $session,
        );
        self::assertSame(302, $loginOk['status']);
        self::assertSame('/', $loginOk['headers']['Location']);

        $dashboardOk = $router->dispatch('GET', '/', session: $session);
        self::assertSame(200, $dashboardOk['status']);
    }

    public function testReplayClientBlocksInsecureRemoteAndMetadataUrls(): void
    {
        $client = new ReplayClient(5, false);

        self::assertSame('http://127.0.0.1:8080/hook', $client->validateTargetUrl('http://127.0.0.1:8080/hook'));
        self::assertSame('https://example.com/hook', $client->validateTargetUrl('https://example.com/hook'));

        $this->expectException(InvalidArgumentException::class);
        $client->validateTargetUrl('http://example.com/hook');
    }

    public function testReplayClientBlocksMetadataAddress(): void
    {
        $client = new ReplayClient(5, true);

        $this->expectException(InvalidArgumentException::class);
        $client->validateTargetUrl('http://169.254.169.254/latest/meta-data/');
    }
}
