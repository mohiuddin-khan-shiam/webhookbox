<?php

declare(strict_types=1);

namespace WebhookBox;

use InvalidArgumentException;

final class HttpRouter
{
    public function __construct(
        private readonly Config $config,
        private readonly WebhookRepository $repository,
        private readonly SignatureVerifier $verifier,
        private readonly ReplayClient $replayClient,
        private readonly View $view,
    ) {
    }

    /**
     * Dispatches an HTTP request against WebhookBox routes and returns a response array.
     *
     * @param array<string, string> $query
     * @param array<string, string> $post
     * @param array<string, string> $headers
     * @param array<string, mixed> $session
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public function dispatch(
        string $method,
        string $path,
        array $query = [],
        array $post = [],
        array $headers = [],
        string $rawBody = '',
        string $remoteAddr = '127.0.0.1',
        array &$session = [],
    ): array {
        $method = strtoupper($method);
        $path = '/' . ltrim(parse_url($path, PHP_URL_PATH) ?: '/', '/');
        if ($path !== '/') {
            $path = rtrim($path, '/');
        }

        $normalizedHeaders = $this->normalizeHeaders($headers);
        $csrfToken = $this->ensureCsrfToken($session);

        if ($method === 'GET' && $path === '/health') {
            return $this->jsonResponse(200, [
                'status' => 'ok',
                'events' => $this->repository->count(),
            ]);
        }

        if ($method === 'POST' && ($path === '/webhook' || preg_match('#^/webhook/([a-zA-Z0-9_-]+)$#', $path, $matches) === 1)) {
            $routeProvider = isset($matches[1]) ? strtolower($matches[1]) : $this->config->signatureProvider;
            return $this->handleIngest($routeProvider, $normalizedHeaders, $rawBody, $remoteAddr);
        }

        if ($path === '/login') {
            if (!$this->config->hasAdminGate()) {
                return $this->redirect('/');
            }

            if ($method === 'GET') {
                return $this->htmlResponse(200, $this->view->renderLogin($csrfToken));
            }

            if ($method === 'POST') {
                if (!$this->verifyCsrf($post, $csrfToken)) {
                    return $this->htmlResponse(403, $this->view->renderLogin($csrfToken, 'Invalid CSRF token. Please retry.'));
                }

                $submitted = (string) ($post['token'] ?? '');
                if ($submitted !== '' && hash_equals($this->config->adminToken, $submitted)) {
                    $session['webhookbox_authenticated'] = true;
                    return $this->redirect('/');
                }

                return $this->htmlResponse(401, $this->view->renderLogin($csrfToken, 'Invalid admin token.'));
            }
        }

        if ($method === 'POST' && $path === '/logout') {
            if (!$this->verifyCsrf($post, $csrfToken)) {
                return $this->textResponse(403, 'Invalid CSRF token.');
            }

            $session['webhookbox_authenticated'] = false;
            unset($session['webhookbox_csrf']);
            return $this->redirect('/login');
        }

        $isApi = str_starts_with($path, '/api/');
        if ($this->config->hasAdminGate() && !$this->isAuthorized($normalizedHeaders, $session)) {
            if ($isApi) {
                return $this->jsonResponse(401, ['error' => 'Unauthorized. Provide a valid admin token.']);
            }

            return $this->redirect('/login');
        }

        if ($method === 'GET' && $path === '/api/stats') {
            return $this->jsonResponse(200, $this->repository->stats());
        }

        if ($method === 'GET' && $path === '/api/webhooks') {
            $page = max(1, (int) ($query['page'] ?? '1'));
            $perPage = max(1, min(100, (int) ($query['per_page'] ?? '25')));
            $provider = $this->nullableFilter($query['provider'] ?? null);
            $eventType = $this->nullableFilter($query['event_type'] ?? null);
            $signatureValid = $this->parseSignatureStatus($query['status'] ?? null);
            $search = $this->nullableFilter($query['q'] ?? null);

            $total = $this->repository->count($provider, $eventType, $signatureValid, $search);
            $items = $this->repository->list($perPage, ($page - 1) * $perPage, $provider, $eventType, $signatureValid, $search);

            return $this->jsonResponse(200, [
                'data' => $items,
                'meta' => [
                    'page' => $page,
                    'per_page' => $perPage,
                    'total' => $total,
                ],
            ]);
        }

        if ($method === 'GET' && preg_match('#^/api/webhooks/(\d+)$#', $path, $matches) === 1) {
            $id = (int) $matches[1];
            $webhook = $this->repository->findById($id);
            if ($webhook === null) {
                return $this->jsonResponse(404, ['error' => 'Webhook not found.']);
            }

            $webhook['replays'] = $this->repository->listReplays($id);
            return $this->jsonResponse(200, ['data' => $webhook]);
        }

        if ($method === 'GET' && $path === '/') {
            $page = max(1, (int) ($query['page'] ?? '1'));
            $perPage = 25;
            $provider = trim($query['provider'] ?? '');
            $eventType = trim($query['event_type'] ?? '');
            $status = trim($query['status'] ?? '');
            $search = trim($query['q'] ?? '');

            $signatureValid = $this->parseSignatureStatus($status);
            $total = $this->repository->count(
                $provider !== '' ? $provider : null,
                $eventType !== '' ? $eventType : null,
                $signatureValid,
                $search !== '' ? $search : null,
            );
            $webhooks = $this->repository->list(
                $perPage,
                ($page - 1) * $perPage,
                $provider !== '' ? $provider : null,
                $eventType !== '' ? $eventType : null,
                $signatureValid,
                $search !== '' ? $search : null,
            );

            $flash = $this->consumeFlash($session);
            $html = $this->view->renderDashboard(
                $this->repository->stats(),
                $webhooks,
                [
                    'provider' => $provider,
                    'event_type' => $eventType,
                    'status' => $status,
                    'q' => $search,
                    'page' => $page,
                    'total' => $total,
                    'per_page' => $perPage,
                ],
                $csrfToken,
                $this->config->hasAdminGate(),
                $flash,
            );

            return $this->htmlResponse(200, $html);
        }

        if ($method === 'GET' && preg_match('#^/webhooks/(\d+)$#', $path, $matches) === 1) {
            $id = (int) $matches[1];
            $webhook = $this->repository->findById($id);
            if ($webhook === null) {
                return $this->textResponse(404, 'Webhook not found.');
            }

            $flash = $this->consumeFlash($session);
            $html = $this->view->renderDetail(
                $webhook,
                $this->repository->listReplays($id),
                $csrfToken,
                $this->config->hasAdminGate(),
                $flash,
            );

            return $this->htmlResponse(200, $html);
        }

        if ($method === 'POST' && preg_match('#^/webhooks/(\d+)/replay$#', $path, $matches) === 1) {
            if (!$this->verifyCsrf($post, $csrfToken)) {
                return $this->textResponse(403, 'Invalid CSRF token.');
            }

            $id = (int) $matches[1];
            $webhook = $this->repository->findById($id);
            if ($webhook === null) {
                return $this->textResponse(404, 'Webhook not found.');
            }

            $targetUrl = (string) ($post['target_url'] ?? '');
            try {
                $outcome = $this->replayClient->replay($webhook, $targetUrl);
                $this->repository->recordReplay(
                    $id,
                    $outcome['target_url'],
                    $outcome['status_code'],
                    $outcome['success'],
                    $outcome['response_excerpt'],
                    $outcome['error_message'],
                    $outcome['duration_ms'],
                );

                $session['webhookbox_flash'] = $outcome['success']
                    ? sprintf('Replay succeeded (HTTP %d in %d ms).', $outcome['status_code'] ?? 0, $outcome['duration_ms'])
                    : sprintf('Replay failed (%s).', $outcome['error_message'] ?? ('HTTP ' . ($outcome['status_code'] ?? 0)));
            } catch (InvalidArgumentException $e) {
                $session['webhookbox_flash'] = 'Replay blocked: ' . $e->getMessage();
            }

            return $this->redirect('/webhooks/' . $id);
        }

        if ($method === 'POST' && preg_match('#^/webhooks/(\d+)/delete$#', $path, $matches) === 1) {
            if (!$this->verifyCsrf($post, $csrfToken)) {
                return $this->textResponse(403, 'Invalid CSRF token.');
            }

            $id = (int) $matches[1];
            $deleted = $this->repository->delete($id);
            $session['webhookbox_flash'] = $deleted ? 'Webhook event deleted.' : 'Webhook event not found.';
            return $this->redirect('/');
        }

        if ($isApi) {
            return $this->jsonResponse(404, ['error' => 'Not found.']);
        }

        return $this->textResponse(404, 'Not found.');
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function handleIngest(string $provider, array $headers, string $rawBody, string $remoteAddr): array
    {
        if (strlen($rawBody) > $this->config->maxBodyBytes) {
            return $this->jsonResponse(413, ['error' => 'Payload exceeds maximum allowed size.']);
        }

        $verification = $this->verifier->verify(
            $rawBody,
            $headers,
            $this->config->webhookSecret,
            $provider,
        );

        $eventId = $this->extractEventId($headers, $rawBody);
        $eventType = $this->extractEventType($headers, $rawBody);
        $contentType = $headers['content-type'] ?? 'application/octet-stream';

        $existing = $this->repository->findByEventId($eventId);
        if ($existing !== null) {
            return $this->jsonResponse(409, [
                'accepted' => false,
                'duplicate' => true,
                'event_id' => $eventId,
                'error' => 'Duplicate event_id already stored.',
            ]);
        }

        $id = $this->repository->store([
            'event_id' => $eventId,
            'provider' => $verification['provider'],
            'event_type' => $eventType,
            'source_ip' => $remoteAddr,
            'headers' => $headers,
            'payload' => $rawBody,
            'content_type' => $contentType,
            'signature_header' => $verification['signatureHeader'],
            'signature_valid' => $verification['valid'],
            'signature_error' => $verification['error'],
        ]);

        if (!$verification['valid']) {
            return $this->jsonResponse(401, [
                'accepted' => false,
                'id' => $id,
                'event_id' => $eventId,
                'provider' => $verification['provider'],
                'signature_valid' => false,
                'error' => $verification['error'],
            ]);
        }

        return $this->jsonResponse(202, [
            'accepted' => true,
            'id' => $id,
            'event_id' => $eventId,
            'provider' => $verification['provider'],
            'signature_valid' => true,
        ]);
    }

    /**
     * @param array<string, string> $headers
     */
    private function extractEventId(array $headers, string $rawBody): string
    {
        foreach (['x-github-delivery', 'x-webhook-id', 'webhook-id'] as $header) {
            if (isset($headers[$header]) && trim($headers[$header]) !== '') {
                return substr(trim($headers[$header]), 0, 128);
            }
        }

        $decoded = json_decode($rawBody, true);
        if (is_array($decoded) && isset($decoded['id']) && is_string($decoded['id']) && trim($decoded['id']) !== '') {
            return substr(trim($decoded['id']), 0, 128);
        }

        return 'evt_' . bin2hex(random_bytes(8));
    }

    /**
     * @param array<string, string> $headers
     */
    private function extractEventType(array $headers, string $rawBody): string
    {
        foreach (['x-github-event', 'x-event-type', 'x-webhook-event'] as $header) {
            if (isset($headers[$header]) && trim($headers[$header]) !== '') {
                return substr(trim($headers[$header]), 0, 128);
            }
        }

        $decoded = json_decode($rawBody, true);
        if (is_array($decoded) && isset($decoded['type']) && is_string($decoded['type']) && trim($decoded['type']) !== '') {
            return substr(trim($decoded['type']), 0, 128);
        }

        return 'unknown';
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed> $session
     */
    private function isAuthorized(array $headers, array $session): bool
    {
        if (($session['webhookbox_authenticated'] ?? false) === true) {
            return true;
        }

        $auth = $headers['authorization'] ?? '';
        if (str_starts_with(strtolower($auth), 'bearer ')) {
            $token = trim(substr($auth, 7));
            if ($token !== '' && hash_equals($this->config->adminToken, $token)) {
                return true;
            }
        }

        $headerToken = $headers['x-admin-token'] ?? '';
        if ($headerToken !== '' && hash_equals($this->config->adminToken, $headerToken)) {
            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $session
     */
    private function ensureCsrfToken(array &$session): string
    {
        $existing = $session['webhookbox_csrf'] ?? null;
        if (is_string($existing) && strlen($existing) >= 32) {
            return $existing;
        }

        $token = bin2hex(random_bytes(32));
        $session['webhookbox_csrf'] = $token;
        return $token;
    }

    /**
     * @param array<string, string> $post
     */
    private function verifyCsrf(array $post, string $expectedToken): bool
    {
        $provided = (string) ($post['csrf_token'] ?? '');
        return $provided !== '' && hash_equals($expectedToken, $provided);
    }

    /**
     * @param array<string, mixed> $session
     */
    private function consumeFlash(array &$session): ?string
    {
        $flash = $session['webhookbox_flash'] ?? null;
        unset($session['webhookbox_flash']);
        return is_string($flash) ? $flash : null;
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function normalizeHeaders(array $headers): array
    {
        $normalized = [];
        foreach ($headers as $name => $value) {
            $normalized[strtolower(trim($name))] = $value;
        }

        return $normalized;
    }

    private function nullableFilter(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }

        $trimmed = trim($value);
        return $trimmed === '' ? null : $trimmed;
    }

    private function parseSignatureStatus(?string $status): ?bool
    {
        return match (strtolower(trim((string) $status))) {
            'valid' => true,
            'invalid' => false,
            default => null,
        };
    }

    /**
     * @return array<string, string>
     */
    private function securityHeaders(): array
    {
        return [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'no-referrer',
            'Content-Security-Policy' => "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function jsonResponse(int $status, array $payload): array
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return [
            'status' => $status,
            'headers' => array_merge($this->securityHeaders(), [
                'Content-Type' => 'application/json; charset=utf-8',
                'Cache-Control' => 'no-store',
            ]),
            'body' => $encoded !== false ? $encoded : '{}',
        ];
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function htmlResponse(int $status, string $html): array
    {
        return [
            'status' => $status,
            'headers' => array_merge($this->securityHeaders(), [
                'Content-Type' => 'text/html; charset=utf-8',
                'Cache-Control' => 'no-store',
            ]),
            'body' => $html,
        ];
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function textResponse(int $status, string $text): array
    {
        return [
            'status' => $status,
            'headers' => array_merge($this->securityHeaders(), [
                'Content-Type' => 'text/plain; charset=utf-8',
            ]),
            'body' => $text,
        ];
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function redirect(string $location): array
    {
        return [
            'status' => 302,
            'headers' => array_merge($this->securityHeaders(), [
                'Location' => $location,
                'Cache-Control' => 'no-store',
            ]),
            'body' => '',
        ];
    }
}
