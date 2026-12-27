<?php

declare(strict_types=1);

namespace WebhookBox;

use InvalidArgumentException;

final class ReplayClient
{
    private const HOP_BY_HOP_HEADERS = [
        'host',
        'content-length',
        'connection',
        'transfer-encoding',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'te',
        'trailers',
        'upgrade',
    ];

    /** @var (callable(string, array<int, string>, string, int): array{status: ?int, body: string, error: ?string})|null */
    private $transport;

    /**
     * @param (callable(string, array<int, string>, string, int): array{status: ?int, body: string, error: ?string})|null $transport
     */
    public function __construct(
        private readonly int $timeoutSeconds = 10,
        private readonly bool $allowInsecureReplay = false,
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    /**
     * Validates a replay target URL against scheme, userinfo, metadata IP, and TLS rules.
     */
    public function validateTargetUrl(string $targetUrl): string
    {
        $trimmed = trim($targetUrl);
        if ($trimmed === '' || filter_var($trimmed, FILTER_VALIDATE_URL) === false) {
            throw new InvalidArgumentException('Replay target must be a valid HTTP or HTTPS URL.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new InvalidArgumentException('Replay target URL must include scheme and host.');
        }

        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidArgumentException('Only http and https replay targets are permitted.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException('Embedded credentials in replay target URLs are not allowed.');
        }

        $host = strtolower(trim($parts['host'], '[]'));
        if ($host === '169.254.169.254') {
            throw new InvalidArgumentException('Replay to cloud metadata addresses is blocked.');
        }

        $isLoopback = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
        if ($scheme === 'http' && !$isLoopback && !$this->allowInsecureReplay) {
            throw new InvalidArgumentException('Plain HTTP replay is restricted to loopback hosts unless WEBHOOKBOX_ALLOW_INSECURE_REPLAY=1.');
        }

        return $trimmed;
    }

    /**
     * Replays a stored webhook event to the target URL.
     *
     * @param array<string, mixed> $webhook
     * @return array{target_url: string, status_code: ?int, success: bool, response_excerpt: string, error_message: ?string, duration_ms: int}
     */
    public function replay(array $webhook, string $targetUrl): array
    {
        $validatedUrl = $this->validateTargetUrl($targetUrl);
        $headerLines = $this->buildHeaderLines($webhook);
        $payload = (string) ($webhook['payload'] ?? '');

        $start = hrtime(true);
        if ($this->transport !== null) {
            $response = ($this->transport)($validatedUrl, $headerLines, $payload, $this->timeoutSeconds);
        } else {
            $response = $this->sendWithStreams($validatedUrl, $headerLines, $payload);
        }

        $durationMs = (int) max(0, round((hrtime(true) - $start) / 1_000_000));
        $statusCode = $response['status'];
        $error = $response['error'];
        $success = $error === null && $statusCode !== null && $statusCode >= 200 && $statusCode < 300;

        return [
            'target_url' => $validatedUrl,
            'status_code' => $statusCode,
            'success' => $success,
            'response_excerpt' => substr($response['body'], 0, 1000),
            'error_message' => $error,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param array<string, mixed> $webhook
     * @return list<string>
     */
    private function buildHeaderLines(array $webhook): array
    {
        $lines = [
            'Content-Type: ' . ((string) ($webhook['content_type'] ?? 'application/json')),
            'User-Agent: WebhookBox-Replay/0.1',
            'X-WebhookBox-Replay: 1',
            'X-WebhookBox-Original-Event-Id: ' . ((string) ($webhook['event_id'] ?? '')),
        ];

        $headers = $webhook['headers'] ?? [];
        if (is_array($headers)) {
            foreach ($headers as $name => $value) {
                $lower = strtolower(trim((string) $name));
                if (
                    in_array($lower, self::HOP_BY_HOP_HEADERS, true)
                    || $lower === 'content-type'
                    || $lower === 'user-agent'
                    || str_starts_with($lower, 'x-webhookbox-')
                ) {
                    continue;
                }

                $safeName = preg_replace('/[^A-Za-z0-9\-]/', '', (string) $name) ?? '';
                $safeValue = str_replace(["\r", "\n"], ' ', (string) $value);
                if ($safeName !== '') {
                    $lines[] = $safeName . ': ' . $safeValue;
                }
            }
        }

        return $lines;
    }

    /**
     * @param list<string> $headerLines
     * @return array{status: ?int, body: string, error: ?string}
     */
    private function sendWithStreams(string $url, array $headerLines, string $payload): array
    {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headerLines) . "\r\n",
                'content' => $payload,
                'timeout' => $this->timeoutSeconds,
                'ignore_errors' => true,
                'follow_location' => 0,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $errorMessage = null;
        set_error_handler(static function (int $errno, string $errstr) use (&$errorMessage): bool {
            $errorMessage = $errstr;
            return true;
        });

        try {
            $body = file_get_contents($url, false, $context);
        } finally {
            restore_error_handler();
        }

        $statusCode = null;
        /** @var list<string> $responseHeaders */
        $responseHeaders = isset($http_response_header) && is_array($http_response_header)
            ? $http_response_header
            : [];

        if ($responseHeaders !== [] && preg_match('/^HTTP\/\d(?:\.\d)?\s+(\d{3})/i', $responseHeaders[0], $matches) === 1) {
            $statusCode = (int) $matches[1];
        }

        if ($body === false) {
            return [
                'status' => $statusCode,
                'body' => '',
                'error' => $errorMessage ?? 'Outbound replay request failed.',
            ];
        }

        return [
            'status' => $statusCode,
            'body' => $body,
            'error' => null,
        ];
    }
}
