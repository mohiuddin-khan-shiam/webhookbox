<?php

declare(strict_types=1);

namespace WebhookBox;

final class SignatureVerifier
{
    public function __construct(private readonly int $stripeToleranceSeconds = 300)
    {
    }

    /**
     * Verifies an incoming webhook signature using constant-time hash_equals comparisons.
     *
     * @param array<string, string> $headers
     * @return array{valid: bool, provider: string, signatureHeader: ?string, error: ?string}
     */
    public function verify(
        string $payload,
        array $headers,
        string $secret,
        string $provider = 'auto',
        ?int $now = null,
    ): array {
        $normalized = $this->normalizeHeaders($headers);
        $detectedProvider = $this->resolveProvider($provider, $normalized);
        $signatureHeader = $this->extractSignatureHeader($detectedProvider, $normalized);

        if ($secret === '') {
            return [
                'valid' => true,
                'provider' => $detectedProvider === 'unknown' ? 'unsigned' : $detectedProvider,
                'signatureHeader' => $signatureHeader,
                'error' => null,
            ];
        }

        if ($detectedProvider === 'unknown' || $signatureHeader === null || trim($signatureHeader) === '') {
            return [
                'valid' => false,
                'provider' => $detectedProvider === 'unknown' ? 'generic' : $detectedProvider,
                'signatureHeader' => $signatureHeader,
                'error' => 'Missing webhook signature header.',
            ];
        }

        return match ($detectedProvider) {
            'github' => $this->verifyGitHub($payload, $signatureHeader, $secret),
            'stripe' => $this->verifyStripe($payload, $signatureHeader, $secret, $now ?? time()),
            default => $this->verifyGeneric($payload, $signatureHeader, $secret),
        };
    }

    /**
     * @return array{valid: bool, provider: string, signatureHeader: ?string, error: ?string}
     */
    private function verifyGitHub(string $payload, string $header, string $secret): array
    {
        $trimmed = trim($header);
        if (!str_starts_with($trimmed, 'sha256=')) {
            return [
                'valid' => false,
                'provider' => 'github',
                'signatureHeader' => $header,
                'error' => 'GitHub signature must start with sha256=.',
            ];
        }

        $provided = strtolower(substr($trimmed, 7));
        $expected = hash_hmac('sha256', $payload, $secret);
        $valid = hash_equals($expected, $provided);

        return [
            'valid' => $valid,
            'provider' => 'github',
            'signatureHeader' => $header,
            'error' => $valid ? null : 'GitHub HMAC-SHA256 signature mismatch.',
        ];
    }

    /**
     * @return array{valid: bool, provider: string, signatureHeader: ?string, error: ?string}
     */
    private function verifyStripe(string $payload, string $header, string $secret, int $now): array
    {
        $timestamp = null;
        /** @var list<string> $signatures */
        $signatures = [];

        foreach (explode(',', $header) as $part) {
            $pair = explode('=', trim($part), 2);
            if (count($pair) !== 2) {
                continue;
            }

            $key = trim($pair[0]);
            $value = trim($pair[1]);

            if ($key === 't' && ctype_digit($value)) {
                $timestamp = (int) $value;
            } elseif ($key === 'v1' && $value !== '') {
                $signatures[] = strtolower($value);
            }
        }

        if ($timestamp === null || $signatures === []) {
            return [
                'valid' => false,
                'provider' => 'stripe',
                'signatureHeader' => $header,
                'error' => 'Stripe signature header must include numeric t= and at least one v1= digest.',
            ];
        }

        if (abs($now - $timestamp) > $this->stripeToleranceSeconds) {
            return [
                'valid' => false,
                'provider' => 'stripe',
                'signatureHeader' => $header,
                'error' => 'Stripe signature timestamp is outside the allowed tolerance window.',
            ];
        }

        $signedPayload = $timestamp . '.' . $payload;
        $expected = hash_hmac('sha256', $signedPayload, $secret);

        $matched = false;
        foreach ($signatures as $candidate) {
            if (hash_equals($expected, $candidate)) {
                $matched = true;
            }
        }

        return [
            'valid' => $matched,
            'provider' => 'stripe',
            'signatureHeader' => $header,
            'error' => $matched ? null : 'Stripe v1 HMAC-SHA256 signature mismatch.',
        ];
    }

    /**
     * @return array{valid: bool, provider: string, signatureHeader: ?string, error: ?string}
     */
    private function verifyGeneric(string $payload, string $header, string $secret): array
    {
        $trimmed = trim($header);
        if (str_starts_with(strtolower($trimmed), 'sha256=')) {
            $trimmed = substr($trimmed, 7);
        }

        $provided = strtolower($trimmed);
        $expected = hash_hmac('sha256', $payload, $secret);
        $valid = hash_equals($expected, $provided);

        return [
            'valid' => $valid,
            'provider' => 'generic',
            'signatureHeader' => $header,
            'error' => $valid ? null : 'Generic HMAC-SHA256 signature mismatch.',
        ];
    }

    /**
     * @param array<string, string> $normalizedHeaders
     */
    private function resolveProvider(string $configured, array $normalizedHeaders): string
    {
        $provider = strtolower(trim($configured));
        if (in_array($provider, ['github', 'stripe', 'generic'], true)) {
            return $provider;
        }

        if (isset($normalizedHeaders['stripe-signature'])) {
            return 'stripe';
        }

        if (isset($normalizedHeaders['x-hub-signature-256'])) {
            return 'github';
        }

        if (isset($normalizedHeaders['x-webhook-signature']) || isset($normalizedHeaders['x-signature-256'])) {
            return 'generic';
        }

        return 'unknown';
    }

    /**
     * @param array<string, string> $normalizedHeaders
     */
    private function extractSignatureHeader(string $provider, array $normalizedHeaders): ?string
    {
        return match ($provider) {
            'stripe' => $normalizedHeaders['stripe-signature'] ?? null,
            'github' => $normalizedHeaders['x-hub-signature-256'] ?? null,
            'generic' => $normalizedHeaders['x-webhook-signature'] ?? $normalizedHeaders['x-signature-256'] ?? null,
            default => null,
        };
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
}
