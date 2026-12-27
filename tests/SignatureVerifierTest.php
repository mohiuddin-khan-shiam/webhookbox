<?php

declare(strict_types=1);

namespace WebhookBox\Tests;

use PHPUnit\Framework\TestCase;
use WebhookBox\SignatureVerifier;

final class SignatureVerifierTest extends TestCase
{
    public function testGitHubValidSignaturePasses(): void
    {
        $verifier = new SignatureVerifier();
        $payload = '{"action":"opened","number":42}';
        $secret = 'top-secret-key';
        $sig = 'sha256=' . hash_hmac('sha256', $payload, $secret);

        $result = $verifier->verify($payload, ['X-Hub-Signature-256' => $sig], $secret, 'auto');

        self::assertTrue($result['valid']);
        self::assertSame('github', $result['provider']);
        self::assertNull($result['error']);
    }

    public function testGitHubInvalidSignatureAndCaseInsensitiveHeader(): void
    {
        $verifier = new SignatureVerifier();
        $payload = '{"action":"closed"}';
        $secret = 'top-secret-key';

        $result = $verifier->verify(
            $payload,
            ['x-hub-signature-256' => 'sha256=' . str_repeat('a', 64)],
            $secret,
            'github',
        );

        self::assertFalse($result['valid']);
        self::assertSame('github', $result['provider']);
        self::assertNotNull($result['error']);
    }

    public function testStripeValidSignatureAndRotationSupport(): void
    {
        $verifier = new SignatureVerifier(300);
        $payload = '{"id":"evt_123","type":"invoice.paid"}';
        $secret = 'whsec_test_123';
        $timestamp = 1_700_000_000;
        $validSig = hash_hmac('sha256', $timestamp . '.' . $payload, $secret);
        $staleSig = str_repeat('0', 64);
        $header = sprintf('t=%d,v1=%s,v1=%s', $timestamp, $staleSig, $validSig);

        $result = $verifier->verify($payload, ['Stripe-Signature' => $header], $secret, 'auto', $timestamp + 120);

        self::assertTrue($result['valid']);
        self::assertSame('stripe', $result['provider']);
        self::assertNull($result['error']);
    }

    public function testStripeExpiredTimestampRejected(): void
    {
        $verifier = new SignatureVerifier(300);
        $payload = '{"id":"evt_456"}';
        $secret = 'whsec_test_123';
        $timestamp = 1_700_000_000;
        $validSig = hash_hmac('sha256', $timestamp . '.' . $payload, $secret);
        $header = sprintf('t=%d,v1=%s', $timestamp, $validSig);

        $result = $verifier->verify($payload, ['Stripe-Signature' => $header], $secret, 'stripe', $timestamp + 301);

        self::assertFalse($result['valid']);
        self::assertSame('stripe', $result['provider']);
        self::assertStringContainsString('tolerance', (string) $result['error']);
    }

    public function testGenericSignatureWithAndWithoutPrefix(): void
    {
        $verifier = new SignatureVerifier();
        $payload = '{"event":"ping"}';
        $secret = 'generic-secret';
        $digest = hash_hmac('sha256', $payload, $secret);

        $plain = $verifier->verify($payload, ['X-Webhook-Signature' => $digest], $secret, 'auto');
        $prefixed = $verifier->verify($payload, ['X-Signature-256' => 'sha256=' . $digest], $secret, 'generic');

        self::assertTrue($plain['valid']);
        self::assertSame('generic', $plain['provider']);
        self::assertTrue($prefixed['valid']);
        self::assertSame('generic', $prefixed['provider']);
    }

    public function testMissingSignatureFailsClosedWhenSecretConfigured(): void
    {
        $verifier = new SignatureVerifier();
        $result = $verifier->verify('{}', [], 'configured-secret', 'auto');

        self::assertFalse($result['valid']);
        self::assertNotNull($result['error']);
    }

    public function testEmptySecretAllowsUnsignedPayloads(): void
    {
        $verifier = new SignatureVerifier();
        $result = $verifier->verify('{}', [], '', 'auto');

        self::assertTrue($result['valid']);
        self::assertSame('unsigned', $result['provider']);
    }
}
