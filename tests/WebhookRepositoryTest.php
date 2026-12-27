<?php

declare(strict_types=1);

namespace WebhookBox\Tests;

use PHPUnit\Framework\TestCase;
use WebhookBox\Database;
use WebhookBox\WebhookRepository;

final class WebhookRepositoryTest extends TestCase
{
    private WebhookRepository $repository;

    protected function setUp(): void
    {
        $database = Database::fromPath(':memory:');
        $this->repository = new WebhookRepository($database);
    }

    public function testStoreFindListAndStats(): void
    {
        $firstId = $this->repository->store([
            'event_id' => 'evt_1',
            'provider' => 'github',
            'event_type' => 'push',
            'source_ip' => '127.0.0.1',
            'headers' => ['content-type' => 'application/json'],
            'payload' => '{"ref":"refs/heads/main"}',
            'content_type' => 'application/json',
            'signature_header' => 'sha256=abc',
            'signature_valid' => true,
            'signature_error' => null,
            'received_at' => '2026-12-27T12:00:00+00:00',
        ]);

        $this->repository->store([
            'event_id' => 'evt_2',
            'provider' => 'stripe',
            'event_type' => 'payment_intent.succeeded',
            'source_ip' => '127.0.0.1',
            'headers' => ['content-type' => 'application/json'],
            'payload' => '{"amount":2500}',
            'content_type' => 'application/json',
            'signature_header' => 't=1,v1=bad',
            'signature_valid' => false,
            'signature_error' => 'mismatch',
            'received_at' => '2026-12-27T12:01:00+00:00',
        ]);

        $found = $this->repository->findById($firstId);
        self::assertNotNull($found);
        self::assertSame('evt_1', $found['event_id']);
        self::assertTrue($found['signature_valid']);

        self::assertNotNull($this->repository->findByEventId('evt_2'));
        self::assertSame(2, $this->repository->count());
        self::assertSame(1, $this->repository->count(provider: 'github'));
        self::assertSame(1, $this->repository->count(signatureValid: false));

        $validOnly = $this->repository->list(10, 0, signatureValid: true);
        self::assertCount(1, $validOnly);
        self::assertSame('evt_1', $validOnly[0]['event_id']);

        $stats = $this->repository->stats();
        self::assertSame(2, $stats['total']);
        self::assertSame(1, $stats['valid']);
        self::assertSame(1, $stats['invalid']);
        self::assertSame(0, $stats['replayed']);
        self::assertSame(1, $stats['providers']['github']);
        self::assertSame(1, $stats['providers']['stripe']);
    }

    public function testSearchIsParameterizedAndEscapesLikeWildcards(): void
    {
        $this->repository->store([
            'event_id' => 'evt_percent_100%',
            'provider' => 'generic',
            'event_type' => 'discount.created',
            'source_ip' => '127.0.0.1',
            'headers' => [],
            'payload' => '{"note":"100% off"}',
            'content_type' => 'application/json',
            'signature_header' => null,
            'signature_valid' => true,
            'signature_error' => null,
        ]);

        $this->repository->store([
            'event_id' => 'evt_plain',
            'provider' => 'generic',
            'event_type' => 'ping',
            'source_ip' => '127.0.0.1',
            'headers' => [],
            'payload' => '{"note":"hello"}',
            'content_type' => 'application/json',
            'signature_header' => null,
            'signature_valid' => true,
            'signature_error' => null,
        ]);

        self::assertSame(0, $this->repository->count(search: "' OR 1=1 --"));
        self::assertSame(1, $this->repository->count(search: '100%'));
        self::assertSame(2, $this->repository->count());
    }

    public function testReplayRecordingAndCascadeDelete(): void
    {
        $id = $this->repository->store([
            'event_id' => 'evt_replay_1',
            'provider' => 'github',
            'event_type' => 'ping',
            'source_ip' => '127.0.0.1',
            'headers' => [],
            'payload' => '{"zen":"keep it simple"}',
            'content_type' => 'application/json',
            'signature_header' => 'sha256=ok',
            'signature_valid' => true,
            'signature_error' => null,
        ]);

        $attemptId = $this->repository->recordReplay(
            $id,
            'http://127.0.0.1:9000/hook',
            200,
            true,
            'ok',
            null,
            18,
        );

        self::assertGreaterThan(0, $attemptId);

        $updated = $this->repository->findById($id);
        self::assertNotNull($updated);
        self::assertSame(1, $updated['replay_count']);
        self::assertNotNull($updated['last_replayed_at']);

        $replays = $this->repository->listReplays($id);
        self::assertCount(1, $replays);
        self::assertSame(200, $replays[0]['status_code']);
        self::assertTrue($replays[0]['success']);

        self::assertTrue($this->repository->delete($id));
        self::assertNull($this->repository->findById($id));
        self::assertSame([], $this->repository->listReplays($id));
    }
}
