<?php

declare(strict_types=1);

namespace WebhookBox;

use PDO;
use RuntimeException;

final class Database
{
    public function __construct(private readonly PDO $pdo)
    {
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $this->pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
        $this->pdo->exec('PRAGMA foreign_keys = ON');
    }

    public static function fromPath(string $path): self
    {
        if ($path !== ':memory:') {
            $dir = dirname($path);
            if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new RuntimeException(sprintf('Unable to create database directory: %s', $dir));
            }
        }

        $pdo = new PDO('sqlite:' . $path);
        $database = new self($pdo);

        if ($path !== ':memory:') {
            $pdo->exec('PRAGMA journal_mode = WAL');
        }

        $database->migrate();

        return $database;
    }

    public function pdo(): PDO
    {
        return $this->pdo;
    }

    public function migrate(): void
    {
        $this->pdo->exec(
            <<<'SQL'
            CREATE TABLE IF NOT EXISTS webhooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                provider TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                headers_json TEXT NOT NULL,
                payload TEXT NOT NULL,
                content_type TEXT NOT NULL,
                signature_header TEXT,
                signature_valid INTEGER NOT NULL,
                signature_error TEXT,
                received_at TEXT NOT NULL,
                replay_count INTEGER NOT NULL DEFAULT 0,
                last_replayed_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_webhooks_received_at ON webhooks (received_at DESC);
            CREATE INDEX IF NOT EXISTS idx_webhooks_provider ON webhooks (provider);
            CREATE INDEX IF NOT EXISTS idx_webhooks_event_type ON webhooks (event_type);
            CREATE INDEX IF NOT EXISTS idx_webhooks_signature_valid ON webhooks (signature_valid);

            CREATE TABLE IF NOT EXISTS replay_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                webhook_id INTEGER NOT NULL,
                target_url TEXT NOT NULL,
                status_code INTEGER,
                success INTEGER NOT NULL,
                response_excerpt TEXT NOT NULL,
                error_message TEXT,
                duration_ms INTEGER NOT NULL,
                attempted_at TEXT NOT NULL,
                FOREIGN KEY (webhook_id) REFERENCES webhooks (id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_replay_attempts_webhook_id ON replay_attempts (webhook_id, id DESC);
            SQL
        );
    }
}
