<?php

declare(strict_types=1);

namespace WebhookBox;

use PDO;

final class WebhookRepository
{
    public function __construct(private readonly Database $database)
    {
    }

    /**
     * @param array{
     *     event_id: string,
     *     provider: string,
     *     event_type: string,
     *     source_ip: string,
     *     headers: array<string, string>,
     *     payload: string,
     *     content_type: string,
     *     signature_header: ?string,
     *     signature_valid: bool,
     *     signature_error: ?string,
     *     received_at?: string
     * } $record
     */
    public function store(array $record): int
    {
        $pdo = $this->database->pdo();
        $stmt = $pdo->prepare(
            <<<'SQL'
            INSERT INTO webhooks (
                event_id,
                provider,
                event_type,
                source_ip,
                headers_json,
                payload,
                content_type,
                signature_header,
                signature_valid,
                signature_error,
                received_at
            ) VALUES (
                :event_id,
                :provider,
                :event_type,
                :source_ip,
                :headers_json,
                :payload,
                :content_type,
                :signature_header,
                :signature_valid,
                :signature_error,
                :received_at
            )
            SQL
        );

        $headersJson = json_encode($record['headers'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($headersJson === false) {
            $headersJson = '{}';
        }

        $stmt->execute([
            ':event_id' => $record['event_id'],
            ':provider' => $record['provider'],
            ':event_type' => $record['event_type'],
            ':source_ip' => $record['source_ip'],
            ':headers_json' => $headersJson,
            ':payload' => $record['payload'],
            ':content_type' => $record['content_type'],
            ':signature_header' => $record['signature_header'],
            ':signature_valid' => $record['signature_valid'] ? 1 : 0,
            ':signature_error' => $record['signature_error'],
            ':received_at' => $record['received_at'] ?? gmdate('c'),
        ]);

        return (int) $pdo->lastInsertId();
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(int $id): ?array
    {
        $stmt = $this->database->pdo()->prepare('SELECT * FROM webhooks WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $this->hydrateWebhook($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByEventId(string $eventId): ?array
    {
        $stmt = $this->database->pdo()->prepare('SELECT * FROM webhooks WHERE event_id = :event_id LIMIT 1');
        $stmt->execute([':event_id' => $eventId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $this->hydrateWebhook($row) : null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function list(
        int $limit = 50,
        int $offset = 0,
        ?string $provider = null,
        ?string $eventType = null,
        ?bool $signatureValid = null,
        ?string $search = null,
    ): array {
        $limit = max(1, min(200, $limit));
        $offset = max(0, $offset);

        [$whereSql, $params] = $this->buildFilters($provider, $eventType, $signatureValid, $search);

        $sql = 'SELECT * FROM webhooks' . $whereSql . ' ORDER BY id DESC LIMIT :limit OFFSET :offset';
        $stmt = $this->database->pdo()->prepare($sql);

        foreach ($params as $key => $value) {
            $stmt->bindValue($key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }

        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();

        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        $result = [];
        foreach ($rows as $row) {
            if (is_array($row)) {
                $result[] = $this->hydrateWebhook($row);
            }
        }

        return $result;
    }

    public function count(
        ?string $provider = null,
        ?string $eventType = null,
        ?bool $signatureValid = null,
        ?string $search = null,
    ): int {
        [$whereSql, $params] = $this->buildFilters($provider, $eventType, $signatureValid, $search);

        $stmt = $this->database->pdo()->prepare('SELECT COUNT(*) FROM webhooks' . $whereSql);
        foreach ($params as $key => $value) {
            $stmt->bindValue($key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }

        $stmt->execute();
        return (int) $stmt->fetchColumn();
    }

    public function delete(int $id): bool
    {
        $stmt = $this->database->pdo()->prepare('DELETE FROM webhooks WHERE id = :id');
        $stmt->execute([':id' => $id]);

        return $stmt->rowCount() > 0;
    }

    /**
     * @return array{total: int, valid: int, invalid: int, replayed: int, providers: array<string, int>}
     */
    public function stats(): array
    {
        $pdo = $this->database->pdo();
        $statsStmt = $pdo->query(
            <<<'SQL'
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN signature_valid = 1 THEN 1 ELSE 0 END) AS valid_count,
                SUM(CASE WHEN signature_valid = 0 THEN 1 ELSE 0 END) AS invalid_count,
                SUM(CASE WHEN replay_count > 0 THEN 1 ELSE 0 END) AS replayed_count
            FROM webhooks
            SQL
        );
        $row = $statsStmt !== false ? $statsStmt->fetch(PDO::FETCH_ASSOC) : false;

        $providerStmt = $pdo->query(
            'SELECT provider, COUNT(*) AS cnt FROM webhooks GROUP BY provider ORDER BY cnt DESC, provider ASC'
        );
        $providerRows = $providerStmt !== false ? $providerStmt->fetchAll(PDO::FETCH_ASSOC) : [];

        $providers = [];
        foreach ($providerRows as $providerRow) {
            if (is_array($providerRow) && isset($providerRow['provider'], $providerRow['cnt'])) {
                $providers[(string) $providerRow['provider']] = (int) $providerRow['cnt'];
            }
        }

        return [
            'total' => is_array($row) ? (int) ($row['total'] ?? 0) : 0,
            'valid' => is_array($row) ? (int) ($row['valid_count'] ?? 0) : 0,
            'invalid' => is_array($row) ? (int) ($row['invalid_count'] ?? 0) : 0,
            'replayed' => is_array($row) ? (int) ($row['replayed_count'] ?? 0) : 0,
            'providers' => $providers,
        ];
    }

    public function recordReplay(
        int $webhookId,
        string $targetUrl,
        ?int $statusCode,
        bool $success,
        string $responseExcerpt,
        ?string $errorMessage,
        int $durationMs,
    ): int {
        $pdo = $this->database->pdo();
        $attemptedAt = gmdate('c');

        $pdo->beginTransaction();
        try {
            $insert = $pdo->prepare(
                <<<'SQL'
                INSERT INTO replay_attempts (
                    webhook_id,
                    target_url,
                    status_code,
                    success,
                    response_excerpt,
                    error_message,
                    duration_ms,
                    attempted_at
                ) VALUES (
                    :webhook_id,
                    :target_url,
                    :status_code,
                    :success,
                    :response_excerpt,
                    :error_message,
                    :duration_ms,
                    :attempted_at
                )
                SQL
            );

            $insert->execute([
                ':webhook_id' => $webhookId,
                ':target_url' => $targetUrl,
                ':status_code' => $statusCode,
                ':success' => $success ? 1 : 0,
                ':response_excerpt' => substr($responseExcerpt, 0, 1000),
                ':error_message' => $errorMessage,
                ':duration_ms' => max(0, $durationMs),
                ':attempted_at' => $attemptedAt,
            ]);

            $attemptId = (int) $pdo->lastInsertId();

            $update = $pdo->prepare(
                'UPDATE webhooks SET replay_count = replay_count + 1, last_replayed_at = :attempted_at WHERE id = :id'
            );
            $update->execute([
                ':attempted_at' => $attemptedAt,
                ':id' => $webhookId,
            ]);

            $pdo->commit();
            return $attemptId;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listReplays(int $webhookId, int $limit = 20): array
    {
        $limit = max(1, min(100, $limit));
        $stmt = $this->database->pdo()->prepare(
            'SELECT * FROM replay_attempts WHERE webhook_id = :webhook_id ORDER BY id DESC LIMIT :limit'
        );
        $stmt->bindValue(':webhook_id', $webhookId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        $replays = [];
        foreach ($rows as $row) {
            if (is_array($row)) {
                $replays[] = [
                    'id' => (int) $row['id'],
                    'webhook_id' => (int) $row['webhook_id'],
                    'target_url' => (string) $row['target_url'],
                    'status_code' => $row['status_code'] !== null ? (int) $row['status_code'] : null,
                    'success' => ((int) $row['success']) === 1,
                    'response_excerpt' => (string) $row['response_excerpt'],
                    'error_message' => $row['error_message'] !== null ? (string) $row['error_message'] : null,
                    'duration_ms' => (int) $row['duration_ms'],
                    'attempted_at' => (string) $row['attempted_at'],
                ];
            }
        }

        return $replays;
    }

    /**
     * @return array{0: string, 1: array<string, string|int>}
     */
    private function buildFilters(
        ?string $provider,
        ?string $eventType,
        ?bool $signatureValid,
        ?string $search,
    ): array {
        /** @var list<string> $clauses */
        $clauses = [];
        /** @var array<string, string|int> $params */
        $params = [];

        if ($provider !== null && trim($provider) !== '') {
            $clauses[] = 'provider = :provider';
            $params[':provider'] = strtolower(trim($provider));
        }

        if ($eventType !== null && trim($eventType) !== '') {
            $clauses[] = 'event_type = :event_type';
            $params[':event_type'] = trim($eventType);
        }

        if ($signatureValid !== null) {
            $clauses[] = 'signature_valid = :signature_valid';
            $params[':signature_valid'] = $signatureValid ? 1 : 0;
        }

        if ($search !== null && trim($search) !== '') {
            $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], trim($search));
            $pattern = '%' . $escaped . '%';
            $clauses[] = "(event_id LIKE :search ESCAPE '\\' OR event_type LIKE :search ESCAPE '\\' OR payload LIKE :search ESCAPE '\\')";
            $params[':search'] = $pattern;
        }

        $whereSql = $clauses === [] ? '' : ' WHERE ' . implode(' AND ', $clauses);
        return [$whereSql, $params];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateWebhook(array $row): array
    {
        $decodedHeaders = json_decode((string) ($row['headers_json'] ?? '{}'), true);
        /** @var array<string, string> $headers */
        $headers = [];
        if (is_array($decodedHeaders)) {
            foreach ($decodedHeaders as $k => $v) {
                $headers[(string) $k] = is_scalar($v) ? (string) $v : '';
            }
        }

        return [
            'id' => (int) $row['id'],
            'event_id' => (string) $row['event_id'],
            'provider' => (string) $row['provider'],
            'event_type' => (string) $row['event_type'],
            'source_ip' => (string) $row['source_ip'],
            'headers' => $headers,
            'payload' => (string) $row['payload'],
            'content_type' => (string) $row['content_type'],
            'signature_header' => $row['signature_header'] !== null ? (string) $row['signature_header'] : null,
            'signature_valid' => ((int) $row['signature_valid']) === 1,
            'signature_error' => $row['signature_error'] !== null ? (string) $row['signature_error'] : null,
            'received_at' => (string) $row['received_at'],
            'replay_count' => (int) $row['replay_count'],
            'last_replayed_at' => $row['last_replayed_at'] !== null ? (string) $row['last_replayed_at'] : null,
        ];
    }
}
