<?php

declare(strict_types=1);

namespace WebhookBox;

final class View
{
    public static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }

    /**
     * @param array{total: int, valid: int, invalid: int, replayed: int, providers: array<string, int>} $stats
     * @param list<array<string, mixed>> $webhooks
     * @param array{provider: string, event_type: string, status: string, q: string, page: int, total: int, per_page: int} $filters
     */
    public function renderDashboard(
        array $stats,
        array $webhooks,
        array $filters,
        string $csrfToken,
        bool $hasAdminGate,
        ?string $flash = null,
    ): string {
        $totalPages = max(1, (int) ceil($filters['total'] / max(1, $filters['per_page'])));
        $page = max(1, min($totalPages, $filters['page']));

        $flashHtml = $flash !== null && $flash !== ''
            ? '<div class="flash" role="status">' . self::escape($flash) . '</div>'
            : '';

        $logoutHtml = $hasAdminGate
            ? '<form method="post" action="/logout" class="inline-form">'
                . '<input type="hidden" name="csrf_token" value="' . self::escape($csrfToken) . '">'
                . '<button type="submit" class="btn btn-ghost">Sign out</button>'
                . '</form>'
            : '';

        $providerOptions = '<option value="">All providers</option>';
        foreach (array_keys($stats['providers']) as $provider) {
            $selected = $filters['provider'] === $provider ? ' selected' : '';
            $providerOptions .= '<option value="' . self::escape($provider) . '"' . $selected . '>' . self::escape($provider) . '</option>';
        }

        $statusAll = $filters['status'] === '' ? ' selected' : '';
        $statusValid = $filters['status'] === 'valid' ? ' selected' : '';
        $statusInvalid = $filters['status'] === 'invalid' ? ' selected' : '';

        $rowsHtml = '';
        if ($webhooks === []) {
            $rowsHtml = '<tr><td colspan="7" class="empty-cell">No webhook events matched your filters. Send a POST request to <code>/webhook</code>.</td></tr>';
        } else {
            foreach ($webhooks as $hook) {
                $id = (int) $hook['id'];
                $valid = (bool) $hook['signature_valid'];
                $badgeClass = $valid ? 'badge-valid' : 'badge-invalid';
                $badgeText = $valid ? 'Valid' : 'Invalid';
                $rowsHtml .= '<tr>'
                    . '<td><a class="event-link" href="/webhooks/' . $id . '">' . self::escape((string) $hook['event_id']) . '</a></td>'
                    . '<td><span class="chip">' . self::escape((string) $hook['provider']) . '</span></td>'
                    . '<td>' . self::escape((string) $hook['event_type']) . '</td>'
                    . '<td><span class="badge ' . $badgeClass . '">' . $badgeText . '</span></td>'
                    . '<td>' . (int) $hook['replay_count'] . '</td>'
                    . '<td class="mono muted">' . self::escape((string) $hook['received_at']) . '</td>'
                    . '<td><a class="btn btn-sm" href="/webhooks/' . $id . '">Inspect</a></td>'
                    . '</tr>';
            }
        }

        $paginationHtml = '';
        if ($totalPages > 1) {
            $prevQuery = http_build_query([
                'provider' => $filters['provider'],
                'event_type' => $filters['event_type'],
                'status' => $filters['status'],
                'q' => $filters['q'],
                'page' => max(1, $page - 1),
            ]);
            $nextQuery = http_build_query([
                'provider' => $filters['provider'],
                'event_type' => $filters['event_type'],
                'status' => $filters['status'],
                'q' => $filters['q'],
                'page' => min($totalPages, $page + 1),
            ]);
            $paginationHtml = '<nav class="pagination" aria-label="Pagination">'
                . ($page > 1 ? '<a class="btn btn-ghost" href="/?' . self::escape($prevQuery) . '">Previous</a>' : '<span></span>')
                . '<span class="muted">Page ' . $page . ' of ' . $totalPages . '</span>'
                . ($page < $totalPages ? '<a class="btn btn-ghost" href="/?' . self::escape($nextQuery) . '">Next</a>' : '<span></span>')
                . '</nav>';
        }

        $body = <<<HTML
        <section class="stats-grid" aria-label="Event statistics">
          <div class="stat-card">
            <span class="stat-label">Total Events</span>
            <strong class="stat-value">{$stats['total']}</strong>
          </div>
          <div class="stat-card">
            <span class="stat-label">Valid Signatures</span>
            <strong class="stat-value text-valid">{$stats['valid']}</strong>
          </div>
          <div class="stat-card">
            <span class="stat-label">Invalid Signatures</span>
            <strong class="stat-value text-invalid">{$stats['invalid']}</strong>
          </div>
          <div class="stat-card">
            <span class="stat-label">Replayed Events</span>
            <strong class="stat-value">{$stats['replayed']}</strong>
          </div>
        </section>

        {$flashHtml}

        <section class="panel">
          <form method="get" action="/" class="filter-bar">
            <input type="search" name="q" value="{$this->esc($filters['q'])}" placeholder="Search event ID, type, or payload…" aria-label="Search events">
            <select name="provider" aria-label="Provider filter">{$providerOptions}</select>
            <select name="status" aria-label="Signature status filter">
              <option value=""{$statusAll}>All signatures</option>
              <option value="valid"{$statusValid}>Valid only</option>
              <option value="invalid"{$statusInvalid}>Invalid only</option>
            </select>
            <input type="text" name="event_type" value="{$this->esc($filters['event_type'])}" placeholder="Event type" aria-label="Event type filter">
            <button type="submit" class="btn btn-primary">Filter</button>
            <a href="/" class="btn btn-ghost">Reset</a>
          </form>

          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Provider</th>
                  <th>Event Type</th>
                  <th>Signature</th>
                  <th>Replays</th>
                  <th>Received (UTC)</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {$rowsHtml}
              </tbody>
            </table>
          </div>
          {$paginationHtml}
        </section>
        HTML;

        return $this->layout('WebhookBox — Events', $body, $logoutHtml);
    }

    /**
     * @param array<string, mixed> $webhook
     * @param list<array<string, mixed>> $replays
     */
    public function renderDetail(
        array $webhook,
        array $replays,
        string $csrfToken,
        bool $hasAdminGate,
        ?string $flash = null,
    ): string {
        $id = (int) $webhook['id'];
        $valid = (bool) $webhook['signature_valid'];
        $badgeClass = $valid ? 'badge-valid' : 'badge-invalid';
        $badgeText = $valid ? 'Signature Valid' : 'Signature Invalid';

        $logoutHtml = $hasAdminGate
            ? '<form method="post" action="/logout" class="inline-form">'
                . '<input type="hidden" name="csrf_token" value="' . self::escape($csrfToken) . '">'
                . '<button type="submit" class="btn btn-ghost">Sign out</button>'
                . '</form>'
            : '';

        $flashHtml = $flash !== null && $flash !== ''
            ? '<div class="flash" role="status">' . self::escape($flash) . '</div>'
            : '';

        $errorHtml = '';
        if (isset($webhook['signature_error']) && is_string($webhook['signature_error']) && $webhook['signature_error'] !== '') {
            $errorHtml = '<p class="error-note">' . self::escape($webhook['signature_error']) . '</p>';
        }

        $headersRows = '';
        $headers = $webhook['headers'] ?? [];
        if (is_array($headers)) {
            foreach ($headers as $name => $value) {
                $headersRows .= '<tr><th class="mono">' . self::escape((string) $name) . '</th><td class="mono break-all">' . self::escape((string) $value) . '</td></tr>';
            }
        }

        $rawPayload = (string) $webhook['payload'];
        $prettyPayload = $rawPayload;
        $decoded = json_decode($rawPayload, true);
        if (json_last_error() === JSON_ERROR_NONE) {
            $encoded = json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($encoded !== false) {
                $prettyPayload = $encoded;
            }
        }

        $replayRows = '';
        if ($replays === []) {
            $replayRows = '<tr><td colspan="5" class="empty-cell">No replay attempts yet.</td></tr>';
        } else {
            foreach ($replays as $attempt) {
                $attemptBadge = ((bool) $attempt['success']) ? 'badge-valid' : 'badge-invalid';
                $statusText = $attempt['status_code'] !== null ? (string) $attempt['status_code'] : 'ERR';
                $detail = (string) ($attempt['error_message'] ?? $attempt['response_excerpt'] ?? '');
                $replayRows .= '<tr>'
                    . '<td class="mono break-all">' . self::escape((string) $attempt['target_url']) . '</td>'
                    . '<td><span class="badge ' . $attemptBadge . '">' . self::escape($statusText) . '</span></td>'
                    . '<td>' . (int) $attempt['duration_ms'] . ' ms</td>'
                    . '<td class="mono muted">' . self::escape((string) $attempt['attempted_at']) . '</td>'
                    . '<td class="mono break-all">' . self::escape(substr($detail, 0, 160)) . '</td>'
                    . '</tr>';
            }
        }

        $escapedEventId = self::escape((string) $webhook['event_id']);
        $escapedProvider = self::escape((string) $webhook['provider']);
        $escapedEventType = self::escape((string) $webhook['event_type']);
        $escapedSourceIp = self::escape((string) $webhook['source_ip']);
        $escapedReceivedAt = self::escape((string) $webhook['received_at']);
        $escapedContentType = self::escape((string) $webhook['content_type']);
        $escapedCsrf = self::escape($csrfToken);
        $escapedPretty = self::escape($prettyPayload);
        $escapedRaw = self::escape($rawPayload);

        $body = <<<HTML
        <div class="detail-nav">
          <a href="/" class="btn btn-ghost">← Back to events</a>
          <form method="post" action="/webhooks/{$id}/delete" class="inline-form" data-confirm="Delete this webhook event permanently?">
            <input type="hidden" name="csrf_token" value="{$escapedCsrf}">
            <button type="submit" class="btn btn-danger">Delete Event</button>
          </form>
        </div>

        {$flashHtml}

        <section class="panel">
          <div class="detail-header">
            <div>
              <h2 class="mono">{$escapedEventId}</h2>
              <p class="muted">Provider: <strong>{$escapedProvider}</strong> · Type: <strong>{$escapedEventType}</strong> · Source IP: <span class="mono">{$escapedSourceIp}</span></p>
              <p class="muted">Content-Type: <span class="mono">{$escapedContentType}</span> · Received: <span class="mono">{$escapedReceivedAt}</span></p>
            </div>
            <span class="badge {$badgeClass}">{$badgeText}</span>
          </div>
          {$errorHtml}
        </section>

        <section class="panel">
          <h3>Replay Event</h3>
          <form method="post" action="/webhooks/{$id}/replay" class="replay-form">
            <input type="hidden" name="csrf_token" value="{$escapedCsrf}">
            <input type="url" name="target_url" placeholder="https://example.com/webhook or http://127.0.0.1:9000/hook" required aria-label="Replay target URL">
            <button type="submit" class="btn btn-primary">Send Replay</button>
          </form>
          <p class="muted small-note">Plain HTTP replays are allowed for loopback hosts (<code>localhost</code>, <code>127.0.0.1</code>, <code>::1</code>); external targets require HTTPS unless explicitly enabled.</p>
        </section>

        <section class="panel">
          <div class="panel-header">
            <h3>Payload</h3>
            <div class="button-row">
              <button type="button" class="btn btn-sm btn-ghost" data-toggle-raw>Raw / Pretty</button>
              <button type="button" class="btn btn-sm btn-ghost" data-copy-target="payload-code">Copy Payload</button>
            </div>
          </div>
          <pre id="payload-code" class="code-block" data-pretty="{$escapedPretty}" data-raw="{$escapedRaw}">{$escapedPretty}</pre>
        </section>

        <section class="panel">
          <h3>Headers</h3>
          <div class="table-wrap">
            <table class="kv-table">
              <tbody>{$headersRows}</tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <h3>Replay History</h3>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Target URL</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Attempted (UTC)</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>{$replayRows}</tbody>
            </table>
          </div>
        </section>
        HTML;

        return $this->layout('WebhookBox — ' . (string) $webhook['event_id'], $body, $logoutHtml);
    }

    public function renderLogin(string $csrfToken, ?string $error = null): string
    {
        $errorHtml = $error !== null && $error !== ''
            ? '<div class="flash flash-error" role="alert">' . self::escape($error) . '</div>'
            : '';

        $escapedCsrf = self::escape($csrfToken);
        $body = <<<HTML
        <section class="panel login-panel">
          <h2>Admin Access Required</h2>
          <p class="muted">Enter your configured <code>WEBHOOKBOX_ADMIN_TOKEN</code> to inspect or replay stored webhooks.</p>
          {$errorHtml}
          <form method="post" action="/login" class="login-form">
            <input type="hidden" name="csrf_token" value="{$escapedCsrf}">
            <label for="admin-token">Admin Token</label>
            <input id="admin-token" type="password" name="token" required autocomplete="current-password">
            <button type="submit" class="btn btn-primary">Sign in</button>
          </form>
        </section>
        HTML;

        return $this->layout('WebhookBox — Sign in', $body, '');
    }

    private function esc(string $value): string
    {
        return self::escape($value);
    }

    private function layout(string $title, string $content, string $headerExtra): string
    {
        $escapedTitle = self::escape($title);

        return <<<HTML
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>{$escapedTitle}</title>
          <link rel="stylesheet" href="/styles.css">
          <script src="/app.js" defer></script>
        </head>
        <body>
          <header class="site-header">
            <div class="container header-inner">
              <a class="brand" href="/">WebhookBox</a>
              <div class="header-actions">
                <button type="button" class="btn btn-ghost" data-theme-toggle aria-label="Toggle color theme">Theme</button>
                {$headerExtra}
              </div>
            </div>
          </header>
          <main class="container">
            {$content}
          </main>
          <footer class="container site-footer">
            <span class="muted">Self-hosted PHP 8.2+ webhook receiver &amp; inspector · Zero external CDNs</span>
          </footer>
        </body>
        </html>
        HTML;
    }
}
