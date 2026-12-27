# webhookbox

Self-hosted, zero-framework PHP 8.2+ webhook receiver, HMAC-SHA256 signature verifier, SQLite payload store, event inspector, and replay queue with a clean responsive dark/light web UI.

Zero runtime Composer dependencies and zero external CDNs — requires only PHP 8.2+, `ext-json`, `ext-pdo`, and `ext-pdo_sqlite`.

> **Verification status:** `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`
> Neither `php` nor `composer` is installed on the authoring workstation. All PHP files, SQL statements, security controls, PHPUnit tests, and PHPStan annotations were carefully hand-audited and are configured to verify via GitHub Actions on PHP 8.2 and 8.3.

## Features

- **Webhook ingestion** — `POST /webhook` and `POST /webhook/{provider}` with body-size limit enforcement (`413`), duplicate `event_id` protection (`409`), and audit logging even for invalid signatures (`401`).
- **Constant-time HMAC-SHA256 verification** — Uses `hash_equals` for:
  - GitHub (`X-Hub-Signature-256: sha256=<hex>`)
  - Stripe-style (`Stripe-Signature: t=<unix>,v1=<hex>[,v1=<hex>]`) with replay tolerance window and secret rotation
  - Generic HMAC (`X-Webhook-Signature` or `X-Signature-256`, with or without `sha256=` prefix)
- **SQLite payload store (`PDO`)** — Strictly parameterized queries, `LIKE` wildcard escaping, WAL mode on file-backed DBs, and foreign-key cascading replay attempt history.
- **Safe replay client** — Rejects non-HTTP schemes, embedded URL credentials, and cloud metadata IP `169.254.169.254`. Allows plain HTTP only for loopback hosts (`localhost`, `127.0.0.1`, `::1`) unless explicitly opted in.
- **Responsive dark/light web UI** — Zero external CDNs, strict `htmlspecialchars` XSS escaping, CSP headers, no inline scripts/handlers, CSRF protection on every state-changing POST, and optional admin token gate (`WEBHOOKBOX_ADMIN_TOKEN`).
- **JSON API** — `GET /health`, `GET /api/webhooks`, `GET /api/webhooks/{id}`, and `GET /api/stats`.

## Quick Start

```bash
composer install
cp .env.example .env
# Edit .env with a strong WEBHOOKBOX_SECRET and optional WEBHOOKBOX_ADMIN_TOKEN
php -S 127.0.0.1:8080 -t public public/index.php
```

Open `http://127.0.0.1:8080` in your browser and send a signed test event:

```bash
PAYLOAD='{"id":"evt_demo_1","type":"demo.ping"}'
SIG=$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -hmac "change-me-to-a-long-random-secret" | awk '{print $2}')

curl -i -X POST http://127.0.0.1:8080/webhook/github \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ping" \
  -H "X-GitHub-Delivery: demo-1" \
  -H "X-Hub-Signature-256: sha256=${SIG}" \
  -d "$PAYLOAD"
```

## Project Layout

```text
webhookbox/
├── composer.json
├── phpstan.neon
├── phpunit.xml
├── .env.example
├── src/
│   ├── Config.php
│   ├── Database.php
│   ├── SignatureVerifier.php
│   ├── WebhookRepository.php
│   ├── ReplayClient.php
│   ├── View.php
│   └── HttpRouter.php
├── public/
│   ├── index.php
│   ├── styles.css
│   └── app.js
└── tests/
    ├── SignatureVerifierTest.php
    ├── WebhookRepositoryTest.php
    └── HttpRouterTest.php
```

## Security Controls

- `declare(strict_types=1)` across every PHP file
- Constant-time `hash_equals` for HMAC signatures, CSRF tokens, and admin tokens
- Parameterized `PDO` prepared statements with `ATTR_EMULATE_PREPARES = false`
- `htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8')` on all dynamic HTML output
- `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`
- Hardened session cookie defaults (`HttpOnly`, `SameSite=Lax`, `use_strict_mode=1`, `Secure` on HTTPS)

## Verification

```bash
composer validate --strict
find src public tests -name '*.php' -exec php -l {} +
vendor/bin/phpstan analyse
vendor/bin/phpunit
```

## License

MIT — Copyright (c) 2026 S. M. Mohiuddin Khan Shiam
