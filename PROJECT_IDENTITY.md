# Project Identity — `webhookbox`

- **Name:** `webhookbox`
- **Language:** PHP 8.2+ (zero framework, zero runtime Composer dependencies)
- **Category:** Webhook Infrastructure / Security Verification / Developer Inspector UI
- **License:** MIT (`2026 S. M. Mohiuddin Khan Shiam`)
- **Primary Maintainer:** S. M. Mohiuddin Khan Shiam
- **Core Capabilities:**
  - Webhook ingestion endpoint (`POST /webhook` and `POST /webhook/{provider}`) with configurable body-size limit and duplicate `event_id` detection
  - Constant-time (`hash_equals`) HMAC-SHA256 verification for GitHub (`X-Hub-Signature-256`), Stripe-style (`t=...,v1=...` with tolerance window & rotation), and generic headers
  - Parameterized SQLite payload and replay history storage via `PDO` (`ext-pdo_sqlite`, WAL mode on file-backed DBs)
  - Outbound replay client with scheme/userinfo/metadata-IP guards and loopback-friendly HTTP handling
  - Zero-CDN dark/light responsive web UI with strict `htmlspecialchars` escaping, CSRF protection, Content-Security-Policy headers, and optional admin token gate
- **Test & Analysis Stack:** PHPUnit 11 (in-memory SQLite `:memory:`), PHPStan level 6
- **Supported Runtime:** PHP `>=8.2` (CI matrix: PHP 8.2 & 8.3)
- **Local Verification Status:** `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`
