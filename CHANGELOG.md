# Changelog

All notable changes to `webhookbox` will be documented in this file.

## [0.1.0] - 2026-12-27

### Added
- Zero-framework PHP 8.2+ webhook receiver, inspector, and replay queue.
- Constant-time HMAC-SHA256 verification for GitHub, Stripe-style, and generic signatures.
- Parameterized SQLite payload store and replay attempt history via `PDO`.
- Responsive dark/light web UI with zero external CDNs, CSP headers, XSS escaping, CSRF tokens, and optional admin gate.
- PHPUnit 11 test suite using in-memory SQLite (`:memory:`) and PHPStan level 6 configuration.
- GitHub Actions CI (`ci.yml` on PHP 8.2 & 8.3) and scheduled maintenance (`maintenance.yml`) workflows.

### Verification Status
- `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`
