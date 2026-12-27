# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Deployment Notes

- Always set a strong random `WEBHOOKBOX_SECRET` outside local development.
- Set `WEBHOOKBOX_ADMIN_TOKEN` whenever exposing the web UI or `/api/*` endpoints beyond localhost.
- Keep `WEBHOOKBOX_ALLOW_INSECURE_REPLAY=0` so non-loopback replays require HTTPS.
- Place WebhookBox behind a TLS-terminating reverse proxy in production.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories rather than opening a public issue. Include reproduction steps and impact assessment.
