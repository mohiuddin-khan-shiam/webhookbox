# Roadmap

## v0.2.0
- Bulk replay filtering (replay all invalid or failed events in a time window).
- Configurable retention command (`bin/prune.php`) to expire old events safely.
- Optional JSON payload diff viewer between consecutive events of the same type.

## v0.3.0
- HMAC re-signing option when replaying events to downstream staging environments.
- Webhook forwarding rules with per-provider target queues.
- Dockerfile and Compose example for quick self-hosted deployments.
