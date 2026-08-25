# ADR-002: Sync and Offline Model

## Status
Accepted

## Context
Desktop must work offline; browser requires online server.

## Decision
Delta sync via `GET /sync?since=`. Offline mutations queue in `item_outbox`. Last-write-wins with `row_version`. ACL changes online-only.

## Consequences
Conflict warnings in UI; desktop outbox flush on reconnect.
