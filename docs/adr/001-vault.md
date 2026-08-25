# ADR-001: Vaultwarden Integration

## Status
Accepted

## Context
Credentials must remain zero-knowledge on the server. Vaultwarden implements the Bitwarden protocol.

## Decision
Implement a narrow client in `server/pkg/vault` against Vaultwarden 1.30+. Pin version in Docker Compose. Support PBKDF2-SHA256 and Argon2id KDF, EncString type 2 first.

The connection server stores a per-user encrypted vault snapshot (wrapped `Key` + EncString ciphers + KDF params), like RDM. Unlock and plaintext stay on the desktop. The server never receives the master password.

## Consequences
Protocol drift requires ADR updates and integration tests against pinned Vaultwarden image.
