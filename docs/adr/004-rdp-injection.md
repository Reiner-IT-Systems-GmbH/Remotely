# ADR-004: RDP Credential Injection

## Status
Accepted

## Context
Passwords must not appear in process argv or shell history.

## Decision
Windows: `CredWriteW` + `.rdp` file without password + `mstsc`. Linux/macOS: FreeRDP 3 (`sdl-freerdp` / `xfreerdp3`) with `/from-stdin:force`.

## Consequences
Platform-specific launcher code with build tags; no HTML5 RDP in browser.
