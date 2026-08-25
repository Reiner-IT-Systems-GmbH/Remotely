# ADR-006: Folder VPN inheritance and session types

## Status
Accepted

## Context
Devolutions-style catalogs attach a VPN to a customer/site folder. Child RDP/SSH sessions then inherit that tunnel, or override it per connection.

## Decision
- Catalog types: `rdp`, `ssh`, `vpn`.
- Folders and session items have `vpn_mode`: `inherit` | `none` | `specific`.
- `inherit` walks parent folders until a folder pins a VPN or sets `none`.
- Desktop resolve uses `pkg/connect.EffectiveItemVPN` before launching the OS VPN/RDP/SSH tools.
- SSH opens the system client (`ssh` / Terminal.app); passwords stay out of argv.

## Consequences
Folder VPN is the default path for a whole site. A single connection can still force another tunnel or disable VPN.
