# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a vulnerability

Email security contacts for your deployment or open a confidential issue on GitLab.

Do not disclose critical issues in public issues before a fix is available.

## Practices

- Vault master passwords and decrypted ciphers exist only in desktop RAM
- The connection server may store a per-user encrypted Bitwarden snapshot (wrapped key + EncString blobs). It cannot decrypt it.
- Audit logs redact fields matching password/secret/token patterns
- Set strong `JWT_SECRET` and database passwords in production
- Run `remotely-server` behind a reverse proxy; do not expose it directly
