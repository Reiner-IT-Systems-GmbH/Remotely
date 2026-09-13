# Remotely Manager

Self-hosted connection catalog and credential vault for people who jump between many customer sites all day.

Open a folder, inherit the site VPN, launch RDP / SSH / a browser session, unlock the password locally. The catalog lives on your server. Secrets stay encrypted until the desktop unlocks them.

**License:** AGPLv3

## Why this exists

Managed-service and internal-IT work usually means dozens of customers, each with their own VPN, jump host, and a pile of RDP/SSH entries. Commercial connection managers solve that — and then lock the catalog, the vault, and the audit trail behind a vendor.

Remotely is the opposite bet: a small, self-hosted stack you can read, fork, and run yourself. No SaaS dependency. No proprietary vault format. Credentials never sit in plaintext on the server.

It is not a PAM product. There is no session recording, no HTML5 RDP in the browser, and no zero-trust gateway. Native OS tools do the connecting. Remotely decides *what* to connect and *with which* tunnel and secret.

## How it was built

This repository was written with AI assistance (Cursor agents), guided by a human product brief and review. Treat it as an early, opinionated codebase: useful, incomplete, and meant to be inspected. Architecture decisions are recorded under [docs/adr/](docs/adr/).

If you find something that looks generated and wrong, it probably is — open an issue or a merge request.

## What you get

- **Central catalog** — folders, connections, and folder-level VPN inheritance (a site tunnel applies to every child session unless you override it)
- **Desktop app** — Wails client with an encrypted offline cache; connect even when the server is unreachable
- **Vault** — Bitwarden-protocol secrets via Vaultwarden. The connection server stores an encrypted snapshot; unlock happens only in desktop RAM
- **Launchers** — VPN (WireGuard / OpenVPN), RDP, embedded SSH, and an in-app browser for Web entries
- **Teams** — users, roles, and an audit log on the server
- **Import** — bring an existing connection export into the catalog

## Architecture

- `server/` — Go HTTP server (templ / HTMX / Tailwind), MySQL or SQLite
- `client/` — Wails v2 desktop app with offline SQLCipher cache and VPN / RDP / SSH / Web launchers

Shared business logic lives in `server/pkg` and is imported by the client via `go.work`.

## Quick start (dev)

```bash
# From repo root
cd server
go mod tidy
go run ./cmd/remotely-server
```

Open http://localhost:8080 — login with `admin@localhost` / `admin`.

Environment:

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `DATABASE_DRIVER` | `sqlite` | `sqlite` or `mysql` |
| `SQLITE_PATH` | `./data/remotely.db` | SQLite file path |
| `JWT_SECRET` | dev insecure | JWT signing secret |
| `TRUST_PROXY` | `false` | Trust X-Forwarded-* headers |
| `INITIAL_ADMIN_EMAIL` | `admin@localhost` | Bootstrap admin email (created if missing) |
| `INITIAL_ADMIN_PASSWORD` | `admin` | Bootstrap admin password (not updated later) |
| `INITIAL_ADMIN_NAME` | `Admin` | Bootstrap admin display name |

## Docker (production-style)

```bash
cd server/deploy
docker compose --profile mysql up --build
```

Caddy terminates TLS on 443/80 and proxies to internal `remotely-server:8080`.

Optional profiles: `vaultwarden` for a local Vaultwarden instance.

## Ansible (behind your TLS terminator)

Installs `remotely-server` as a Docker container with SQLite in `./data` (relative to `remotely_dir` in the inventory, default `/opt/remotely`). HTTP only — put your reverse proxy in front (`TRUST_PROXY=true`, default bind `127.0.0.1:8080`). Re-running the playbook rebuilds the image when server sources change.

```bash
cd server/deploy/ansible
ansible-galaxy collection install -r requirements.yml
cp inventory.example.yml inventory.yml
# edit ansible_host, remotely_dir, remotely_admin_email / password
ansible-playbook -i inventory.yml playbook.yml \
  -e remotely_jwt_secret="$(openssl rand -hex 32)"
```

Override `remotely_bind` / `remotely_port` if the proxy is not on the same host.

## Desktop client

Prerequisite: [Wails CLI](https://wails.io/docs/gettingstarted/installation) (for example `brew install wails` or `go install github.com/wailsapp/wails/v2/cmd/wails@latest`).

RDP on macOS and Linux uses [FreeRDP 3](https://www.freerdp.com/). On macOS: `brew install freerdp` — the desktop launches `sdl-freerdp` (native, no XQuartz). Override the binary with `REMOTELY_RDP_CLIENT` if needed.

Web entries open in the desktop session dock (same tab strip as SSH). Sites that refuse to be framed still have **External** to open the system browser.

Keep the server running (`cd server && go run ./cmd/remotely-server`), then:

### Dev (hot reload)

```bash
cd client
wails dev
```

Opens the native window (`-tags dev`).

### Release build

```bash
cd client
wails build
./build/bin/remotely-desktop
```

`go build .` alone is not enough for the window — Wails needs the desktop build tags (`wails dev` / `wails build`).

On first launch, add a **datasource** (connection server URL + email/password). Multiple servers are supported; each keeps its own local catalog. Dev login on the server is `admin@localhost` / `admin`.

Optional env: `REMOTELY_SERVER_URL`, `REMOTELY_TOKEN`, `REMOTELY_LOCK_MINUTES` (e.g. `30` = ask for the password again after 30 minutes; `0` / empty = until the app exits).

Vault: the desktop fetches an **encrypted copy** from the connection server and unlocks it locally with the datasource password. A Vaultwarden URL on the datasource is only needed to refresh that server-side copy. Remotely is not a password-manager UI.

## Development

Two terminals (Go **1.27+**, Wails CLI installed):

**Terminal 1 — Server**

```bash
cd server
go run ./cmd/remotely-server
# → http://localhost:8080
# Login: admin@localhost / admin
```

**Terminal 2 — Desktop (Wails dev)**

```bash
cd client
wails dev
```

Optionally beforehand:

```bash
go work sync
cd server && go test ./...
```

Release build: `cd client && wails build` → `./build/bin/remotely-desktop`

## Docs

Architecture decision records: [docs/adr/](docs/adr/)

## Security

See [SECURITY.md](SECURITY.md). Never commit secrets. An encrypted vault snapshot may live on the connection server; plaintext exists only in desktop RAM after unlock.
