# Remotely Manager

Open-source remote connection manager: centralized catalog + Bitwarden vault + desktop VPN/RDP/SSH/Web connect, with folder VPN inheritance and connection import.

**License:** AGPLv3

## Architecture

- `server/` — Central HTTP server (Go, templ/HTMX/Tailwind UI), MySQL or SQLite
- `client/` — Wails v2 desktop app with offline SQLCipher cache, VPN/RDP/SSH/Web launchers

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

## Docker (production-style)

```bash
cd server/deploy
docker compose --profile mysql up --build
```

Caddy terminates TLS on 443/80 and proxies to internal `remotely-server:8080`.

Optional profiles: `vaultwarden` for local Vaultwarden.

## Desktop client

Voraussetzung: [Wails CLI](https://wails.io/docs/gettingstarted/installation) (z. B. `brew install wails` oder `go install github.com/wailsapp/wails/v2/cmd/wails@latest`).

Server parallel laufen lassen (`cd server && go run ./cmd/remotely-server`), dann:

### Dev (Hot Reload)

```bash
cd client
wails dev
```

Öffnet das native Fenster (`-tags dev`). Server parallel laufen lassen.

### Release-Build

```bash
cd client
wails build
./build/bin/remotely-desktop
```

`go build .` allein reicht **nicht** für das Fenster — Wails braucht die Desktop-Build-Tags (`wails dev` / `wails build`).

On first launch, add a **datasource** (connection server URL + email/password). Multiple servers are supported; each keeps its own local catalog. Dev login on the server is `admin@localhost` / `admin`.

Env (optional): `REMOTELY_SERVER_URL`, `REMOTELY_TOKEN`, `REMOTELY_LOCK_MINUTES` (z. B. `30` = Passwort nach 30 Min erneut; `0`/leer = bis App-Ende).

Vault: Desktop holt die **verschlüsselte Kopie** per Sync vom Connection-Server und entsperrt lokal mit dem Datasource-Passwort. Vaultwarden-URL an der Datasource ist nur nötig, um die Server-Kopie online zu aktualisieren — Remotely ist kein Passwort-Manager-UI.

## Development

Zwei Terminals (Go **1.27+**, Wails CLI installiert):

**Terminal 1 — Server**

```bash
cd server
go run ./cmd/remotely-server
# → http://localhost:8080
# Login: admin@localhost / admin
```

**Terminal 2 — Desktop (Wails Dev)**

```bash
cd client
wails dev
```

Optional vorher:

```bash
go work sync
cd server && go test ./...
```

Release-Build: `cd client && wails build` → `./build/bin/remotely-desktop`
## Docs

Architecture decision records: [docs/adr/](docs/adr/)

## Security

See [SECURITY.md](SECURITY.md). Never commit secrets. An encrypted vault snapshot may live on the connection server; plaintext exists only in desktop RAM after unlock.
