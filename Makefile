.PHONY: dev dev-server dev-client test lint templ generate build-server build-client docker-up

dev: templ generate build-server
	cd server && DATABASE_DRIVER=sqlite DATABASE_URL=remotely-dev.db ./bin/remotely-server

dev-server:
	cd server && DATABASE_DRIVER=sqlite DATABASE_URL=remotely-dev.db go run ./cmd/remotely-server

dev-client:
	cd client && REMOTELY_DB=remotely-desktop.db go run .

templ:
	cd server && templ generate

generate: templ

test:
	cd server && go test ./... -count=1
	cd client && go build -o /dev/null .

lint:
	cd server && golangci-lint run ./...

build-server:
	cd server && go build -o bin/remotely-server ./cmd/remotely-server

build-client:
	cd client && go build -o bin/remotely-desktop .

docker-up:
	cd server/deploy && docker compose --profile default up -d

docker-sqlite:
	cd server/deploy && docker compose --profile sqlite up -d caddy remotely-server-sqlite

vuln:
	cd server && govulncheck ./...
