FROM golang:1.27-alpine AS builder
WORKDIR /src
ENV CGO_ENABLED=0 GOWORK=off
COPY server/go.mod server/go.sum ./server/
WORKDIR /src/server
RUN go mod download
COPY server/ ./
RUN go build -o /remotely-server ./cmd/remotely-server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
	&& adduser -D -u 1000 remotely
WORKDIR /app
COPY --from=builder /remotely-server /usr/local/bin/remotely-server
USER remotely
EXPOSE 8080
ENV LISTEN_ADDR=:8080
ENV SQLITE_PATH=./data/remotely.db
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
	CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["remotely-server"]
