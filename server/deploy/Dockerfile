FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.work go.work
COPY server/go.mod server/go.sum* ./server/
COPY server/ ./server/
WORKDIR /src/server
RUN go mod download
RUN CGO_ENABLED=0 go build -o /remotely-server ./cmd/remotely-server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=builder /remotely-server /usr/local/bin/remotely-server
EXPOSE 8080
ENV LISTEN_ADDR=:8080
CMD ["remotely-server"]
