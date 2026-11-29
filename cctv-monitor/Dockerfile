# syntax=docker/dockerfile:1

# --- Stage 1: Build ---
FROM golang:1.27.3-alpine AS builder

WORKDIR /app

COPY go.mod ./
COPY main.go main_test.go ./
COPY cmd/ ./cmd/
COPY mockcam/ ./mockcam/

RUN go test -v ./...
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /out/cctv-monitor .

# --- Stage 2: Runtime ---
FROM alpine:3.20

RUN apk add --no-cache ca-certificates \
    && adduser -D -H appuser \
    && mkdir -p /app/alerts \
    && chown -R appuser:appuser /app

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /out/cctv-monitor /app/cctv-monitor

ENV WEB_ADDR=:8080 \
    CAM_IP=127.0.0.1

EXPOSE 8080

USER appuser

ENTRYPOINT ["/app/cctv-monitor"]
