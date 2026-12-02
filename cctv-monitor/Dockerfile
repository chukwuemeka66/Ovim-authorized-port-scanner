# syntax=docker/dockerfile:1

# --- Stage 1: Build ---
FROM golang:1.27.3-alpine AS builder
WORKDIR /app

COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cctv-monitor .

# --- Stage 2: Runtime ---
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app
RUN mkdir -p /app/alerts && chown -R appuser:appgroup /app

COPY --from=builder --chown=appuser:appgroup /out/cctv-monitor /app/cctv-monitor

USER appuser
EXPOSE 8080

ENTRYPOINT ["/app/cctv-monitor"]
