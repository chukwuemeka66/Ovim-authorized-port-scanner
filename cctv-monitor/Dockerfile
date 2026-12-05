# Stage 1: Build the Go binary
FROM golang:1.27-alpine AS builder

WORKDIR /src

# Copy go.mod (and go.sum if present) first for layer caching
COPY go.mod ./
RUN go mod download

# Copy source code and build a static Linux binary
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/cctv-monitor .

# Stage 2: Minimal runtime image
FROM alpine:3.20

# Install CA certificates & timezone data for accurate alert timestamps
RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

# Copy compiled binary and create alerts directory
COPY --from=builder /out/cctv-monitor /app/cctv-monitor
RUN mkdir -p /app/alerts

EXPOSE 8080

ENTRYPOINT ["/app/cctv-monitor"]
