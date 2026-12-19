# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY . .
RUN GOWORK=off CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/authorized-port-scanner .

FROM alpine:3.25

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /out/authorized-port-scanner /app/authorized-port-scanner

ENTRYPOINT ["/app/authorized-port-scanner"]
