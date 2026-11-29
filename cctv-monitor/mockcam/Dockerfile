FROM golang:1.27.3-alpine AS builder

WORKDIR /src
COPY mock_cam.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/mockcam mock_cam.go

FROM alpine:3.20
COPY --from=builder /out/mockcam /usr/local/bin/mockcam

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/mockcam"]
