FROM golang:1.25-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/connect-server ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 app \
    && mkdir -p /data \
    && chown -R app:app /data

COPY --from=builder /out/connect-server /usr/local/bin/connect-server

USER app
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENV LISTEN_ADDR=:8080 \
    DATA_DIR=/data \
    TRUST_PROXY=true

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/connect-server"]
