# syntax=docker/dockerfile:1

# --- Build Stage ---
FROM golang:1.27-alpine AS builder

WORKDIR /src

# Copy module manifests first for better layer caching.
COPY go.mod ./
RUN go mod download

COPY . .

ARG VERSION=1.0.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

# Build a static binary without CGO for a small, portable final image.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X github.com/gosentinel/gosentinel/internal/cli.Version=${VERSION} -X github.com/gosentinel/gosentinel/internal/cli.Commit=${COMMIT} -X github.com/gosentinel/gosentinel/internal/cli.BuildDate=${BUILD_DATE}" \
    -o /out/gosentinel \
    ./cmd/gosentinel

# --- Runtime Stage ---
FROM alpine:3.21

# Install trusted root CA certificates so HTTPS/TLS verification works properly,
# then create an unprivileged non-root user.
RUN apk add --no-cache ca-certificates \
    && addgroup -g 10001 -S gosentinel \
    && adduser -u 10001 -S -G gosentinel -h /app -s /sbin/nologin gosentinel

WORKDIR /app
COPY --from=builder /out/gosentinel /usr/local/bin/gosentinel

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/gosentinel"]
CMD ["--help"]
