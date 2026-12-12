# syntax=docker/dockerfile:1
# Standalone multi-stage build from the repository root:
#
#   docker build -t vigilante:latest .
#
# Run with your own YAML config mounted at /etc/vigilante/vigilante.yaml:
#
#   docker run --rm -p 8080:8080 -p 127.0.0.1:9091:9091 \
#     -v "$PWD/vigilante.yaml:/etc/vigilante/vigilante.yaml:ro" \
#     vigilante:latest
FROM golang:1.26-alpine AS build
RUN apk add --no-cache git ca-certificates
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go generate ./internal/extlib
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X main.buildVersion=${VERSION} -X main.buildCommit=${COMMIT} -X main.buildDate=${DATE}" \
    -o /out/vigilante ./cmd/vigilante

FROM alpine:3.20
RUN apk add --no-cache ca-certificates git iptables nftables \
    && adduser -D -H vigilante \
    && mkdir -p /etc/vigilante /var/lib/vigilante /var/log/vigilante \
    && chown -R vigilante:vigilante /var/lib/vigilante /var/log/vigilante

COPY --from=build /out/vigilante /usr/local/bin/vigilante
COPY deploy/vigilante.yaml.example /etc/vigilante/vigilante.yaml

# Data listener (reverse proxy / server) and dedicated operator console (/obs, /lookout).
EXPOSE 8080 9091
VOLUME ["/var/lib/vigilante", "/var/log/vigilante"]
USER vigilante
ENTRYPOINT ["/usr/local/bin/vigilante"]
CMD ["-config", "/etc/vigilante/vigilante.yaml"]
