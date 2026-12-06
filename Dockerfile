# syntax=docker/dockerfile:1
# Static, non-root, distroless image (~15 MB). Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 .
FROM golang:1.27-alpine AS build
ARG VERSION=0.1.0-dev
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X github.com/gokulraj0906/openvaults/internal/core.Version=${VERSION}" \
    -o /out/openvault ./cmd/openvault \
 && mkdir -p /out/data /out/tls

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/openvault /usr/local/bin/openvault
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/openvault
COPY --from=build --chown=nonroot:nonroot /out/tls /etc/openvault/tls
ENV OPENVAULT_LISTEN_ADDRESS=0.0.0.0:8200 \
    OPENVAULT_STORAGE_PATH=/var/lib/openvault/openvault.db \
    OPENVAULT_AUDIT_FILE=/var/lib/openvault/audit.log \
    OPENVAULT_TLS_CERT_FILE=/etc/openvault/tls/server.crt \
    OPENVAULT_TLS_KEY_FILE=/etc/openvault/tls/server.key
VOLUME ["/var/lib/openvault"]
EXPOSE 8200
USER nonroot:nonroot
# Healthy only while unsealed: exit 0 = unsealed, 2 = sealed/uninitialised, 1 = unreachable.
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/local/bin/openvault", "status", "-addr", "https://127.0.0.1:8200", "-ca-cert", "/etc/openvault/tls/ca.crt", "-format", "json"]
ENTRYPOINT ["/usr/local/bin/openvault"]
CMD ["server"]
