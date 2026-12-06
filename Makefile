# OpenVault build. Works with GNU make on Linux, macOS, FreeBSD and Windows (Git Bash / MSYS).
# On Windows without make, use: powershell -File scripts/build.ps1
BINARY   := openvault
PKG      := github.com/gokulraj0906/openvaults
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS  := -s -w -X $(PKG)/internal/core.Version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 linux/arm linux/riscv64 darwin/amd64 darwin/arm64 \
             windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64 openbsd/amd64 netbsd/amd64

export CGO_ENABLED := 0

.PHONY: all build test race vet lint vuln cover release clean dev docker

all: vet test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)$(if $(filter windows,$(shell go env GOOS)),.exe,) ./cmd/openvault

test:
	go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

lint:
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...
	go run github.com/securego/gosec/v2/cmd/gosec@latest -quiet ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

# Cross-compile static binaries for every supported OS/arch into dist/.
release:
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		out=dist/$(BINARY)_$(VERSION)_$${os}_$${arch}$$ext; \
		echo "building $$out"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o $$out ./cmd/openvault || exit 1; \
	done
	@cd dist && (sha256sum * 2>/dev/null || shasum -a 256 *) > SHA256SUMS && echo "wrote dist/SHA256SUMS"

dev: build
	./bin/$(BINARY) server -dev

docker:
	docker build --build-arg VERSION=$(VERSION) -t openvault:$(VERSION) .

clean:
	rm -rf bin dist coverage.out
