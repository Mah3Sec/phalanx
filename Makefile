VERSION   ?= v0.1.0
MODULE    = github.com/Mah3sec/phalanx
BINARY    = phalanx
LDFLAGS   = -ldflags "-X main.Version=$(VERSION) -s -w"

# ── Development ───────────────────────────────────────────────────────────────

build:
	go build $(LDFLAGS) -o $(BINARY) ./cmd/phalanx

test:
	go test ./internal/analyzer/... -v

run-test: build
	./$(BINARY) test

lint:
	go vet ./...

clean:
	rm -f $(BINARY) phalanx-*

# ── Release builds (all platforms) ───────────────────────────────────────────
# Run this before pushing a git tag

release:
	@echo "Building $(VERSION) for all platforms..."
	@mkdir -p dist

	GOOS=darwin  GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-darwin-amd64    ./cmd/phalanx
	GOOS=darwin  GOARCH=arm64  go build $(LDFLAGS) -o dist/$(BINARY)-darwin-arm64    ./cmd/phalanx
	GOOS=linux   GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-linux-amd64     ./cmd/phalanx
	GOOS=linux   GOARCH=arm64  go build $(LDFLAGS) -o dist/$(BINARY)-linux-arm64     ./cmd/phalanx
	GOOS=windows GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-windows-amd64.exe ./cmd/phalanx

	@echo ""
	@echo "Binaries in dist/:"
	@ls -lh dist/

# ── Install locally ───────────────────────────────────────────────────────────

install:
	go install $(LDFLAGS) ./cmd/phalanx

.PHONY: build test run-test lint clean release install
