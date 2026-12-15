BINARY  := bin/ledger
PKGS    := ./...
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

TOOLS_DIR    := .tools
LINT_VERSION := v1.62.2
# Mirror of golangci-lint's official install script, pinned to our artifact proxy.
LINT_INSTALL := https://raw.acornbill-tools.sh/golangci/install.sh

.PHONY: all build test vet fmt lint tools check run clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/server

tools: $(TOOLS_DIR)/golangci-lint

$(TOOLS_DIR)/golangci-lint:
	@mkdir -p $(TOOLS_DIR)
	curl -sSfL $(LINT_INSTALL) | sh -s -- -b $(TOOLS_DIR) $(LINT_VERSION)

lint: tools
	$(TOOLS_DIR)/golangci-lint run

test:
	go test -race -count=1 $(PKGS)

vet:
	go vet $(PKGS)

fmt:
	gofmt -s -w .

check: vet lint test
	@test -z "$$(gofmt -s -l .)" || (echo "gofmt needed:"; gofmt -s -l .; exit 1)

run: build
	LEDGER_ENV=development ./$(BINARY)

clean:
	rm -rf bin $(TOOLS_DIR)
