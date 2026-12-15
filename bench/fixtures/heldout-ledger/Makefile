BINARY  := bin/ledger
PKGS    := ./...
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test vet fmt check run clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/server

test:
	go test -race -count=1 $(PKGS)

vet:
	go vet $(PKGS)

fmt:
	gofmt -s -w .

check: vet test
	@test -z "$$(gofmt -s -l .)" || (echo "gofmt needed:"; gofmt -s -l .; exit 1)

run: build
	LEDGER_ENV=development ./$(BINARY)

clean:
	rm -rf bin
