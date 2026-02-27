BINARY  := govulnfix
MODULE  := github.com/phanitejak/govulnfix
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test lint clean install

build:
	go build -ldflags "-s -w" -o $(BINARY) ./cmd/govulnfix

test:
	go test ./... -v

test-short:
	go test ./...

lint:
	go vet ./...

clean:
	rm -f $(BINARY)

install:
	go install ./cmd/govulnfix
