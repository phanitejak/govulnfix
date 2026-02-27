BINARY  := govulnfix
MODULE  := github.com/phanitejak/govulnfix
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test test-short lint clean install \
        install-scanners install-govulncheck install-osv-scanner install-trivy install-grype install-snyk \
        check-scanners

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

# --- Scanner installation ---

install-scanners: install-govulncheck install-osv-scanner install-trivy install-grype install-snyk
	@echo ""
	@echo "Done. Run 'make check-scanners' to verify."

install-govulncheck:
	@echo "Installing govulncheck..."
	go install golang.org/x/vuln/cmd/govulncheck@latest

install-osv-scanner:
	@echo "Installing osv-scanner..."
	go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest

install-trivy:
	@echo "Installing trivy..."
	@if command -v trivy >/dev/null 2>&1; then \
		echo "  trivy already installed: $$(trivy --version 2>&1 | head -1)"; \
	elif command -v brew >/dev/null 2>&1; then \
		brew install trivy; \
	elif command -v apt-get >/dev/null 2>&1; then \
		echo "  Adding aquasecurity apt repo..."; \
		sudo apt-get install -y wget apt-transport-https gnupg; \
		wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg; \
		echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list; \
		sudo apt-get update && sudo apt-get install -y trivy; \
	elif command -v snap >/dev/null 2>&1; then \
		sudo snap install trivy; \
	else \
		echo "  Could not auto-install trivy. See https://aquasecurity.github.io/trivy/latest/getting-started/installation/"; \
		exit 1; \
	fi

install-grype:
	@echo "Installing grype..."
	@if command -v grype >/dev/null 2>&1; then \
		echo "  grype already installed: $$(grype version 2>&1 | head -1)"; \
	else \
		curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin; \
	fi

install-snyk:
	@echo "Installing snyk..."
	@if command -v snyk >/dev/null 2>&1; then \
		echo "  snyk already installed: $$(snyk --version 2>&1)"; \
	elif command -v npm >/dev/null 2>&1; then \
		npm install -g snyk; \
		echo "  Run 'snyk auth' to authenticate (free account required)."; \
	elif command -v brew >/dev/null 2>&1; then \
		brew install snyk; \
		echo "  Run 'snyk auth' to authenticate (free account required)."; \
	else \
		echo "  Could not auto-install snyk. Install npm first, then: npm install -g snyk && snyk auth"; \
		exit 1; \
	fi

GOBIN := $(shell go env GOPATH 2>/dev/null || echo "$(HOME)/go")/bin

check-scanners:
	@echo "Scanner status:"
	@printf "  govulncheck  "; (command -v govulncheck >/dev/null 2>&1 || test -x "$(GOBIN)/govulncheck") && echo "OK" || echo "NOT FOUND"
	@printf "  osv-scanner  "; (command -v osv-scanner >/dev/null 2>&1 || test -x "$(GOBIN)/osv-scanner") && echo "OK" || echo "NOT FOUND"
	@printf "  trivy        "; (command -v trivy >/dev/null 2>&1 || test -x "$(GOBIN)/trivy") && echo "OK" || echo "NOT FOUND"
	@printf "  grype        "; (command -v grype >/dev/null 2>&1 || test -x "$(GOBIN)/grype") && echo "OK" || echo "NOT FOUND"
	@printf "  snyk         "; (command -v snyk >/dev/null 2>&1 || test -x "$(GOBIN)/snyk") && echo "OK" || echo "NOT FOUND"
