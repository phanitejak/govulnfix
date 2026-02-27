# govulnfix

A zero-dependency Go CLI tool that aggregates multiple vulnerability scanners, displays a unified view of findings, and applies user-specified fixes across single or multi-module Go projects — handling the full branch/test/build/commit/push workflow.

## Why

Individual vulnerability scanners ([govulncheck](https://go.dev/doc/security/vuln/), [osv-scanner](https://github.com/google/osv-scanner), [trivy](https://trivy.dev), [snyk](https://snyk.io)) each catch different subsets of issues using different vulnerability databases. No single tool aggregates all of them, deduplicates findings, and lets you fix everything in one pass with a local CLI workflow. `govulnfix` fills that gap.

## How It Compares

| Capability | **govulnfix** | govulncheck | osv-scanner | trivy | snyk | Dependabot | Renovate |
|-----------|:-------------:|:-----------:|:-----------:|:-----:|:----:|:----------:|:--------:|
| Multi-scanner aggregation | :white_check_mark: | :x: | :x: | :x: | :x: | :x: | :x: |
| Cross-scanner deduplication | :white_check_mark: | :x: | :x: | :x: | :x: | :x: | :x: |
| Go module auto-fix (local CLI) | :white_check_mark: | :x: | npm/Maven only | :x: | SaaS only | PR bot | PR bot |
| Recursive multi-module | :white_check_mark: | :x: | :white_check_mark: | :white_check_mark: | :x: | per-repo | per-repo |
| Groups by git root (monorepo) | :white_check_mark: | :x: | :x: | :x: | :x: | :x: | :x: |
| Test + build verification | :white_check_mark: | :x: | :x: | :x: | :x: | CI-based | CI-based |
| Branch/commit/push workflow | :white_check_mark: | :x: | :x: | :x: | :x: | :white_check_mark: | :white_check_mark: |
| Zero dependencies | :white_check_mark: | :white_check_mark: | :x: | :x: | :x: | n/a | n/a |
| Local CLI, no SaaS required | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: | needs auth | GitHub only | needs hosting |

**Key differences from existing tools:**

- **vs govulncheck** — govulncheck only uses the Go Vulnerability Database. It misses vulnerabilities found by NVD, GitHub Advisories, Snyk DB, and others. govulnfix runs govulncheck *alongside* other scanners and merges all findings.
- **vs osv-scanner** — osv-scanner has experimental [guided remediation](https://google.github.io/osv-scanner/experimental/guided-remediation/), but it currently only supports npm and Maven — not Go modules.
- **vs trivy / snyk** — these are scanners only (for Go). Neither provides a local fix-test-commit workflow for Go modules.
- **vs Dependabot / Renovate** — these are PR bots tied to hosting platforms (GitHub, GitLab). They can't be run locally on demand, don't aggregate multiple scanners, and don't verify fixes with `go test` before committing.

## Features

- **Multi-scanner aggregation** — runs all installed scanners, merges and deduplicates results by shared CVE/GHSA/GO IDs
- **Unified output** — one consistent view tagged with which scanner(s) found each vulnerability
- **Go version check** — detects outdated Go patch versions by querying go.dev/dl
- **Explicit user control** — scan shows findings, user decides what to upgrade via CLI flags
- **Recursive module discovery** — walks directories to find all `go.mod` files with configurable exclusions
- **Smart targeting** — only upgrades modules that actually depend on a given package
- **Full git workflow** — creates branch, runs tests and build, commits `go.mod`/`go.sum`, pushes
- **Multi-repo aware** — groups modules by git root so monorepos get one branch/commit
- **Zero external dependencies** — stdlib only, no irony of a vuln scanner pulling vulnerable deps
- **Graceful degradation** — uses whichever scanners are installed, prints install hints for missing ones

## Supported Scanners

| Scanner | Install | Auth | Vulnerability Databases |
|---------|---------|------|------------------------|
| [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) | `go install golang.org/x/vuln/cmd/govulncheck@latest` | No | Go Vulnerability Database |
| [osv-scanner](https://github.com/google/osv-scanner) | `go install github.com/google/osv-scanner/cmd/osv-scanner@latest` | No | OSV (aggregates Go, NVD, GitHub Advisories) |
| [trivy](https://aquasecurity.github.io/trivy) | `apt install trivy` / `brew install trivy` | No | NVD, GitHub Advisories, Red Hat, etc. |
| [grype](https://github.com/anchore/grype) | `curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \| sh` | No | NVD, GitHub Advisories, Anchore feed |
| [snyk](https://snyk.io) | `npm install -g snyk && snyk auth` | Yes (free account) | Snyk DB (broadest commercial DB) |

At least one scanner must be installed. The tool auto-detects which are available at runtime.

## Installation

```bash
go install github.com/phanitejak/govulnfix/cmd/govulnfix@latest
```

Or build from source:

```bash
git clone https://github.com/phanitejak/govulnfix.git
cd govulnfix
make build
```

## Usage

### `govulnfix scan` — Discover Vulnerabilities (Read-Only)

```bash
govulnfix scan [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-dir` | `.` | Root directory to scan |
| `-recursive` | `false` | Walk directory recursively for all `go.mod` files |
| `-exclude` | `vendor` | Comma-separated directory names to skip |
| `-scanners` | auto-detect | Comma-separated scanner names to use |
| `-v` | `false` | Verbose output |

**Example:**

```bash
# Scan current directory
govulnfix scan

# Scan all modules under a directory
govulnfix scan -dir ~/projects -recursive

# Use only specific scanners
govulnfix scan -dir ~/projects -recursive -scanners govulncheck,trivy
```

**Example output:**

```
Scanners: govulncheck, osv-scanner, trivy
  (snyk not found: npm install -g snyk && snyk auth)

Found 26 Go module(s)

=== my-service ===
  go 1.25.6 -> 1.25.7 available

  golang.org/x/crypto v0.34.0 (fix available: v0.45.0)
    CVE-2025-47913 - Panic in SSH server [govulncheck, osv-scanner, trivy]
    CVE-2025-58181 - Memory corruption in chacha20 [govulncheck, trivy]
    GHSA-xxxx-yyyy - Weak key derivation [osv-scanner]

  golang.org/x/net v0.34.0 (fix available: v0.45.0)
    CVE-2025-47911 - HTTP/2 denial of service [govulncheck, osv-scanner, trivy]

=== my-library ===
  go 1.25.6 (up to date)
  No dependency vulnerabilities found.

Summary:
  26 modules scanned
  21 vulnerabilities across 12 module(s) (govulncheck: 18, osv-scanner: 20, trivy: 19)
  20 module(s) have outdated Go patch version
```

### `govulnfix fix` — Apply Upgrades

Based on scan output, provide explicit upgrade specs:

```bash
govulnfix fix [flags] -upgrade <spec> [-upgrade <spec> ...]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-dir` | `.` | Root directory |
| `-recursive` | `false` | Walk directory recursively for all `go.mod` files |
| `-exclude` | `vendor` | Comma-separated directory names to skip |
| `-upgrade` | *(required)* | Upgrade spec (repeatable), see formats below |
| `-skip-tests` | `false` | Skip `go test` after fixes |
| `-skip-build` | `false` | Skip `go build` after fixes |
| `-skip-push` | `false` | Commit but do not push |
| `-branch` | `fix/go-vuln-upgrade-YYYYMMDD` | Git branch name |
| `-dry-run` | `false` | Show what would be done without making changes |
| `-v` | `false` | Verbose output |

**Upgrade spec formats:**

| Format | Meaning | Example |
|--------|---------|---------|
| `go=X.Y.Z` | Bump `go` directive in all modules where current version < X.Y.Z | `-upgrade go=1.25.7` |
| `pkg@version` | Run `go get pkg@version` in all modules that depend on it | `-upgrade golang.org/x/crypto@v0.45.0` |

**Example:**

```bash
# Dry run first
govulnfix fix -dir ~/projects -recursive -dry-run \
  -upgrade go=1.25.7 \
  -upgrade golang.org/x/crypto@v0.45.0

# Apply fixes
govulnfix fix -dir ~/projects -recursive \
  -upgrade go=1.25.7 \
  -upgrade golang.org/x/crypto@v0.45.0 \
  -upgrade golang.org/x/net@v0.45.0

# Single module, skip push
cd ~/projects/my-service
govulnfix fix -upgrade go=1.25.7 -skip-push
```

## Typical Workflow

```bash
# 1. Scan and review findings
govulnfix scan -dir ~/projects -recursive

# 2. Decide what to upgrade based on the output

# 3. Preview changes
govulnfix fix -dir ~/projects -recursive -dry-run \
  -upgrade go=1.25.7 \
  -upgrade golang.org/x/crypto@v0.45.0

# 4. Apply fixes (creates branch, tests, builds, commits, pushes)
govulnfix fix -dir ~/projects -recursive \
  -upgrade go=1.25.7 \
  -upgrade golang.org/x/crypto@v0.45.0
```

## How It Works

### Scan Phase

1. Discovers Go modules (single directory or recursive walk)
2. Auto-detects installed vulnerability scanners
3. Runs each scanner against each module
4. Parses each scanner's JSON output into a common vulnerability format
5. Merges and deduplicates findings by matching shared CVE/GHSA/GO IDs across scanners
6. Tags each vulnerability with which scanner(s) found it
7. Checks go.dev/dl for the latest Go patch version in each module's minor series
8. Displays unified results with ANSI colors

### Fix Phase

1. Discovers modules (same as scan)
2. Checks for dirty git working trees (exits if uncommitted changes found)
3. For each `go=X.Y.Z` spec: runs `go mod edit -go=X.Y.Z` in modules with lower versions
4. For each `pkg@version` spec: runs `go get pkg@version` in modules that depend on that package
5. Runs `go mod tidy` in each modified module
6. Runs `go test ./...` and `go build ./...` per module (unless skipped)
7. Groups modified modules by git root
8. Per git root: creates branch, stages `go.mod` + `go.sum`, commits, pushes
9. Prints summary with pass/fail counts and failure output

## Project Structure

```
govulnfix/
├── cmd/govulnfix/
│   └── main.go              # CLI entry point, subcommand dispatch
├── internal/
│   ├── model/
│   │   ├── model.go          # Shared types (Module, Vulnerability, Scanner interface)
│   │   └── model_test.go
│   ├── scanner/
│   │   ├── registry.go        # Scanner registry, detection, merge/dedup logic
│   │   ├── govulncheck.go     # govulncheck adapter (NDJSON parsing)
│   │   ├── osv.go             # osv-scanner adapter (JSON parsing)
│   │   ├── trivy.go           # trivy adapter (JSON parsing)
│   │   ├── grype.go           # grype adapter (JSON parsing)
│   │   ├── snyk.go            # snyk adapter (JSON parsing)
│   │   └── scanner_test.go
│   ├── discover/
│   │   ├── discover.go        # Module discovery, go.mod parsing
│   │   └── discover_test.go
│   ├── goversion/
│   │   └── goversion.go       # Go version checking via go.dev/dl API
│   ├── fixer/
│   │   └── fixer.go           # Apply upgrades, run tidy/test/build
│   ├── git/
│   │   └── git.go             # Branch, commit, push operations
│   └── display/
│       ├── display.go         # Terminal output with ANSI colors
│       └── display_test.go
├── Makefile
├── go.mod
└── .gitignore
```

## Makefile Targets

```bash
# Build & test
make build              # Build binary with stripped symbols
make test               # Run all tests (verbose)
make test-short         # Run all tests (quiet)
make lint               # Run go vet
make clean              # Remove binary
make install            # Install to $GOPATH/bin

# Scanner installation
make install-scanners   # Install all 5 scanners
make install-govulncheck
make install-osv-scanner
make install-trivy      # Auto-detects brew/apt/snap
make install-grype      # Installs via Anchore install script
make install-snyk       # Auto-detects npm/brew
make check-scanners     # Show which scanners are installed
```

`make install-trivy` detects the package manager available on your system (Homebrew, apt, snap) and uses the appropriate method. `make install-grype` uses Anchore's official install script. `make install-snyk` uses npm or Homebrew. All skip installation if the tool is already present.

## Design Decisions

- **Zero dependencies** — only uses Go stdlib (`flag`, `encoding/json`, `net/http`, `os/exec`, `bufio`). A vulnerability scanner that pulls vulnerable deps would be ironic.
- **User controls versions** — scan shows what's available, fix applies exactly what the user specifies. No magic auto-selection that might break things.
- **Smart targeting** — `go get pkg@version` only runs in modules that actually have the dependency in their `go.mod`. `go mod edit -go=` only runs where the current version is lower.
- **Group by git root** — in monorepo or multi-repo layouts, multiple `go.mod` files in one repo share one branch and commit.
- **Never abort on single failure** — errors are recorded and reported but don't stop other modules from being processed.
- **Dirty working tree check** — refuses to proceed if uncommitted changes exist (user must stash or commit first).
- **ANSI colors** — respects `NO_COLOR` env var and `TERM=dumb` for piped/CI output.

## Requirements

- Go 1.21+ (for building govulnfix itself)
- At least one vulnerability scanner installed (see [Supported Scanners](#supported-scanners))
- Git (for fix workflow branch/commit/push operations)

## License

MIT
