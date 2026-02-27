// Package model defines shared types used across govulnfix packages.
package model

import (
	"strings"
)

// Module represents a discovered Go module to scan.
type Module struct {
	Dir     string // absolute path to directory containing go.mod
	ModPath string // module path from go.mod
	GoVer   string // go directive version
	GitRoot string // git repo root (empty if not in a git repo)
}

// Vulnerability is a deduplicated, user-facing vulnerability entry.
type Vulnerability struct {
	ID           string   // primary ID (e.g., CVE-2025-47913 or GO-2025-4116)
	Aliases      []string // all IDs: CVE, GHSA, GO- etc.
	Summary      string
	Package      string // affected dependency module path
	CurVersion   string // currently installed version
	FixedVersion string // minimum version that fixes this
	IsStdlib     bool   // true if this is a stdlib vuln (requires go directive bump)
	Scanners     []string // which scanners found this
}

// ScanResult holds the full scan output for one Go module.
type ScanResult struct {
	Module        Module
	Vulns         []Vulnerability
	GoOutdated    bool   // true if go directive < latest patch for its minor
	LatestGoPatch string // e.g., "1.25.7"
	ScanError     error
}

// UpgradeSpec is a parsed -upgrade flag value.
type UpgradeSpec struct {
	IsGo    bool   // true for go=X.Y.Z specs
	Package string // package path (empty for go specs)
	Version string // target version
}

// FixResult records what happened when we applied fixes to a module.
type FixResult struct {
	Module      Module
	Applied     []string // descriptions of what was applied
	TidyOK      bool
	TestOK      bool
	TestOutput  string
	BuildOK     bool
	BuildOutput string
	CommitHash  string
	Error       error
}

// Scanner is the interface each vulnerability scanner adapter must implement.
type Scanner interface {
	Name() string
	Available() bool
	InstallHint() string
	Scan(modDir string) ([]Vulnerability, error)
}

// ArrayFlag allows repeatable CLI flags.
type ArrayFlag []string

func (a *ArrayFlag) String() string { return "" }
func (a *ArrayFlag) Set(value string) error {
	*a = append(*a, value)
	return nil
}

// CompareVersions does a simple semver comparison for Go versions.
// Returns -1 if a < b, 0 if equal, 1 if a > b.
func CompareVersions(a, b string) int {
	aParts := versionParts(a)
	bParts := versionParts(b)

	for i := 0; i < 3; i++ {
		av, bv := 0, 0
		if i < len(aParts) {
			av = aParts[i]
		}
		if i < len(bParts) {
			bv = bParts[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "go")
	parts := strings.SplitN(v, ".", 3)
	result := make([]int, len(parts))
	for i, p := range parts {
		n := 0
		for _, c := range p {
			if c >= '0' && c <= '9' {
				n = n*10 + int(c-'0')
			} else {
				break
			}
		}
		result[i] = n
	}
	return result
}
