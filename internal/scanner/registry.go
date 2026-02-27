// Package scanner provides vulnerability scanner adapters and merging logic.
package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/phanitejak/govulnfix/internal/model"
)

// AllScanners returns all known scanner implementations.
func AllScanners() []model.Scanner {
	return []model.Scanner{
		&govulncheckScanner{},
		&osvScanner{},
		&trivyScanner{},
		&grypeScanner{},
		&snykScanner{},
	}
}

// DetectScanners returns scanners that are available (installed).
// If filter is non-empty, only include scanners matching those names.
func DetectScanners(filter string) []model.Scanner {
	all := AllScanners()
	var wanted map[string]bool
	if filter != "" {
		wanted = make(map[string]bool)
		for _, name := range strings.Split(filter, ",") {
			wanted[strings.TrimSpace(name)] = true
		}
	}

	var result []model.Scanner
	for _, s := range all {
		if wanted != nil && !wanted[s.Name()] {
			continue
		}
		if s.Available() {
			result = append(result, s)
		}
	}
	return result
}

// ScanAllModules runs all scanners on all modules, merges and deduplicates results.
func ScanAllModules(modules []model.Module, scanners []model.Scanner, verbose bool) []model.ScanResult {
	results := make([]model.ScanResult, len(modules))

	for i, mod := range modules {
		fmt.Printf("Scanning [%d/%d] %s...\n", i+1, len(modules), filepath.Base(mod.Dir))

		var allVulns []model.Vulnerability
		for _, s := range scanners {
			if verbose {
				fmt.Printf("  Running %s...\n", s.Name())
			}
			vulns, err := s.Scan(mod.Dir)
			if err != nil {
				if verbose {
					fmt.Fprintf(os.Stderr, "  Warning: %s failed on %s: %v\n", s.Name(), mod.Dir, err)
				}
				continue
			}
			allVulns = append(allVulns, vulns...)
		}

		results[i] = model.ScanResult{
			Module: mod,
			Vulns:  MergeVulns(allVulns),
		}
	}
	return results
}

// MergeVulns deduplicates vulnerabilities by matching any shared ID/alias.
func MergeVulns(vulns []model.Vulnerability) []model.Vulnerability {
	if len(vulns) == 0 {
		return nil
	}

	type entry struct {
		vuln   model.Vulnerability
		allIDs map[string]bool
	}

	var merged []entry
	idToIdx := make(map[string]int)

	for _, v := range vulns {
		ids := make(map[string]bool)
		ids[v.ID] = true
		for _, a := range v.Aliases {
			ids[a] = true
		}

		matchIdx := -1
		for id := range ids {
			if idx, ok := idToIdx[id]; ok {
				matchIdx = idx
				break
			}
		}

		if matchIdx >= 0 {
			e := &merged[matchIdx]
			for id := range ids {
				e.allIDs[id] = true
				idToIdx[id] = matchIdx
			}
			scannerSet := make(map[string]bool)
			for _, s := range e.vuln.Scanners {
				scannerSet[s] = true
			}
			for _, s := range v.Scanners {
				scannerSet[s] = true
			}
			e.vuln.Scanners = mapKeys(scannerSet)
			if e.vuln.Summary == "" && v.Summary != "" {
				e.vuln.Summary = v.Summary
			}
			if e.vuln.FixedVersion == "" && v.FixedVersion != "" {
				e.vuln.FixedVersion = v.FixedVersion
			}
			if e.vuln.CurVersion == "" && v.CurVersion != "" {
				e.vuln.CurVersion = v.CurVersion
			}
			if e.vuln.Package == "" && v.Package != "" {
				e.vuln.Package = v.Package
			}
		} else {
			idx := len(merged)
			for id := range ids {
				idToIdx[id] = idx
			}
			merged = append(merged, entry{vuln: v, allIDs: ids})
		}
	}

	result := make([]model.Vulnerability, len(merged))
	for i, e := range merged {
		e.vuln.Aliases = mapKeys(e.allIDs)
		result[i] = e.vuln
	}
	return result
}

func mapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// LookPath looks for a binary in PATH and also in GOPATH/bin.
func LookPath(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			gopath = filepath.Join(home, "go")
		}
	}
	if gopath != "" {
		p := filepath.Join(gopath, "bin", name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}
