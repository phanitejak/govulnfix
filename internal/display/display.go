// Package display handles terminal output for scan results and fix summaries.
package display

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/phanitejak/govulnfix/internal/model"
)

// ANSI color codes
const (
	Reset  = "\033[0m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Cyan   = "\033[36m"
	Bold   = "\033[1m"
	Dim    = "\033[2m"
)

var useColor = true

func init() {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		useColor = false
		return
	}
	term := os.Getenv("TERM")
	if term == "" || term == "dumb" {
		useColor = false
	}
}

// C applies an ANSI color code to text if color is enabled.
func C(code, text string) string {
	if !useColor {
		return text
	}
	return code + text + Reset
}

// Results prints scan results to stdout.
func Results(results []model.ScanResult) {
	totalVulns := 0
	modulesWithVulns := 0
	outdatedCount := 0
	scannerCounts := make(map[string]int)

	for _, r := range results {
		if r.ScanError != nil {
			fmt.Printf("%s %s\n", C(Red, "ERROR"), r.Module.ModPath)
			fmt.Printf("  %v\n\n", r.ScanError)
			continue
		}

		hasVulns := len(r.Vulns) > 0
		if hasVulns {
			modulesWithVulns++
		}
		if r.GoOutdated {
			outdatedCount++
		}

		name := r.Module.ModPath
		if name == "" {
			name = r.Module.Dir
		}
		fmt.Printf("%s %s\n", C(Bold, "==="), C(Bold, name))

		if r.GoOutdated {
			fmt.Printf("  go %s -> %s available\n", C(Yellow, r.Module.GoVer), C(Green, r.LatestGoPatch))
		} else if r.Module.GoVer != "" {
			fmt.Printf("  go %s %s\n", r.Module.GoVer, C(Green, "(up to date)"))
		}

		if !hasVulns {
			fmt.Printf("  %s\n\n", C(Green, "No dependency vulnerabilities found."))
			continue
		}

		byPkg := make(map[string][]model.Vulnerability)
		for _, v := range r.Vulns {
			byPkg[v.Package] = append(byPkg[v.Package], v)
			totalVulns++
			for _, s := range v.Scanners {
				scannerCounts[s]++
			}
		}

		pkgs := make([]string, 0, len(byPkg))
		for pkg := range byPkg {
			pkgs = append(pkgs, pkg)
		}
		sort.Strings(pkgs)

		for _, pkg := range pkgs {
			vulns := byPkg[pkg]
			fixVer, curVer := "", ""
			for _, v := range vulns {
				if v.CurVersion != "" {
					curVer = v.CurVersion
				}
				if v.FixedVersion != "" && (fixVer == "" || model.CompareVersions(v.FixedVersion, fixVer) > 0) {
					fixVer = v.FixedVersion
				}
			}

			verInfo := ""
			if curVer != "" && fixVer != "" {
				verInfo = fmt.Sprintf(" %s (fix available: %s)", C(Yellow, curVer), C(Green, fixVer))
			} else if curVer != "" {
				verInfo = " " + curVer
			}
			fmt.Printf("\n  %s%s\n", C(Cyan, pkg), verInfo)

			for _, v := range vulns {
				id := PrimaryID(v)
				scanners := strings.Join(v.Scanners, ", ")
				fmt.Printf("    %s - %s %s\n", C(Red, id), v.Summary, C(Dim, "["+scanners+"]"))
			}
		}
		fmt.Println()
	}

	fmt.Println(C(Bold, "Summary:"))
	fmt.Printf("  %d modules scanned\n", len(results))

	if totalVulns > 0 {
		var parts []string
		for name, count := range scannerCounts {
			parts = append(parts, fmt.Sprintf("%s: %d", name, count))
		}
		sort.Strings(parts)
		fmt.Printf("  %s across %d module(s) (%s)\n",
			C(Red, fmt.Sprintf("%d vulnerabilities", totalVulns)),
			modulesWithVulns, strings.Join(parts, ", "))
	} else {
		fmt.Printf("  %s\n", C(Green, "No vulnerabilities found!"))
	}

	if outdatedCount > 0 {
		fmt.Printf("  %s module(s) have outdated Go patch version\n",
			C(Yellow, fmt.Sprintf("%d", outdatedCount)))
	}
}

// PrimaryID picks the best display ID (prefer CVE, then GHSA, then raw ID).
func PrimaryID(v model.Vulnerability) string {
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "GHSA-") {
			return a
		}
	}
	return v.ID
}

// DryRun shows what would be done without making changes.
func DryRun(modules []model.Module, specs []model.UpgradeSpec) {
	fmt.Println(C(Bold, "[DRY RUN] Would apply the following:"))
	fmt.Println()

	for _, spec := range specs {
		if spec.IsGo {
			fmt.Printf("  Update go directive to %s in:\n", C(Green, spec.Version))
			for _, mod := range modules {
				if model.CompareVersions(mod.GoVer, spec.Version) < 0 {
					fmt.Printf("    %s (currently %s)\n", filepath.Base(mod.Dir), mod.GoVer)
				}
			}
		} else {
			fmt.Printf("  Upgrade %s to %s in:\n", C(Cyan, spec.Package), C(Green, spec.Version))
			for _, mod := range modules {
				if hasDepInGoMod(mod.Dir, spec.Package) {
					fmt.Printf("    %s\n", filepath.Base(mod.Dir))
				}
			}
		}
		fmt.Println()
	}
}

// FixSummary prints a summary of all fix results.
func FixSummary(results []model.FixResult) {
	fmt.Println()
	fmt.Println(C(Bold, "=== Fix Summary ==="))

	applied, testFails, buildFails, committed := 0, 0, 0, 0
	for _, r := range results {
		if len(r.Applied) == 0 {
			continue
		}
		applied++
		if !r.TestOK {
			testFails++
		}
		if !r.BuildOK {
			buildFails++
		}
		if r.CommitHash != "" {
			committed++
		}
	}

	fmt.Printf("  Modules processed: %d\n", len(results))
	fmt.Printf("  Modules upgraded:  %d\n", applied)
	if testFails > 0 {
		fmt.Printf("  Test failures:     %s\n", C(Red, fmt.Sprintf("%d", testFails)))
	} else {
		fmt.Printf("  Test failures:     %s\n", C(Green, "0"))
	}
	if buildFails > 0 {
		fmt.Printf("  Build failures:    %s\n", C(Red, fmt.Sprintf("%d", buildFails)))
	} else {
		fmt.Printf("  Build failures:    %s\n", C(Green, "0"))
	}
	fmt.Printf("  Committed:         %d\n", committed)

	for _, r := range results {
		if len(r.Applied) == 0 {
			continue
		}
		if !r.TestOK {
			fmt.Printf("\n%s %s test output:\n%s\n", C(Red, "FAIL"), filepath.Base(r.Module.Dir), r.TestOutput)
		}
		if !r.BuildOK {
			fmt.Printf("\n%s %s build output:\n%s\n", C(Red, "FAIL"), filepath.Base(r.Module.Dir), r.BuildOutput)
		}
	}
}

// hasDepInGoMod is a local helper to avoid importing discover (which would be circular).
func hasDepInGoMod(modDir, pkg string) bool {
	data, err := os.ReadFile(filepath.Join(modDir, "go.mod"))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), pkg)
}
