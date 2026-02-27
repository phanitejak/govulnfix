package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/phanitejak/govulnfix/internal/discover"
	"github.com/phanitejak/govulnfix/internal/display"
	"github.com/phanitejak/govulnfix/internal/fixer"
	"github.com/phanitejak/govulnfix/internal/git"
	"github.com/phanitejak/govulnfix/internal/goversion"
	"github.com/phanitejak/govulnfix/internal/model"
	"github.com/phanitejak/govulnfix/internal/scanner"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "fix":
		runFix(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`govulnfix - Go vulnerability scanner & fixer

Usage:
  govulnfix scan [flags]     Scan for vulnerabilities (read-only)
  govulnfix fix  [flags]     Apply upgrades, test, commit, push

Scan flags:
  -dir string        Root directory (default: current directory)
  -recursive         Walk dir recursively for all go.mod files
  -exclude string    Comma-separated dirs to skip (default: vendor)
  -scanners string   Comma-separated scanner names (default: auto-detect)
  -v                 Verbose output

Fix flags:
  -dir string        Root directory (default: current directory)
  -recursive         Walk dir recursively for all go.mod files
  -exclude string    Comma-separated dirs to skip (default: vendor)
  -upgrade spec      Upgrade spec, repeatable. Formats:
                       go=1.25.7                 Bump go directive
                       golang.org/x/crypto@v0.45.0  Upgrade dependency
  -skip-tests        Skip go test after fixes
  -skip-build        Skip go build after fixes
  -skip-push         Commit but do not push
  -branch string     Branch name (default: fix/go-vuln-upgrade-YYYYMMDD)
  -dry-run           Show what would be done without making changes
  -v                 Verbose output

Example workflow:
  govulnfix scan -dir ~/projects -recursive
  govulnfix fix -dir ~/projects -recursive \
    -upgrade go=1.25.7 \
    -upgrade golang.org/x/crypto@v0.45.0`)
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	dir := fs.String("dir", ".", "Root directory to scan")
	recursive := fs.Bool("recursive", false, "Walk dir recursively for all go.mod files")
	exclude := fs.String("exclude", "vendor", "Comma-separated dirs to skip")
	scannersFlag := fs.String("scanners", "", "Comma-separated scanner names (default: auto-detect)")
	verbose := fs.Bool("v", false, "Verbose output")
	fs.Parse(args)

	absDir := mustAbsDir(*dir)
	excludeDirs := splitCSV(*exclude)

	scanners := scanner.DetectScanners(*scannersFlag)
	if len(scanners) == 0 {
		fmt.Fprintln(os.Stderr, "No vulnerability scanners found.")
		fmt.Fprintln(os.Stderr, "Install at least one:")
		for _, s := range scanner.AllScanners() {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", s.Name(), s.InstallHint())
		}
		os.Exit(1)
	}
	names := make([]string, len(scanners))
	for i, s := range scanners {
		names[i] = s.Name()
	}
	fmt.Printf("Scanners: %s\n", strings.Join(names, ", "))

	for _, s := range scanner.AllScanners() {
		if !s.Available() {
			fmt.Printf("  (%s not found: %s)\n", s.Name(), s.InstallHint())
		}
	}
	fmt.Println()

	modules, err := discoverAndEnrich(absDir, *recursive, excludeDirs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error discovering modules: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Found %d Go module(s)\n\n", len(modules))

	results := scanner.ScanAllModules(modules, scanners, *verbose)
	goversion.EnrichResults(results)
	display.Results(results)
}

func runFix(args []string) {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	dir := fs.String("dir", ".", "Root directory")
	recursive := fs.Bool("recursive", false, "Walk dir recursively for all go.mod files")
	exclude := fs.String("exclude", "vendor", "Comma-separated dirs to skip")
	var upgrades model.ArrayFlag
	fs.Var(&upgrades, "upgrade", "Upgrade spec (repeatable)")
	skipTests := fs.Bool("skip-tests", false, "Skip go test after fixes")
	skipBuild := fs.Bool("skip-build", false, "Skip go build after fixes")
	skipPush := fs.Bool("skip-push", false, "Commit but do not push")
	branch := fs.String("branch", "", "Branch name")
	dryRun := fs.Bool("dry-run", false, "Show plan without making changes")
	verbose := fs.Bool("v", false, "Verbose output")
	fs.Parse(args)

	if len(upgrades) == 0 {
		fmt.Fprintln(os.Stderr, "Error: at least one -upgrade flag is required")
		fmt.Fprintln(os.Stderr, "Example: govulnfix fix -upgrade go=1.25.7 -upgrade golang.org/x/crypto@v0.45.0")
		os.Exit(1)
	}

	specs, err := parseUpgradeSpecs(upgrades)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing upgrade specs: %v\n", err)
		os.Exit(1)
	}

	absDir := mustAbsDir(*dir)
	excludeDirs := splitCSV(*exclude)

	branchName := *branch
	if branchName == "" {
		branchName = fmt.Sprintf("fix/go-vuln-upgrade-%s", time.Now().Format("20060102"))
	}

	modules, err := discoverAndEnrich(absDir, *recursive, excludeDirs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error discovering modules: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Found %d Go module(s)\n\n", len(modules))

	if *dryRun {
		display.DryRun(modules, specs)
		return
	}

	if err := git.CheckDirtyWorkTrees(modules); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	results := fixer.ApplyAll(modules, specs, branchName, *skipTests, *skipBuild, *skipPush, *verbose)
	display.FixSummary(results)
}

// discoverAndEnrich finds modules and fills in their git root.
func discoverAndEnrich(dir string, recursive bool, exclude []string) ([]model.Module, error) {
	modules, err := discover.Modules(dir, recursive, exclude)
	if err != nil {
		return nil, err
	}
	for i := range modules {
		modules[i].GitRoot = git.FindRoot(modules[i].Dir)
	}
	return modules, nil
}

func mustAbsDir(dir string) string {
	if dir == "." {
		d, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error getting working directory: %v\n", err)
			os.Exit(1)
		}
		return d
	}
	if strings.HasPrefix(dir, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			dir = home + dir[1:]
		}
	}
	return dir
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

func parseUpgradeSpecs(raw []string) ([]model.UpgradeSpec, error) {
	specs := make([]model.UpgradeSpec, 0, len(raw))
	for _, r := range raw {
		if strings.HasPrefix(r, "go=") {
			ver := strings.TrimPrefix(r, "go=")
			if ver == "" {
				return nil, fmt.Errorf("invalid go upgrade spec: %q", r)
			}
			specs = append(specs, model.UpgradeSpec{IsGo: true, Version: ver})
		} else if idx := strings.LastIndex(r, "@"); idx > 0 {
			pkg := r[:idx]
			ver := r[idx+1:]
			if pkg == "" || ver == "" {
				return nil, fmt.Errorf("invalid upgrade spec: %q (expected pkg@version)", r)
			}
			specs = append(specs, model.UpgradeSpec{Package: pkg, Version: ver})
		} else {
			return nil, fmt.Errorf("invalid upgrade spec: %q (expected go=X.Y.Z or pkg@version)", r)
		}
	}
	return specs, nil
}
