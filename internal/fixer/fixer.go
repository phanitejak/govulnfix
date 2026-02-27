// Package fixer applies upgrade specs to Go modules.
package fixer

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/phanitejak/govulnfix/internal/discover"
	"github.com/phanitejak/govulnfix/internal/display"
	"github.com/phanitejak/govulnfix/internal/git"
	"github.com/phanitejak/govulnfix/internal/model"
)

// ApplyAll applies upgrade specs to all applicable modules.
func ApplyAll(modules []model.Module, specs []model.UpgradeSpec, branchName string, skipTests, skipBuild, skipPush, verbose bool) []model.FixResult {
	type gitGroup struct {
		gitRoot string
		modules []model.Module
	}

	groupMap := make(map[string]*gitGroup)
	var groupOrder []string
	for _, mod := range modules {
		root := mod.GitRoot
		if root == "" {
			root = mod.Dir
		}
		if _, ok := groupMap[root]; !ok {
			groupMap[root] = &gitGroup{gitRoot: root}
			groupOrder = append(groupOrder, root)
		}
		groupMap[root].modules = append(groupMap[root].modules, mod)
	}

	var allResults []model.FixResult

	for _, root := range groupOrder {
		group := groupMap[root]

		if group.gitRoot != "" && git.IsRepo(group.gitRoot) {
			if dirty, err := git.IsDirty(group.gitRoot); err == nil && dirty {
				fmt.Fprintf(os.Stderr, "Warning: %s has uncommitted changes, skipping git operations\n", group.gitRoot)
			} else if err == nil {
				if err := git.CreateBranch(group.gitRoot, branchName); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to create branch in %s: %v\n", group.gitRoot, err)
				}
			}
		}

		var groupResults []model.FixResult
		for _, mod := range group.modules {
			result := applyModuleFixes(mod, specs, skipTests, skipBuild, verbose)
			groupResults = append(groupResults, result)
			allResults = append(allResults, result)
		}

		anyApplied := false
		for _, r := range groupResults {
			if len(r.Applied) > 0 {
				anyApplied = true
				break
			}
		}

		if anyApplied && git.IsRepo(group.gitRoot) {
			commitMsg := buildCommitMessage(specs)
			hash, err := git.Commit(group.gitRoot, groupResults, commitMsg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: commit failed in %s: %v\n", group.gitRoot, err)
			} else {
				for i := range groupResults {
					groupResults[i].CommitHash = hash
				}
				if verbose {
					fmt.Printf("Committed %s in %s\n", hash[:8], filepath.Base(group.gitRoot))
				}
				if !skipPush {
					if err := git.Push(group.gitRoot, branchName); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: push failed in %s: %v\n", group.gitRoot, err)
					}
				}
			}
		}
	}

	return allResults
}

func applyModuleFixes(mod model.Module, specs []model.UpgradeSpec, skipTests, skipBuild, verbose bool) model.FixResult {
	result := model.FixResult{Module: mod, TidyOK: true, TestOK: true, BuildOK: true}
	modified := false

	for _, spec := range specs {
		if spec.IsGo {
			if model.CompareVersions(mod.GoVer, spec.Version) >= 0 {
				if verbose {
					fmt.Printf("  %s: go %s already >= %s, skipping\n", filepath.Base(mod.Dir), mod.GoVer, spec.Version)
				}
				continue
			}
			fmt.Printf("  %s: updating go directive %s -> %s\n", filepath.Base(mod.Dir), mod.GoVer, spec.Version)
			cmd := exec.Command("go", "mod", "edit", "-go="+spec.Version)
			cmd.Dir = mod.Dir
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "    Error: go mod edit failed: %s\n", strings.TrimSpace(string(out)))
				result.Error = err
				continue
			}
			result.Applied = append(result.Applied, fmt.Sprintf("go directive %s -> %s", mod.GoVer, spec.Version))
			modified = true
		} else {
			if !discover.HasDependency(mod.Dir, spec.Package) {
				continue
			}
			fmt.Printf("  %s: upgrading %s to %s\n", filepath.Base(mod.Dir), spec.Package, spec.Version)
			cmd := exec.Command("go", "get", spec.Package+"@"+spec.Version)
			cmd.Dir = mod.Dir
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "    Error: go get failed: %s\n", strings.TrimSpace(string(out)))
				result.Error = err
				continue
			}
			result.Applied = append(result.Applied, fmt.Sprintf("%s -> %s", spec.Package, spec.Version))
			modified = true
		}
	}

	if !modified {
		return result
	}

	fmt.Printf("  %s: running go mod tidy...\n", filepath.Base(mod.Dir))
	cmd := exec.Command("go", "mod", "tidy")
	cmd.Dir = mod.Dir
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "    Warning: go mod tidy failed: %s\n", strings.TrimSpace(string(out)))
		result.TidyOK = false
	}

	if !skipTests {
		fmt.Printf("  %s: running go test...\n", filepath.Base(mod.Dir))
		cmd = exec.Command("go", "test", "-count=1", "-timeout", "5m", "./...")
		cmd.Dir = mod.Dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			result.TestOK = false
			result.TestOutput = string(out)
			fmt.Printf("    %s\n", display.C(display.Red, "TESTS FAILED"))
		} else {
			fmt.Printf("    %s\n", display.C(display.Green, "tests passed"))
		}
	}

	if !skipBuild {
		fmt.Printf("  %s: running go build...\n", filepath.Base(mod.Dir))
		cmd = exec.Command("go", "build", "./...")
		cmd.Dir = mod.Dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			result.BuildOK = false
			result.BuildOutput = string(out)
			fmt.Printf("    %s\n", display.C(display.Red, "BUILD FAILED"))
		} else {
			fmt.Printf("    %s\n", display.C(display.Green, "build passed"))
		}
	}

	return result
}

func buildCommitMessage(specs []model.UpgradeSpec) string {
	var sb strings.Builder
	sb.WriteString("fix: upgrade Go dependencies to resolve vulnerabilities\n\n")
	for _, spec := range specs {
		if spec.IsGo {
			sb.WriteString(fmt.Sprintf("- go directive -> %s\n", spec.Version))
		} else {
			sb.WriteString(fmt.Sprintf("- %s -> %s\n", spec.Package, spec.Version))
		}
	}
	return sb.String()
}
