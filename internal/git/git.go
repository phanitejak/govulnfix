// Package git handles git branch, commit, and push operations.
package git

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/phanitejak/govulnfix/internal/model"
)

// FindRoot returns the git repo root for the given directory, or "" if not in a git repo.
func FindRoot(dir string) string {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// IsRepo checks if the given directory is inside a git repository.
func IsRepo(dir string) bool {
	cmd := exec.Command("git", "rev-parse", "--is-inside-work-tree")
	cmd.Dir = dir
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// IsDirty checks if the git working tree has uncommitted changes.
func IsDirty(gitRoot string) (bool, error) {
	cmd := exec.Command("git", "status", "--porcelain")
	cmd.Dir = gitRoot
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	return len(strings.TrimSpace(string(out))) > 0, nil
}

// CheckDirtyWorkTrees checks all modules for dirty git working trees.
func CheckDirtyWorkTrees(modules []model.Module) error {
	checked := make(map[string]bool)
	var dirty []string

	for _, mod := range modules {
		root := mod.GitRoot
		if root == "" || checked[root] {
			continue
		}
		checked[root] = true
		if d, err := IsDirty(root); err == nil && d {
			dirty = append(dirty, filepath.Base(root))
		}
	}

	if len(dirty) > 0 {
		return fmt.Errorf("dirty working trees detected (commit or stash first): %s",
			strings.Join(dirty, ", "))
	}
	return nil
}

// CreateBranch creates a new git branch or checks out an existing one.
func CreateBranch(gitRoot, branchName string) error {
	cmd := exec.Command("git", "checkout", "-b", branchName)
	cmd.Dir = gitRoot
	if _, err := cmd.CombinedOutput(); err != nil {
		cmd = exec.Command("git", "checkout", branchName)
		cmd.Dir = gitRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to create/checkout branch %s: %s", branchName, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Commit stages go.mod and go.sum files from fix results and commits.
func Commit(gitRoot string, results []model.FixResult, message string) (string, error) {
	for _, r := range results {
		if len(r.Applied) == 0 {
			continue
		}
		relDir, err := filepath.Rel(gitRoot, r.Module.Dir)
		if err != nil {
			relDir = r.Module.Dir
		}
		for _, f := range []string{"go.mod", "go.sum"} {
			path := filepath.Join(relDir, f)
			if relDir == "." {
				path = f
			}
			cmd := exec.Command("git", "add", path)
			cmd.Dir = gitRoot
			cmd.CombinedOutput()
		}
	}

	cmd := exec.Command("git", "diff", "--cached", "--quiet")
	cmd.Dir = gitRoot
	if err := cmd.Run(); err == nil {
		return "", fmt.Errorf("nothing to commit")
	}

	cmd = exec.Command("git", "commit", "-m", message)
	cmd.Dir = gitRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("commit failed: %s", strings.TrimSpace(string(out)))
	}

	cmd = exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = gitRoot
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Push pushes the branch to the remote.
func Push(gitRoot, branchName string) error {
	cmd := exec.Command("git", "push", "-u", "origin", branchName)
	cmd.Dir = gitRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("push failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
