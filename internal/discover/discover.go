// Package discover handles finding Go modules and parsing go.mod files.
package discover

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/phanitejak/govulnfix/internal/model"
)

// Modules finds go.mod files in the given directory.
func Modules(dir string, recursive bool, exclude []string) ([]model.Module, error) {
	if !recursive {
		mod, err := ParseGoMod(dir)
		if err != nil {
			return nil, err
		}
		return []model.Module{mod}, nil
	}

	excludeSet := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		excludeSet[e] = true
	}

	var modules []model.Module
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if excludeSet[name] || name == ".git" || name == "vendor" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			modDir := filepath.Dir(path)
			mod, err := ParseGoMod(modDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: skipping %s: %v\n", path, err)
				return nil
			}
			modules = append(modules, mod)
		}
		return nil
	})
	return modules, err
}

// ParseGoMod reads a go.mod file and extracts module path and go version.
// GitRoot is left empty — the caller should populate it.
func ParseGoMod(dir string) (model.Module, error) {
	path := filepath.Join(dir, "go.mod")
	f, err := os.Open(path)
	if err != nil {
		return model.Module{}, fmt.Errorf("no go.mod found in %s", dir)
	}
	defer f.Close()

	mod := model.Module{Dir: dir}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "module ") {
			mod.ModPath = strings.TrimSpace(strings.TrimPrefix(line, "module"))
		} else if strings.HasPrefix(line, "go ") && mod.GoVer == "" {
			mod.GoVer = strings.TrimSpace(strings.TrimPrefix(line, "go"))
		}
	}
	return mod, nil
}

// HasDependency checks if a go.mod file contains a require for the given package.
func HasDependency(modDir, pkg string) bool {
	path := filepath.Join(modDir, "go.mod")
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.Contains(strings.TrimSpace(sc.Text()), pkg) {
			return true
		}
	}
	return false
}
