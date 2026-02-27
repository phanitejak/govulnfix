package discover

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseGoMod(t *testing.T) {
	dir := t.TempDir()
	gomod := `module github.com/example/myproject

go 1.25.6

require (
	golang.org/x/crypto v0.34.0
	golang.org/x/net v0.34.0
)
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0644); err != nil {
		t.Fatal(err)
	}

	mod, err := ParseGoMod(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mod.ModPath != "github.com/example/myproject" {
		t.Errorf("ModPath = %q", mod.ModPath)
	}
	if mod.GoVer != "1.25.6" {
		t.Errorf("GoVer = %q", mod.GoVer)
	}
	if mod.Dir != dir {
		t.Errorf("Dir = %q, want %q", mod.Dir, dir)
	}
	// GitRoot should be empty (temp dir is not a git repo)
	if mod.GitRoot != "" {
		t.Errorf("GitRoot = %q, want empty", mod.GitRoot)
	}
}

func TestParseGoMod_NoFile(t *testing.T) {
	dir := t.TempDir()
	_, err := ParseGoMod(dir)
	if err == nil {
		t.Error("expected error for missing go.mod")
	}
}

func TestHasDependency(t *testing.T) {
	dir := t.TempDir()
	gomod := `module example.com/test

go 1.25.6

require (
	golang.org/x/crypto v0.34.0
	golang.org/x/net v0.34.0
	github.com/gofiber/fiber/v2 v2.52.11
)
`
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0644)

	tests := []struct {
		pkg  string
		want bool
	}{
		{"golang.org/x/crypto", true},
		{"golang.org/x/net", true},
		{"github.com/gofiber/fiber", true},
		{"golang.org/x/text", false},
		{"nonexistent.com/pkg", false},
	}
	for _, tt := range tests {
		got := HasDependency(dir, tt.pkg)
		if got != tt.want {
			t.Errorf("HasDependency(%q) = %v, want %v", tt.pkg, got, tt.want)
		}
	}
}

func TestModules_SingleDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\n\ngo 1.25.6\n"), 0644)

	mods, err := Modules(dir, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mods) != 1 {
		t.Fatalf("expected 1, got %d", len(mods))
	}
	if mods[0].ModPath != "test" {
		t.Errorf("ModPath = %q", mods[0].ModPath)
	}
}

func TestModules_Recursive(t *testing.T) {
	root := t.TempDir()

	// Create 3 modules
	for _, sub := range []string{"svc-a", "svc-b", "lib"} {
		dir := filepath.Join(root, sub)
		os.MkdirAll(dir, 0755)
		os.WriteFile(filepath.Join(dir, "go.mod"),
			[]byte("module example.com/"+sub+"\n\ngo 1.25.6\n"), 0644)
	}

	mods, err := Modules(root, true, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mods) != 3 {
		t.Fatalf("expected 3, got %d", len(mods))
	}
}

func TestModules_RecursiveWithExcludes(t *testing.T) {
	root := t.TempDir()

	for _, sub := range []string{"svc-a", "vendor", "_test_plugin"} {
		dir := filepath.Join(root, sub)
		os.MkdirAll(dir, 0755)
		os.WriteFile(filepath.Join(dir, "go.mod"),
			[]byte("module example.com/"+sub+"\n\ngo 1.25.6\n"), 0644)
	}

	mods, err := Modules(root, true, []string{"_test_plugin"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// vendor is always excluded, _test_plugin excluded by flag => only svc-a
	if len(mods) != 1 {
		t.Fatalf("expected 1, got %d", len(mods))
	}
	if mods[0].ModPath != "example.com/svc-a" {
		t.Errorf("ModPath = %q", mods[0].ModPath)
	}
}
