package model

import "testing"

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.25.6", "1.25.7", -1},
		{"1.25.7", "1.25.7", 0},
		{"1.25.7", "1.25.6", 1},
		{"1.26.0", "1.25.7", 1},
		{"1.23.12", "1.25.6", -1},
		{"1.22.7", "1.23.12", -1},
		{"2.0.0", "1.99.99", 1},
		{"1.25", "1.25.0", 0},
		// With prefixes
		{"v1.2.3", "1.2.3", 0},
		{"go1.25.6", "1.25.6", 0},
	}

	for _, tt := range tests {
		got := CompareVersions(tt.a, tt.b)
		if got != tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestArrayFlag(t *testing.T) {
	var f ArrayFlag
	if f.String() != "" {
		t.Errorf("String() = %q, want empty", f.String())
	}
	f.Set("go=1.25.7")
	f.Set("golang.org/x/crypto@v0.45.0")
	if len(f) != 2 {
		t.Fatalf("len = %d, want 2", len(f))
	}
	if f[0] != "go=1.25.7" {
		t.Errorf("f[0] = %q", f[0])
	}
	if f[1] != "golang.org/x/crypto@v0.45.0" {
		t.Errorf("f[1] = %q", f[1])
	}
}
