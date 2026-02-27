package display

import (
	"testing"

	"github.com/phanitejak/govulnfix/internal/model"
)

func TestPrimaryID_PrefersCVE(t *testing.T) {
	v := model.Vulnerability{
		ID:      "GO-2025-1234",
		Aliases: []string{"GHSA-xxxx-yyyy-zzzz", "CVE-2025-12345"},
	}
	got := PrimaryID(v)
	if got != "CVE-2025-12345" {
		t.Errorf("PrimaryID = %q, want CVE-2025-12345", got)
	}
}

func TestPrimaryID_FallsBackToGHSA(t *testing.T) {
	v := model.Vulnerability{
		ID:      "GO-2025-1234",
		Aliases: []string{"GHSA-xxxx-yyyy-zzzz"},
	}
	got := PrimaryID(v)
	if got != "GHSA-xxxx-yyyy-zzzz" {
		t.Errorf("PrimaryID = %q, want GHSA-xxxx-yyyy-zzzz", got)
	}
}

func TestPrimaryID_FallsBackToRawID(t *testing.T) {
	v := model.Vulnerability{
		ID:      "GO-2025-1234",
		Aliases: nil,
	}
	got := PrimaryID(v)
	if got != "GO-2025-1234" {
		t.Errorf("PrimaryID = %q, want GO-2025-1234", got)
	}
}

func TestPrimaryID_CVEBeforeGHSA(t *testing.T) {
	// Even if GHSA appears first in the slice, CVE should win
	v := model.Vulnerability{
		ID:      "GO-2025-9999",
		Aliases: []string{"GHSA-aaaa-bbbb-cccc", "CVE-2025-99999", "GHSA-dddd-eeee-ffff"},
	}
	got := PrimaryID(v)
	if got != "CVE-2025-99999" {
		t.Errorf("PrimaryID = %q, want CVE-2025-99999", got)
	}
}

func TestPrimaryID_MultipleCVEs_ReturnsFirst(t *testing.T) {
	v := model.Vulnerability{
		ID:      "GO-2025-5555",
		Aliases: []string{"CVE-2025-11111", "CVE-2025-22222"},
	}
	got := PrimaryID(v)
	if got != "CVE-2025-11111" {
		t.Errorf("PrimaryID = %q, want CVE-2025-11111 (first CVE)", got)
	}
}

func TestPrimaryID_EmptyAliases(t *testing.T) {
	v := model.Vulnerability{
		ID:      "VULN-CUSTOM-001",
		Aliases: []string{},
	}
	got := PrimaryID(v)
	if got != "VULN-CUSTOM-001" {
		t.Errorf("PrimaryID = %q, want VULN-CUSTOM-001", got)
	}
}
