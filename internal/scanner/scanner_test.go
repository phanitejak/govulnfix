package scanner

import (
	"testing"

	"github.com/phanitejak/govulnfix/internal/model"
)

func TestMergeVulns_Empty(t *testing.T) {
	result := MergeVulns(nil)
	if result != nil {
		t.Errorf("expected nil, got %v", result)
	}
}

func TestMergeVulns_NoDuplicates(t *testing.T) {
	vulns := []model.Vulnerability{
		{ID: "CVE-1", Aliases: []string{"CVE-1"}, Summary: "first", Package: "pkg-a", Scanners: []string{"govulncheck"}},
		{ID: "CVE-2", Aliases: []string{"CVE-2"}, Summary: "second", Package: "pkg-b", Scanners: []string{"trivy"}},
	}
	result := MergeVulns(vulns)
	if len(result) != 2 {
		t.Fatalf("expected 2, got %d", len(result))
	}
}

func TestMergeVulns_DeduplicateByAlias(t *testing.T) {
	vulns := []model.Vulnerability{
		{ID: "GO-2025-1234", Aliases: []string{"GO-2025-1234", "CVE-2025-99999"}, Summary: "from govulncheck", Package: "golang.org/x/net", CurVersion: "v0.34.0", FixedVersion: "v0.45.0", Scanners: []string{"govulncheck"}},
		{ID: "CVE-2025-99999", Aliases: []string{"CVE-2025-99999", "GHSA-xxxx-yyyy"}, Summary: "from trivy", Package: "golang.org/x/net", CurVersion: "0.34.0", Scanners: []string{"trivy"}},
	}
	result := MergeVulns(vulns)
	if len(result) != 1 {
		t.Fatalf("expected 1 merged, got %d", len(result))
	}
	v := result[0]
	// Should have both scanners
	scanners := make(map[string]bool)
	for _, s := range v.Scanners {
		scanners[s] = true
	}
	if !scanners["govulncheck"] || !scanners["trivy"] {
		t.Errorf("expected both scanners, got %v", v.Scanners)
	}
	// Should have all IDs in aliases
	ids := make(map[string]bool)
	for _, a := range v.Aliases {
		ids[a] = true
	}
	if !ids["GO-2025-1234"] || !ids["CVE-2025-99999"] || !ids["GHSA-xxxx-yyyy"] {
		t.Errorf("missing aliases, got %v", v.Aliases)
	}
	// Should keep non-empty fixed version
	if v.FixedVersion != "v0.45.0" {
		t.Errorf("FixedVersion = %q, want v0.45.0", v.FixedVersion)
	}
}

func TestMergeVulns_ThreeScannersSameVuln(t *testing.T) {
	vulns := []model.Vulnerability{
		{ID: "GO-2025-100", Aliases: []string{"GO-2025-100", "CVE-2025-100"}, Summary: "a", Scanners: []string{"govulncheck"}},
		{ID: "CVE-2025-100", Aliases: []string{"CVE-2025-100"}, Summary: "b", Scanners: []string{"trivy"}},
		{ID: "SNYK-GOLANG-100", Aliases: []string{"CVE-2025-100", "GHSA-abcd"}, Summary: "c", Scanners: []string{"snyk"}},
	}
	result := MergeVulns(vulns)
	if len(result) != 1 {
		t.Fatalf("expected 1, got %d", len(result))
	}
	if len(result[0].Scanners) != 3 {
		t.Errorf("expected 3 scanners, got %v", result[0].Scanners)
	}
}

func TestParseGovulncheck(t *testing.T) {
	// Minimal govulncheck NDJSON output
	data := []byte(`{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.0.0"}}
{"osv":{"id":"GO-2025-1234","aliases":["CVE-2025-12345"],"summary":"Test vuln in x/net","affected":[{"package":{"name":"golang.org/x/net","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.45.0"}]}]}]}}
{"finding":{"osv":"GO-2025-1234","fixed_version":"0.45.0","trace":[{"module":"golang.org/x/net","version":"v0.34.0","package":"golang.org/x/net/http2"}]}}
`)

	vulns, err := parseGovulncheck(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(vulns))
	}
	v := vulns[0]
	if v.ID != "GO-2025-1234" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.Package != "golang.org/x/net" {
		t.Errorf("Package = %q", v.Package)
	}
	if v.CurVersion != "v0.34.0" {
		t.Errorf("CurVersion = %q", v.CurVersion)
	}
	if v.FixedVersion != "0.45.0" {
		t.Errorf("FixedVersion = %q", v.FixedVersion)
	}
	if v.IsStdlib {
		t.Error("expected IsStdlib=false")
	}
}

func TestParseGovulncheck_Stdlib(t *testing.T) {
	data := []byte(`{"osv":{"id":"GO-2025-9999","aliases":["CVE-2025-68121"],"summary":"TLS vuln"}}
{"finding":{"osv":"GO-2025-9999","fixed_version":"1.25.7","trace":[{"module":"stdlib","version":"1.25.6","package":"crypto/tls"}]}}
`)
	vulns, err := parseGovulncheck(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	if !vulns[0].IsStdlib {
		t.Error("expected IsStdlib=true for stdlib module")
	}
}

func TestParseGovulncheck_NoFindings(t *testing.T) {
	data := []byte(`{"config":{"protocol_version":"v1.0.0"}}
`)
	vulns, err := parseGovulncheck(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0, got %d", len(vulns))
	}
}

func TestParseOSVScanner(t *testing.T) {
	data := []byte(`{
  "results": [{
    "source": {"path": "/tmp/go.mod", "type": "lockfile"},
    "packages": [{
      "package": {"name": "golang.org/x/crypto", "version": "0.34.0", "ecosystem": "Go"},
      "vulnerabilities": [{
        "id": "GHSA-abcd-1234-efgh",
        "aliases": ["CVE-2025-47913"],
        "summary": "Panic in SSH",
        "affected": [{
          "package": {"ecosystem": "Go", "name": "golang.org/x/crypto"},
          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.45.0"}]}]
        }]
      }],
      "groups": [{"ids": ["GHSA-abcd-1234-efgh"], "aliases": ["CVE-2025-47913"]}]
    }]
  }]
}`)

	vulns, err := parseOSVScanner(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	v := vulns[0]
	if v.Package != "golang.org/x/crypto" {
		t.Errorf("Package = %q", v.Package)
	}
	if v.CurVersion != "0.34.0" {
		t.Errorf("CurVersion = %q", v.CurVersion)
	}
	if v.FixedVersion != "0.45.0" {
		t.Errorf("FixedVersion = %q", v.FixedVersion)
	}
	if v.Scanners[0] != "osv-scanner" {
		t.Errorf("Scanner = %q", v.Scanners[0])
	}
}

func TestParseOSVScanner_SkipsNonGo(t *testing.T) {
	data := []byte(`{"results":[{"source":{"path":"/tmp"},"packages":[{
		"package":{"name":"lodash","version":"4.17.20","ecosystem":"npm"},
		"vulnerabilities":[{"id":"GHSA-1","summary":"js vuln"}]
	}]}]}`)
	vulns, err := parseOSVScanner(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0 Go vulns, got %d", len(vulns))
	}
}

func TestParseTrivy(t *testing.T) {
	data := []byte(`{
  "Results": [{
    "Target": "go.mod",
    "Class": "lang-pkgs",
    "Type": "gomod",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2025-47911",
      "PkgName": "golang.org/x/net",
      "InstalledVersion": "0.34.0",
      "FixedVersion": "0.45.0",
      "Status": "fixed",
      "Title": "HTTP/2 denial of service",
      "Severity": "HIGH"
    }]
  }]
}`)

	vulns, err := parseTrivy(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	v := vulns[0]
	if v.ID != "CVE-2025-47911" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.Package != "golang.org/x/net" {
		t.Errorf("Package = %q", v.Package)
	}
	if v.FixedVersion != "0.45.0" {
		t.Errorf("FixedVersion = %q", v.FixedVersion)
	}
	if v.Scanners[0] != "trivy" {
		t.Errorf("Scanner = %q", v.Scanners[0])
	}
}

func TestParseTrivy_SkipsNonGomod(t *testing.T) {
	data := []byte(`{"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[{
		"VulnerabilityID":"CVE-9999","PkgName":"lodash","InstalledVersion":"4.17.20","Title":"js vuln"
	}]}]}`)
	vulns, err := parseTrivy(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0, got %d", len(vulns))
	}
}

func TestParseSnyk(t *testing.T) {
	data := []byte(`{
  "ok": false,
  "vulnerabilities": [{
    "id": "SNYK-GOLANG-GOLANGORGXNET-5953666",
    "title": "HTTP/2 Rapid Reset",
    "moduleName": "golang.org/x/net",
    "packageName": "golang.org/x/net",
    "version": "0.7.0",
    "language": "golang",
    "severity": "high",
    "identifiers": {"CVE": ["CVE-2023-39325"], "CWE": ["CWE-400"], "GHSA": ["GHSA-4374-p667-p6c8"]},
    "fixedIn": ["0.17.0"]
  }],
  "packageManager": "gomodules"
}`)

	vulns, err := parseSnyk(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	v := vulns[0]
	if v.ID != "SNYK-GOLANG-GOLANGORGXNET-5953666" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.Package != "golang.org/x/net" {
		t.Errorf("Package = %q", v.Package)
	}
	if v.CurVersion != "0.7.0" {
		t.Errorf("CurVersion = %q", v.CurVersion)
	}
	if v.FixedVersion != "0.17.0" {
		t.Errorf("FixedVersion = %q", v.FixedVersion)
	}
	// Check aliases include CVE and GHSA
	aliases := make(map[string]bool)
	for _, a := range v.Aliases {
		aliases[a] = true
	}
	if !aliases["CVE-2023-39325"] || !aliases["GHSA-4374-p667-p6c8"] {
		t.Errorf("aliases = %v", v.Aliases)
	}
}

func TestParseSnyk_NonGoModules(t *testing.T) {
	data := []byte(`{"ok":true,"vulnerabilities":[],"packageManager":"npm"}`)
	vulns, err := parseSnyk(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0, got %d", len(vulns))
	}
}

func TestParseSnyk_NonGolangLanguage(t *testing.T) {
	data := []byte(`{"ok":false,"vulnerabilities":[{
		"id":"SNYK-JS-1","title":"js vuln","moduleName":"lodash","version":"4.0.0",
		"language":"js","identifiers":{"CVE":["CVE-1"]},"fixedIn":["4.1.0"]
	}],"packageManager":"gomodules"}`)
	vulns, err := parseSnyk(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0, got %d", len(vulns))
	}
}

func TestParseGrype(t *testing.T) {
	data := []byte(`{
		"matches": [{
			"vulnerability": {
				"id": "CVE-2025-12345",
				"severity": "High",
				"description": "A serious vuln",
				"fix": {"versions": ["v0.10.0"], "state": "fixed"}
			},
			"relatedVulnerabilities": [
				{"id": "GHSA-xxxx-yyyy-zzzz"}
			],
			"artifact": {
				"name": "golang.org/x/crypto",
				"version": "v0.9.0",
				"type": "go-module",
				"language": "go"
			}
		}]
	}`)
	vulns, err := parseGrype(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	v := vulns[0]
	if v.ID != "CVE-2025-12345" {
		t.Errorf("ID = %q", v.ID)
	}
	if v.Package != "golang.org/x/crypto" {
		t.Errorf("Package = %q", v.Package)
	}
	if v.CurVersion != "v0.9.0" {
		t.Errorf("CurVersion = %q", v.CurVersion)
	}
	if v.FixedVersion != "v0.10.0" {
		t.Errorf("FixedVersion = %q", v.FixedVersion)
	}
	if v.Scanners[0] != "grype" {
		t.Errorf("Scanners = %v", v.Scanners)
	}
	// Check aliases include both the primary ID and the related GHSA
	aliases := make(map[string]bool)
	for _, a := range v.Aliases {
		aliases[a] = true
	}
	if !aliases["CVE-2025-12345"] || !aliases["GHSA-xxxx-yyyy-zzzz"] {
		t.Errorf("aliases = %v", v.Aliases)
	}
}

func TestParseGrype_SkipsNonGoModule(t *testing.T) {
	data := []byte(`{
		"matches": [{
			"vulnerability": {
				"id": "CVE-2025-99999",
				"severity": "Medium",
				"description": "npm vuln",
				"fix": {"versions": ["1.2.3"], "state": "fixed"}
			},
			"relatedVulnerabilities": [],
			"artifact": {
				"name": "lodash",
				"version": "4.0.0",
				"type": "npm",
				"language": "javascript"
			}
		}]
	}`)
	vulns, err := parseGrype(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected 0 (non-go-module), got %d", len(vulns))
	}
}

func TestParseGrype_NoFixAvailable(t *testing.T) {
	data := []byte(`{
		"matches": [{
			"vulnerability": {
				"id": "CVE-2025-55555",
				"severity": "Low",
				"description": "No fix yet",
				"fix": {"versions": [], "state": "not-fixed"}
			},
			"relatedVulnerabilities": [],
			"artifact": {
				"name": "example.com/pkg",
				"version": "v1.0.0",
				"type": "go-module",
				"language": "go"
			}
		}]
	}`)
	vulns, err := parseGrype(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1, got %d", len(vulns))
	}
	if vulns[0].FixedVersion != "" {
		t.Errorf("FixedVersion = %q, want empty", vulns[0].FixedVersion)
	}
}

func TestLookPath_NonExistent(t *testing.T) {
	result := LookPath("this-binary-definitely-does-not-exist-12345")
	if result != "" {
		t.Errorf("expected empty, got %q", result)
	}
}

func TestLookPath_ExistingBinary(t *testing.T) {
	// "go" should always be in PATH in our env
	result := LookPath("go")
	if result == "" {
		t.Error("expected to find 'go' binary")
	}
}
