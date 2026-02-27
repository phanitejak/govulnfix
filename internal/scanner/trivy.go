package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/phanitejak/govulnfix/internal/model"
)

type trivyScanner struct{}

func (t *trivyScanner) Name() string        { return "trivy" }
func (t *trivyScanner) Available() bool      { return LookPath("trivy") != "" }
func (t *trivyScanner) InstallHint() string  { return "See https://aquasecurity.github.io/trivy/latest/getting-started/installation/" }

func (t *trivyScanner) Scan(modDir string) ([]model.Vulnerability, error) {
	cmd := exec.Command("trivy", "fs", "--format", "json", "--scanners", "vuln", modDir)
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if len(out) == 0 {
				return nil, fmt.Errorf("trivy failed: %s", exitErr.Stderr)
			}
		} else {
			return nil, fmt.Errorf("trivy failed: %w", err)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return parseTrivy(out)
}

type trivyReport struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target          string      `json:"Target"`
	Class           string      `json:"Class"`
	Type            string      `json:"Type"`
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
}

type trivyVuln struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Status           string   `json:"Status"`
	Title            string   `json:"Title"`
	Severity         string   `json:"Severity"`
	VendorIDs        []string `json:"VendorIDs,omitempty"`
}

func parseTrivy(data []byte) ([]model.Vulnerability, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse trivy output: %w", err)
	}

	var vulns []model.Vulnerability
	for _, result := range report.Results {
		if result.Type != "gomod" {
			continue
		}
		for _, tv := range result.Vulnerabilities {
			vulns = append(vulns, model.Vulnerability{
				ID:           tv.VulnerabilityID,
				Aliases:      tv.VendorIDs,
				Summary:      tv.Title,
				Package:      tv.PkgName,
				CurVersion:   tv.InstalledVersion,
				FixedVersion: tv.FixedVersion,
				IsStdlib:     tv.PkgName == "stdlib" || tv.PkgName == "toolchain",
				Scanners:     []string{"trivy"},
			})
		}
	}
	return vulns, nil
}
