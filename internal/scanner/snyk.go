package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/phanitejak/govulnfix/internal/model"
)

type snykScanner struct{}

func (s *snykScanner) Name() string        { return "snyk" }
func (s *snykScanner) Available() bool      { return LookPath("snyk") != "" }
func (s *snykScanner) InstallHint() string  { return "npm install -g snyk && snyk auth" }

func (s *snykScanner) Scan(modDir string) ([]model.Vulnerability, error) {
	cmd := exec.Command("snyk", "test", "--json")
	cmd.Dir = modDir
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if len(out) == 0 {
				return nil, fmt.Errorf("snyk failed: %s", exitErr.Stderr)
			}
		} else {
			return nil, fmt.Errorf("snyk failed: %w", err)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return parseSnyk(out)
}

type snykOutput struct {
	OK              bool       `json:"ok"`
	Vulnerabilities []snykVuln `json:"vulnerabilities"`
	PackageManager  string     `json:"packageManager"`
}

type snykVuln struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	ModuleName  string `json:"moduleName"`
	PackageName string `json:"packageName"`
	Version     string `json:"version"`
	Language    string `json:"language"`
	Severity    string `json:"severity"`
	Identifiers struct {
		CVE  []string `json:"CVE"`
		CWE  []string `json:"CWE"`
		GHSA []string `json:"GHSA"`
	} `json:"identifiers"`
	FixedIn     []string `json:"fixedIn"`
	UpgradePath []any    `json:"upgradePath"`
}

func parseSnyk(data []byte) ([]model.Vulnerability, error) {
	var output snykOutput
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, fmt.Errorf("failed to parse snyk output: %w", err)
	}

	if output.PackageManager != "gomodules" {
		return nil, nil
	}

	var vulns []model.Vulnerability
	for _, sv := range output.Vulnerabilities {
		if sv.Language != "golang" {
			continue
		}
		var aliases []string
		aliases = append(aliases, sv.Identifiers.CVE...)
		aliases = append(aliases, sv.Identifiers.GHSA...)

		fixedVer := ""
		if len(sv.FixedIn) > 0 {
			fixedVer = sv.FixedIn[0]
		}
		vulns = append(vulns, model.Vulnerability{
			ID:           sv.ID,
			Aliases:      aliases,
			Summary:      sv.Title,
			Package:      sv.ModuleName,
			CurVersion:   sv.Version,
			FixedVersion: fixedVer,
			IsStdlib:     false,
			Scanners:     []string{"snyk"},
		})
	}
	return vulns, nil
}
