package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/phanitejak/govulnfix/internal/model"
)

type osvScanner struct{}

func (o *osvScanner) Name() string        { return "osv-scanner" }
func (o *osvScanner) Available() bool      { return LookPath("osv-scanner") != "" }
func (o *osvScanner) InstallHint() string  { return "go install github.com/google/osv-scanner/cmd/osv-scanner@latest" }

func (o *osvScanner) Scan(modDir string) ([]model.Vulnerability, error) {
	bin := LookPath("osv-scanner")
	cmd := exec.Command(bin, "scan", "--format", "json", modDir)
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if len(out) == 0 {
				return nil, fmt.Errorf("osv-scanner failed: %s", exitErr.Stderr)
			}
		} else {
			return nil, fmt.Errorf("osv-scanner failed: %w", err)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return parseOSVScanner(out)
}

type osvOutput struct {
	Results []osvResult `json:"results"`
}

type osvResult struct {
	Source struct {
		Path string `json:"path"`
		Type string `json:"type"`
	} `json:"source"`
	Packages []osvPackage `json:"packages"`
}

type osvPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []osvVuln  `json:"vulnerabilities"`
	Groups          []osvGroup `json:"groups"`
}

type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type osvGroup struct {
	IDs     []string `json:"ids"`
	Aliases []string `json:"aliases"`
}

func parseOSVScanner(data []byte) ([]model.Vulnerability, error) {
	var output osvOutput
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, fmt.Errorf("failed to parse osv-scanner output: %w", err)
	}

	var vulns []model.Vulnerability
	for _, result := range output.Results {
		for _, pkg := range result.Packages {
			if pkg.Package.Ecosystem != "Go" {
				continue
			}
			for _, v := range pkg.Vulnerabilities {
				vuln := model.Vulnerability{
					ID:         v.ID,
					Aliases:    v.Aliases,
					Summary:    v.Summary,
					Package:    pkg.Package.Name,
					CurVersion: pkg.Package.Version,
					IsStdlib:   pkg.Package.Name == "stdlib" || pkg.Package.Name == "toolchain",
					Scanners:   []string{"osv-scanner"},
				}
				for _, aff := range v.Affected {
					if aff.Package.Ecosystem != "Go" {
						continue
					}
					for _, r := range aff.Ranges {
						for _, ev := range r.Events {
							if ev.Fixed != "" {
								vuln.FixedVersion = ev.Fixed
							}
						}
					}
				}
				vulns = append(vulns, vuln)
			}
		}
	}
	return vulns, nil
}
