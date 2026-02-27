package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/phanitejak/govulnfix/internal/model"
)

type grypeScanner struct{}

func (g *grypeScanner) Name() string       { return "grype" }
func (g *grypeScanner) Available() bool     { return LookPath("grype") != "" }
func (g *grypeScanner) InstallHint() string { return "curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin" }

func (g *grypeScanner) Scan(modDir string) ([]model.Vulnerability, error) {
	bin := LookPath("grype")
	cmd := exec.Command(bin, "dir:"+modDir, "-o", "json", "--by-cve")
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if len(out) == 0 {
				return nil, fmt.Errorf("grype failed: %s", exitErr.Stderr)
			}
		} else {
			return nil, fmt.Errorf("grype failed: %w", err)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return parseGrype(out)
}

type grypeDocument struct {
	Matches []grypeMatch `json:"matches"`
}

type grypeMatch struct {
	Vulnerability       grypeVuln        `json:"vulnerability"`
	RelatedVulns        []grypeRelatedVuln `json:"relatedVulnerabilities"`
	Artifact            grypeArtifact    `json:"artifact"`
}

type grypeVuln struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Fix         grypeFix `json:"fix"`
}

type grypeFix struct {
	Versions []string `json:"versions"`
	State    string   `json:"state"`
}

type grypeRelatedVuln struct {
	ID string `json:"id"`
}

type grypeArtifact struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"`
	Language string `json:"language"`
}

func parseGrype(data []byte) ([]model.Vulnerability, error) {
	var doc grypeDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse grype output: %w", err)
	}

	var vulns []model.Vulnerability
	for _, m := range doc.Matches {
		if m.Artifact.Type != "go-module" {
			continue
		}

		var aliases []string
		aliases = append(aliases, m.Vulnerability.ID)
		for _, rv := range m.RelatedVulns {
			if rv.ID != m.Vulnerability.ID {
				aliases = append(aliases, rv.ID)
			}
		}

		fixedVer := ""
		if len(m.Vulnerability.Fix.Versions) > 0 {
			fixedVer = m.Vulnerability.Fix.Versions[0]
		}

		vulns = append(vulns, model.Vulnerability{
			ID:           m.Vulnerability.ID,
			Aliases:      aliases,
			Summary:      m.Vulnerability.Description,
			Package:      m.Artifact.Name,
			CurVersion:   m.Artifact.Version,
			FixedVersion: fixedVer,
			IsStdlib:     m.Artifact.Name == "stdlib" || m.Artifact.Name == "toolchain",
			Scanners:     []string{"grype"},
		})
	}
	return vulns, nil
}
