package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/phanitejak/govulnfix/internal/model"
)

type govulncheckScanner struct{}

func (g *govulncheckScanner) Name() string        { return "govulncheck" }
func (g *govulncheckScanner) Available() bool      { return LookPath("govulncheck") != "" }
func (g *govulncheckScanner) InstallHint() string  { return "go install golang.org/x/vuln/cmd/govulncheck@latest" }

func (g *govulncheckScanner) Scan(modDir string) ([]model.Vulnerability, error) {
	bin := LookPath("govulncheck")
	cmd := exec.Command(bin, "-format", "json", "./...")
	cmd.Dir = modDir
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() != 3 && len(out) == 0 {
				return nil, fmt.Errorf("govulncheck failed: %s", exitErr.Stderr)
			}
		} else {
			return nil, fmt.Errorf("govulncheck failed: %w", err)
		}
	}
	return parseGovulncheck(out)
}

// NDJSON message types
type gvcMessage struct {
	OSV     *gvcOSV     `json:"osv,omitempty"`
	Finding *gvcFinding `json:"finding,omitempty"`
}

type gvcOSV struct {
	ID       string        `json:"id"`
	Aliases  []string      `json:"aliases,omitempty"`
	Summary  string        `json:"summary,omitempty"`
	Affected []gvcAffected `json:"affected,omitempty"`
}

type gvcAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Events []struct {
			Fixed string `json:"fixed,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
}

type gvcFinding struct {
	OSV          string     `json:"osv"`
	FixedVersion string     `json:"fixed_version,omitempty"`
	Trace        []gvcFrame `json:"trace,omitempty"`
}

type gvcFrame struct {
	Module   string `json:"module,omitempty"`
	Version  string `json:"version,omitempty"`
	Package  string `json:"package,omitempty"`
	Function string `json:"function,omitempty"`
}

func parseGovulncheck(data []byte) ([]model.Vulnerability, error) {
	osvMap := make(map[string]*gvcOSV)
	var findings []gvcFinding

	decoder := json.NewDecoder(bytes.NewReader(data))
	for decoder.More() {
		var msg gvcMessage
		if err := decoder.Decode(&msg); err != nil {
			continue
		}
		if msg.OSV != nil {
			osvMap[msg.OSV.ID] = msg.OSV
		}
		if msg.Finding != nil {
			findings = append(findings, *msg.Finding)
		}
	}

	type findingKey struct {
		osvID  string
		module string
	}
	seen := make(map[findingKey]*gvcFinding)
	for i := range findings {
		f := &findings[i]
		mod := ""
		if len(f.Trace) > 0 {
			mod = f.Trace[0].Module
		}
		key := findingKey{f.OSV, mod}
		if existing, ok := seen[key]; ok {
			if f.FixedVersion > existing.FixedVersion {
				seen[key] = f
			}
		} else {
			seen[key] = f
		}
	}

	var vulns []model.Vulnerability
	for _, f := range seen {
		osv := osvMap[f.OSV]
		if osv == nil {
			continue
		}
		v := model.Vulnerability{
			ID:           osv.ID,
			Aliases:      osv.Aliases,
			Summary:      osv.Summary,
			FixedVersion: f.FixedVersion,
			Scanners:     []string{"govulncheck"},
		}
		if len(f.Trace) > 0 {
			v.Package = f.Trace[0].Module
			v.CurVersion = f.Trace[0].Version
			v.IsStdlib = f.Trace[0].Module == "stdlib" || f.Trace[0].Module == "toolchain"
		}
		vulns = append(vulns, v)
	}
	return vulns, nil
}
