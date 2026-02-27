// Package goversion checks for the latest Go patch releases.
package goversion

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/phanitejak/govulnfix/internal/model"
)

var (
	releasesOnce sync.Once
	releases     []release
	releasesErr  error
)

type release struct {
	Version string `json:"version"`
	Stable  bool   `json:"stable"`
}

func fetchReleases() ([]release, error) {
	releasesOnce.Do(func() {
		resp, err := http.Get("https://go.dev/dl/?mode=json")
		if err != nil {
			releasesErr = fmt.Errorf("failed to fetch Go releases: %w", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			releasesErr = fmt.Errorf("go.dev returned status %d", resp.StatusCode)
			return
		}
		if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
			releasesErr = fmt.Errorf("failed to parse Go releases: %w", err)
		}
	})
	return releases, releasesErr
}

// LatestPatchFor finds the latest stable patch release for a given Go minor version.
func LatestPatchFor(goVer string) (string, error) {
	rels, err := fetchReleases()
	if err != nil {
		return "", err
	}

	parts := strings.SplitN(goVer, ".", 3)
	if len(parts) < 2 {
		return "", fmt.Errorf("invalid go version: %s", goVer)
	}
	minor := parts[0] + "." + parts[1]

	for _, r := range rels {
		if !r.Stable {
			continue
		}
		ver := strings.TrimPrefix(r.Version, "go")
		if strings.HasPrefix(ver, minor+".") || ver == minor {
			return ver, nil
		}
	}
	return "", fmt.Errorf("no stable release found for Go %s", minor)
}

// EnrichResults populates GoOutdated and LatestGoPatch on each ScanResult.
func EnrichResults(results []model.ScanResult) {
	for i := range results {
		r := &results[i]
		if r.Module.GoVer == "" {
			continue
		}
		latest, err := LatestPatchFor(r.Module.GoVer)
		if err != nil {
			continue
		}
		r.LatestGoPatch = latest
		r.GoOutdated = model.CompareVersions(r.Module.GoVer, latest) < 0
	}
}
