// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"regexp"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/feeds/eol"
	"github.com/realmwatch/heimdall/internal/feeds/php"
	"github.com/realmwatch/heimdall/internal/store"
)

// NewFor is how long a release counts as new: a host running its
// branch's newest release, out less than this long, is marked "new".
const NewFor = 14 * 24 * time.Hour

// Release says how new a runtime's (or the OS's) version is: when it came
// out, the newest release in its branch, and how many releases are newer
// (docs/inventory.md). Dates come from the project's own release list
// (php.net, nodejs.org, python.org) where the hub has one, and otherwise
// from endoflife.date, which dates only each branch's first and latest
// release.
type Release struct {
	Branch     string     `json:"branch"`             // "8.3", "20", "22.04"
	Released   *time.Time `json:"released,omitempty"` // when this version came out; nil if unknown
	Latest     string     `json:"latest,omitempty"`   // newest release in Branch
	LatestDate *time.Time `json:"latest_date,omitempty"`
	// Behind is how many releases in Branch are newer than this version;
	// -1 when a newer one is out but the hub can't count them (only
	// endoflife.date's latest is known).
	Behind int  `json:"behind,omitempty"`
	Newest bool `json:"newest,omitempty"` // this is Latest (or newer)
	New    bool `json:"new,omitempty"`    // Newest, and out less than NewFor ago
	// DistroBuild names the distro that builds and patches this version
	// ("Ubuntu"): it backports fixes without changing the upstream
	// version, so the version says little about how patched it is and it
	// isn't marked behind.
	DistroBuild string `json:"distro_build,omitempty"`
	// OS: this is the OS release (Branch its cycle, Latest its newest
	// point release), which isn't marked behind: packages update
	// independently of point releases.
	OS bool `json:"os,omitempty"`
}

// Marker is the version's visible flag: "new", "behind" or "".
func (r *Release) Marker() string {
	switch {
	case r == nil || r.DistroBuild != "":
		return ""
	case r.New:
		return "new"
	case r.Behind != 0 && !r.OS:
		return "behind"
	}
	return ""
}

// releaseData loads what Release needs, once per product per report.
type releaseData struct {
	cycles func(product string) ([]eol.Cycle, error)
	dates  func(product string) ([]store.ReleaseDate, error)
	now    time.Time
}

// runtime is the Release of a runtime's version, or nil when the hub
// knows nothing about its branch.
func (d releaseData) runtime(product, ver, distro string) (*Release, error) {
	branch, ok := eol.RuntimeCycle(product, ver)
	if !ok {
		return nil, nil
	}
	r := &Release{Branch: branch, DistroBuild: distro}
	dates, err := d.dates(product)
	if err != nil {
		return nil, err
	}
	for _, rd := range dates {
		if b, ok := eol.RuntimeCycle(product, rd.Version); !ok || b != branch {
			continue
		}
		t := rd.Released
		if rd.Version == ver {
			r.Released = &t
		}
		if newerVersion(rd.Version, ver) {
			r.Behind++
		}
		if r.Latest == "" || newerVersion(rd.Version, r.Latest) {
			r.Latest, r.LatestDate = rd.Version, &t
		}
	}
	cs, err := d.cycles(product)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.Cycle != branch || c.Latest == "" {
			continue
		}
		// endoflife.date can lag the project's list, or be all there is.
		if r.Latest == "" || newerVersion(c.Latest, r.Latest) {
			r.Latest, r.LatestDate = c.Latest, c.LatestDate
			if newerVersion(c.Latest, ver) && r.Behind == 0 {
				r.Behind = -1
			}
		}
		if c.Latest == ver && r.Released == nil {
			r.Released = c.LatestDate
		}
	}
	if r.Latest == "" && r.Released == nil {
		return nil, nil
	}
	r.Newest = r.Latest != "" && !newerVersion(r.Latest, ver)
	if r.Newest {
		r.Behind = 0
		if r.Released != nil && d.now.Sub(*r.Released) < NewFor {
			r.New = true
		}
	}
	return r, nil
}

// pointRe finds a point release in an os-release PRETTY_NAME ("Ubuntu
// 22.04.5 LTS").
var pointRe = regexp.MustCompile(`\b[0-9]+\.[0-9]+(\.[0-9]+)+\b`)

// os is the Release of the host's OS: its cycle's release date and newest
// point release. Branch is the cycle; nil when endoflife.date doesn't
// know it.
func (d releaseData) os(product, cycle, pretty string) (*Release, error) {
	cs, err := d.cycles(product)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.Cycle != cycle {
			continue
		}
		r := &Release{Branch: cycle, OS: true, Released: c.ReleaseDate, Latest: c.Latest, LatestDate: c.LatestDate}
		if p := pointRe.FindString(pretty); p != "" && strings.HasPrefix(p, cycle+".") && r.Latest != "" {
			r.Newest = !newerVersion(r.Latest, p)
		}
		if r.Released != nil && d.now.Sub(*r.Released) < NewFor {
			r.New = true
		}
		if r.Released == nil && r.Latest == "" {
			return nil, nil
		}
		return r, nil
	}
	return nil, nil
}

// releaseDistro is the distro whose build a runtime is, for its Release,
// or "": a package from the distro's own archive (no third-party origin)
// that isn't a known upstream build. Binaries outside the package manager
// (Node.js in /opt or nvm) are upstream's.
func releaseDistro(rt Runtime, pkgVersion map[string]string, origins map[string]string, ecosystem string) string {
	if rt.DistroBuild != "" {
		return rt.DistroBuild
	}
	if rt.Package == "" || origins[rt.Package] != "" {
		return ""
	}
	v := pkgVersion[rt.Package]
	switch rt.Name {
	case eol.ProductPHP:
		if php.IsSuryBuild(v) {
			return ""
		}
	case eol.ProductNodeJS:
		if strings.Contains(v, "nodesource") {
			return ""
		}
	case eol.ProductApache:
	default:
		return ""
	}
	distro, _, _ := strings.Cut(ecosystem, ":")
	if distro == "" {
		distro = "the distro"
	}
	return distro
}
