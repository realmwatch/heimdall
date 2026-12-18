// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/report"
)

// relVerView is a version with its release tooltip ("relver" in
// partials.html): when it came out, the newest release in its branch, and
// whether it's new or behind (report.Release).
type relVerView struct {
	Label  string   // the version as shown
	Lines  []string // the tooltip; none means a plain version
	Marker string   // "new", "behind" or ""
	MarkerTitle,
	Class, ID string
}

// relVer builds a version's tooltip. product is its display name ("PHP");
// life its branch's support, if known; note an extra line (a runtime's
// status note).
func relVer(label string, rel *report.Release, life *report.Lifecycle, product, note, class string) relVerView {
	v := relVerView{Label: label, Class: class, Marker: rel.Marker()}
	v.Lines = relLines(label, rel, life, product)
	if note != "" {
		v.Lines = append(v.Lines, note)
	}
	switch v.Marker {
	case "new":
		v.MarkerTitle = "The newest " + rel.Branch + " release, out " + dayText(rel.Released) + ": less than 14 days ago"
	case "behind":
		if rel.Behind > 0 {
			v.MarkerTitle = fmt.Sprintf("%s newer in %s; latest %s", plural(rel.Behind, "release", "releases"), rel.Branch, rel.Latest)
		} else {
			v.MarkerTitle = "A newer " + rel.Branch + " release is out: " + rel.Latest
		}
	}
	if len(v.Lines) > 0 {
		sum := sha256.Sum256([]byte(product + "\x00" + label + "\x00" + strings.Join(v.Lines, "\x00")))
		v.ID = "rel-" + hex.EncodeToString(sum[:6])
	}
	return v
}

func dayText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return asDay(*t).Format("Jan 2, 2006")
}

// relLines are the tooltip's lines: nil when nothing is known.
func relLines(label string, rel *report.Release, life *report.Lifecycle, product string) []string {
	var out []string
	if rel != nil {
		name := strings.TrimSpace(product + " " + label)
		if rel.OS {
			if rel.Released != nil {
				out = append(out, name+" came out "+dayText(rel.Released))
			}
			if rel.Latest != "" {
				l := "Latest point release: " + rel.Latest
				if rel.LatestDate != nil {
					l += ", " + dayText(rel.LatestDate)
				}
				out = append(out, l)
				out = append(out, "Point releases only refresh the install images: packages update on their own")
			}
		} else {
			if rel.Released != nil {
				out = append(out, name+" came out "+dayText(rel.Released))
			} else {
				out = append(out, name+": release date unknown")
			}
			latest := rel.Latest
			if rel.LatestDate != nil {
				latest += ", " + dayText(rel.LatestDate)
			}
			switch {
			case rel.Newest && rel.New:
				out = append(out, "The newest "+rel.Branch+" release: new in the last 14 days")
			case rel.Newest:
				out = append(out, "The newest "+rel.Branch+" release")
			case rel.Behind > 0:
				out = append(out, fmt.Sprintf("%s behind: latest %s is %s", plural(rel.Behind, "release", "releases"), rel.Branch, latest))
			case rel.Behind < 0:
				out = append(out, "Behind: latest "+rel.Branch+" is "+latest)
			}
			if rel.DistroBuild != "" {
				out = append(out, rel.DistroBuild+" builds it and backports fixes without changing the upstream version, so this says little about how patched it is: pending updates do")
			}
		}
	}
	if life != nil && life.Known {
		switch {
		case life.EOL && life.EOLDate != nil:
			out = append(out, "End of life since "+dayText(life.EOLDate))
		case life.EOL:
			out = append(out, "End of life")
		case life.EOLDate != nil:
			out = append(out, "Supported until "+dayText(life.EOLDate))
		}
	}
	return out
}

// rtLabel is a runtime's display name ("PHP" for php).
func rtLabel(name string) string {
	for _, c := range inventoryCols {
		if c.Name == name {
			return c.Label
		}
	}
	return name
}
