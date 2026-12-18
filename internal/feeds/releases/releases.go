// SPDX-License-Identifier: AGPL-3.0-or-later

// Package releases reads when each version of a runtime came out, from
// the project's own release list: php.net's releases API, nodejs.org's
// dist index and python.org's downloads API. Pre-releases are left out.
//
// endoflife.date (internal/feeds/eol) only dates each cycle's first and
// latest release; these lists date every patch release, so the hub can
// say when the exact version a host runs came out and how many releases
// came after it.
package releases

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/netx"
)

// Products these lists cover, as endoflife.date slugs (eol.ProductPHP…).
const (
	ProductPHP    = "php"
	ProductNodeJS = "nodejs"
	ProductPython = "python"
)

// Products are the products Client.Product fetches.
var Products = []string{ProductNodeJS, ProductPHP, ProductPython}

// Default sources. php.net answers one major at a time.
const (
	DefaultPHPURL    = "https://www.php.net/releases/index.php?json&max=1000&version="
	DefaultNodeURL   = "https://nodejs.org/dist/index.json"
	DefaultPythonURL = "https://www.python.org/api/v2/downloads/release/?is_published=true"
)

// phpMajors are the PHP majors fetched: what servers still run.
var phpMajors = []string{"5", "7", "8"}

// maxResponse caps one response; real ones are under 400 KB.
const maxResponse = 8 << 20

// maxReleases caps one product's releases (a few hundred today).
const maxReleases = 5000

// Release is one upstream release.
type Release struct {
	Product, Version string
	Date             time.Time
}

// Client fetches release lists through the feed client.
type Client struct {
	HTTP *netx.Client
	// Base URLs, the defaults if empty (tests point them at a server).
	PHPURL, NodeURL, PythonURL string
}

var versionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// Supported reports whether Product fetches product.
func Supported(product string) bool {
	for _, p := range Products {
		if p == product {
			return true
		}
	}
	return false
}

// Product fetches every release of product. A product with no valid
// release is an error.
func (c *Client) Product(ctx context.Context, product string) ([]Release, error) {
	var out []Release
	switch product {
	case ProductPHP:
		base := or(c.PHPURL, DefaultPHPURL)
		for _, major := range phpMajors {
			raw, _, err := c.HTTP.Get(ctx, base+major, maxResponse, nil)
			if err != nil {
				return nil, fmt.Errorf("releases: php %s: %w", major, err)
			}
			rs, err := ParsePHP(raw)
			if err != nil {
				return nil, fmt.Errorf("releases: php %s: %w", major, err)
			}
			out = append(out, rs...)
		}
	case ProductNodeJS:
		raw, _, err := c.HTTP.Get(ctx, or(c.NodeURL, DefaultNodeURL), maxResponse, nil)
		if err != nil {
			return nil, fmt.Errorf("releases: nodejs: %w", err)
		}
		if out, err = ParseNode(raw); err != nil {
			return nil, fmt.Errorf("releases: nodejs: %w", err)
		}
	case ProductPython:
		raw, _, err := c.HTTP.Get(ctx, or(c.PythonURL, DefaultPythonURL), maxResponse, nil)
		if err != nil {
			return nil, fmt.Errorf("releases: python: %w", err)
		}
		if out, err = ParsePython(raw); err != nil {
			return nil, fmt.Errorf("releases: python: %w", err)
		}
	default:
		return nil, fmt.Errorf("releases: unsupported product %q", product)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("releases: %s: no valid releases", product)
	}
	if len(out) > maxReleases {
		return nil, fmt.Errorf("releases: %s: %d releases, more than %d", product, len(out), maxReleases)
	}
	return out, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// ParsePHP reads php.net's releases API (?json&version=N): an object of
// version → {date: "17 Dec 2026", …}. php.net writes the day without a
// leading zero, and once spelled a month in full ("June").
func ParsePHP(raw []byte) ([]Release, error) {
	var resp map[string]struct {
		Date string `json:"date"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	var out []Release
	for v, r := range resp {
		if !versionRe.MatchString(v) {
			continue
		}
		var d time.Time
		var err error
		for _, layout := range []string{"2 Jan 2006", "2 January 2006"} {
			if d, err = time.Parse(layout, strings.TrimSpace(r.Date)); err == nil {
				break
			}
		}
		if err != nil {
			continue
		}
		out = append(out, Release{Product: ProductPHP, Version: v, Date: d})
	}
	return out, nil
}

// ParseNode reads nodejs.org's dist index: [{version: "v20.11.1", date:
// "2024-02-14"}, …]. Versions with a suffix (nightlies, pre-releases)
// are left out.
func ParseNode(raw []byte) ([]Release, error) {
	var resp []struct {
		Version string `json:"version"`
		Date    string `json:"date"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	var out []Release
	for _, r := range resp {
		v := strings.TrimPrefix(r.Version, "v")
		if !versionRe.MatchString(v) {
			continue
		}
		d, err := time.Parse(time.DateOnly, r.Date)
		if err != nil {
			continue
		}
		out = append(out, Release{Product: ProductNodeJS, Version: v, Date: d})
	}
	return out, nil
}

// ParsePython reads python.org's downloads API: [{name: "Python 3.12.1",
// release_date: "2023-12-08T00:00:00Z", pre_release: false}, …].
func ParsePython(raw []byte) ([]Release, error) {
	var resp []struct {
		Name        string `json:"name"`
		ReleaseDate string `json:"release_date"`
		PreRelease  bool   `json:"pre_release"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	var out []Release
	for _, r := range resp {
		v, ok := strings.CutPrefix(r.Name, "Python ")
		if r.PreRelease || !ok || !versionRe.MatchString(v) {
			continue
		}
		d, err := time.Parse(time.RFC3339, r.ReleaseDate)
		if err != nil {
			continue
		}
		y, m, day := d.Date()
		out = append(out, Release{Product: ProductPython, Version: v, Date: time.Date(y, m, day, 0, 0, 0, 0, time.UTC)})
	}
	return out, nil
}
