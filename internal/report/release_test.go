// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/feeds/eol"
	"github.com/realmwatch/heimdall/internal/store"
)

// day is date's value.
func day(s string) time.Time { return *date(s) }

func testReleaseData(now string) releaseData {
	dates := map[string][]store.ReleaseDate{
		"php": {
			{Version: "8.3.12", Released: day("2024-09-26")},
			{Version: "8.3.13", Released: day("2024-10-24")},
			{Version: "8.3.14", Released: day("2024-11-21")},
			{Version: "8.2.26", Released: day("2024-11-21")},
		},
	}
	cycles := map[string][]eol.Cycle{
		"php":    {{Cycle: "8.3", Latest: "8.3.13", LatestDate: date("2024-10-24")}}, // lags php.net
		"nginx":  {{Cycle: "1.26", Latest: "1.26.2", LatestDate: date("2024-08-14")}},
		"ubuntu": {{Cycle: "24.04", ReleaseDate: date("2024-04-25"), Latest: "24.04.1", LatestDate: date("2024-08-29")}},
	}
	return releaseData{now: day(now),
		cycles: func(p string) ([]eol.Cycle, error) { return cycles[p], nil },
		dates:  func(p string) ([]store.ReleaseDate, error) { return dates[p], nil }}
}

func TestRuntimeRelease(t *testing.T) {
	d := testReleaseData("2024-11-30")
	for _, tc := range []struct {
		product, ver, distro string
		released, latest     string
		behind               int
		newest, isNew        bool
		marker               string
	}{
		// php.net dates every release: two newer than 8.3.12.
		{"php", "8.3.12", "", "2024-09-26", "8.3.14", 2, false, false, "behind"},
		// The newest, out 9 days ago: new.
		{"php", "8.3.14", "", "2024-11-21", "8.3.14", 0, true, true, "new"},
		// Ubuntu's build: the upstream version understates it, no marker.
		{"php", "8.3.12", "Ubuntu", "2024-09-26", "8.3.14", 2, false, false, ""},
		// Only endoflife.date's latest: newer is out, count unknown.
		{"nginx", "1.26.0", "", "", "1.26.2", -1, false, false, "behind"},
		{"nginx", "1.26.2", "", "2024-08-14", "1.26.2", 0, true, false, ""},
	} {
		r, err := d.runtime(tc.product, tc.ver, tc.distro)
		if err != nil || r == nil {
			t.Fatalf("%s %s: %v %v", tc.product, tc.ver, r, err)
		}
		got := ""
		if r.Released != nil {
			got = r.Released.Format(time.DateOnly)
		}
		if got != tc.released || r.Latest != tc.latest || r.Behind != tc.behind || r.Newest != tc.newest ||
			r.New != tc.isNew || r.Marker() != tc.marker || r.DistroBuild != tc.distro {
			t.Errorf("%s %s (%q) = %+v released %s marker %q", tc.product, tc.ver, tc.distro, r, got, r.Marker())
		}
	}
	// Out more than NewFor ago: newest but not new.
	if r, _ := testReleaseData("2025-01-30").runtime("php", "8.3.14", ""); !r.Newest || r.New || r.Marker() != "" {
		t.Errorf("old newest = %+v", r)
	}
	// Nothing known: no Release.
	if r, _ := d.runtime("python", "3.12.1", ""); r != nil {
		t.Errorf("unknown branch = %+v", r)
	}
}

func TestOSRelease(t *testing.T) {
	r, err := testReleaseData("2024-05-01").os("ubuntu", "24.04", "Ubuntu 24.04.1 LTS")
	if err != nil || r == nil || !r.OS || !r.Newest || !r.New || r.Latest != "24.04.1" || r.Released == nil {
		t.Fatalf("24.04 = %+v, %v", r, err)
	}
	r, _ = testReleaseData("2025-01-01").os("ubuntu", "24.04", "Ubuntu 24.04 LTS")
	if r.Newest || r.New || r.Marker() != "" { // no point release named; the OS is never "behind"
		t.Errorf("24.04 = %+v marker %q", r, r.Marker())
	}
	if r, _ := testReleaseData("2025-01-01").os("ubuntu", "22.04", ""); r != nil {
		t.Errorf("unknown cycle = %+v", r)
	}
}

func TestReleaseDistro(t *testing.T) {
	vers := map[string]string{
		"php8.1-cli": "8.1.2-1ubuntu2.20", "php8.3-cli": "8.3.14-1+ubuntu22.04.1+deb.sury.org+1",
		"nodejs": "20.11.1-1nodesource1", "apache2": "2.4.52-1ubuntu4.12",
	}
	for _, tc := range []struct {
		rt      Runtime
		origins map[string]string
		want    string
	}{
		{Runtime{Name: "php", Package: "php8.1-cli"}, nil, "Ubuntu"},
		{Runtime{Name: "php", Package: "php8.3-cli"}, nil, ""},                                     // Surý's build
		{Runtime{Name: "php", Package: "php8.1-cli"}, map[string]string{"php8.1-cli": "acme"}, ""}, // a third-party repository
		{Runtime{Name: "nodejs", Package: "nodejs"}, nil, ""},                                      // NodeSource
		{Runtime{Name: "nodejs", Path: "/opt/node/20/bin/node"}, nil, ""},                          // not a package
		{Runtime{Name: "apache-http-server", Package: "apache2"}, nil, "Ubuntu"},
		{Runtime{Name: "nginx", Package: "nginx", DistroBuild: "Ubuntu"}, nil, "Ubuntu"},
		{Runtime{Name: "nginx", Package: "nginx"}, nil, ""}, // nginx.org's (report.Build decides)
	} {
		if got := releaseDistro(tc.rt, vers, tc.origins, "Ubuntu:22.04"); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.rt, got, tc.want)
		}
	}
}
