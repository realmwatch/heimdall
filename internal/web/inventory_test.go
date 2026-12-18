// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"encoding/json"
	"html"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/ingest"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
)

// seedInvHost adds org/name (Debian 12) with extra packages.
func seedInvHost(t *testing.T, e *env, org, name string, pkgs map[string]string) {
	t.Helper()
	ctx := t.Context()
	e.st.CreateOrg(ctx, "test", org, org)
	e.st.CreateEnv(ctx, "test", org, "prod", "")
	if _, _, err := e.st.AddHost(ctx, "test", org, "prod", name, nil); err != nil {
		t.Fatal(err)
	}
	host, _ := e.st.HostByName(ctx, org, name)
	raw, err := os.ReadFile("../snapshot/testdata/debian12-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	json.Unmarshal(raw, &snap)
	snap["collected_at"] = testNow.Format(time.RFC3339)
	list := snap["packages"].([]any)
	for n, v := range pkgs {
		list = append(list, map[string]any{"name": n, "version": v, "arch": "amd64", "source_name": n, "source_version": v})
	}
	snap["packages"] = list
	raw, _ = json.Marshal(snap)
	acc := ingest.Accepter{Store: e.st, Now: func() time.Time { return testNow }}
	if res, err := acc.Accept(ctx, host, "push", raw); err != nil || res.Status != http.StatusCreated {
		t.Fatalf("seed %s: %+v %v", name, res, err)
	}
}

// /inventory lists each host's versions with their release tooltips:
// new (the branch's newest, out within 14 days), behind (newer out), and
// a distro build never marked behind. A viewer sees only their orgs.
func TestInventoryPage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	ctx := t.Context()
	sury := "+deb.sury.org+1"
	seedInvHost(t, e, "acme", "web-01", map[string]string{
		"php8.3-cli": "8.3.14-1" + sury, "php8.1-cli": "8.1.31-1+deb12u1", // Surý's newest; Debian's own
	})
	seedInvHost(t, e, "globex", "web-02", map[string]string{"php8.3-cli": "8.3.12-1" + sury})
	day := func(d int) time.Time { return testNow.AddDate(0, 0, -d).Truncate(24 * time.Hour) }
	if err := e.st.ReplaceReleaseDates(ctx, "php", []store.ReleaseDate{
		{Version: "8.3.12", Released: day(60)}, {Version: "8.3.13", Released: day(30)}, {Version: "8.3.14", Released: day(5)},
		{Version: "8.1.31", Released: day(90)}, {Version: "8.1.32", Released: day(20)},
	}); err != nil {
		t.Fatal(err)
	}

	w := e.get("/inventory", signedIn(e))
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Server-Timing"), "report;dur=") {
		t.Fatalf("status %d, Server-Timing %q", w.Code, w.Header().Get("Server-Timing"))
	}
	page := html.UnescapeString(w.Body.String())
	for _, want := range []string{
		`href="/hosts/acme/web-01"`, `href="/hosts/globex/web-02"`, "Debian GNU/Linux 12 (bookworm)",
		"PHP 8.3.14 came out " + asDay(day(5)).Format("Jan 2, 2006"),
		"The newest 8.3 release: new in the last 14 days",
		"2 releases behind: latest 8.3 is 8.3.14, " + asDay(day(5)).Format("Jan 2, 2006"),
		"Debian builds it and backports fixes",
		`class="pill ok relv-mark"`, `class="pill warn relv-mark"`,
		">PHP 8.3 <span>2</span>", ">PHP 8.1 <span>1</span>", // branch chips
	} {
		if !strings.Contains(page, want) {
			t.Errorf("inventory lacks %q", want)
		}
	}
	// Debian's 8.1.31, with 8.1.32 out, isn't marked behind: one behind
	// (web-02's 8.3.12), one new (web-01's 8.3.14).
	if n := strings.Count(page, `relv-mark"`); n != 2 {
		t.Errorf("%d markers, want 2", n)
	}

	// Filters: a branch, and only behind.
	page = e.get("/inventory?php=8.1", signedIn(e)).Body.String()
	if !strings.Contains(page, "/hosts/acme/web-01") || strings.Contains(page, "/hosts/globex/web-02") {
		t.Error("?php=8.1 should keep only web-01")
	}
	page = e.get("/inventory?only=behind", signedIn(e)).Body.String()
	if strings.Contains(page, `href="/hosts/acme/web-01"`) || !strings.Contains(page, `href="/hosts/globex/web-02"`) {
		t.Error("?only=behind should keep only web-02")
	}
	// Sorted by PHP: oldest newest-PHP first.
	page = e.get("/inventory?sort=php", signedIn(e)).Body.String()
	if a, b := strings.Index(page, `href="/hosts/globex/web-02"`), strings.Index(page, `href="/hosts/acme/web-01"`); a < 0 || b < 0 || a > b {
		t.Error("?sort=php should put web-02 (8.3.12) before web-01 (8.3.14)")
	}

	// A viewer of acme only.
	orgs, _ := e.st.ListOrgs(ctx)
	var acme int64
	for _, o := range orgs {
		if o.Slug == "acme" {
			acme = o.ID
		}
	}
	e.auth.viewer = &auth.Viewer{UserID: 1, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{acme: store.RoleViewer}}}
	page = e.get("/inventory", signedIn(e)).Body.String()
	if !strings.Contains(page, "/hosts/acme/web-01") || strings.Contains(page, "web-02") {
		t.Error("a viewer of acme sees another org's host")
	}

	// The host page shows the same tooltip on its runtimes.
	if page := html.UnescapeString(e.get("/hosts/acme/web-01", signedIn(e)).Body.String()); !strings.Contains(page, "The newest 8.3 release: new in the last 14 days") ||
		!strings.Contains(page, `class="relv-btn"`) {
		t.Error("host page lacks the release tooltip")
	}
}

// relVer: no data gives a plain version; the OS isn't marked behind.
func TestRelVer(t *testing.T) {
	t.Parallel()
	if v := relVer("8.3.14", nil, nil, "PHP", "", ""); len(v.Lines) != 0 || v.Marker != "" || v.ID != "" {
		t.Errorf("no data = %+v", v)
	}
	d := time.Date(2024, 4, 25, 0, 0, 0, 0, time.UTC)
	os := relVer("Ubuntu 24.04 LTS", &report.Release{Branch: "24.04", OS: true, Released: &d, Latest: "24.04.3", Behind: -1}, nil, "", "", "")
	if os.Marker != "" || len(os.Lines) != 3 || !strings.HasPrefix(os.Lines[0], "Ubuntu 24.04 LTS came out Apr 25, 2024") {
		t.Errorf("os = %+v", os)
	}
	eol := time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC)
	v := relVer("8.1.2", &report.Release{Branch: "8.1", Behind: 3, Latest: "8.1.33", DistroBuild: "Ubuntu"},
		&report.Lifecycle{Known: true, EOL: true, EOLDate: &eol}, "PHP", "a note", "")
	if v.Marker != "" || len(v.Lines) != 5 || v.Lines[3] != "End of life since Dec 31, 2025" || v.Lines[4] != "a note" {
		t.Errorf("distro = %+v", v)
	}
}
