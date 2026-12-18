// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/xml"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/store"
)

var feedTokenRe = regexp.MustCompile(`hmd_activity_[A-Za-z0-9_-]{43}`)

// activityEnv is mcpEnv's users (admin, and bob: a viewer of acme) with
// hosts in acme and globex, and an event on each, one of them with
// hostile package names.
func activityEnv(t *testing.T) *env {
	t.Helper()
	e := mcpEnv(t, false) // feed tokens don't need MCP
	ctx := t.Context()
	e.st.CreateOrg(ctx, "test", "globex", "Globex")
	for _, org := range []string{"acme", "globex"} {
		e.st.CreateEnv(ctx, "test", org, "prod", "")
		if _, _, err := e.st.AddHost(ctx, "test", org, "prod", "web-01", nil); err != nil {
			t.Fatal(err)
		}
	}
	acme, _ := e.st.HostByName(ctx, "acme", "web-01")
	globex, _ := e.st.HostByName(ctx, "globex", "web-01")
	booted := testNow.Add(-time.Hour)
	if err := e.st.RecordActivity(ctx,
		store.NewActivity{OrgID: acme.OrgID, HostID: acme.ID, Kind: activity.KindUpdates, At: testNow.Add(-2 * time.Hour),
			Data: activity.Data{Upgraded: 2, Security: 1, Packages: []activity.PackageChange{
				{Name: `<script>alert(1)</script>`, From: "1", To: `2"><img src=x>`, Security: true},
				{Name: "openssl", From: "3.0.2-0ubuntu1.18", To: "3.0.2-0ubuntu1.19"},
			}}},
		store.NewActivity{OrgID: acme.OrgID, HostID: acme.ID, Kind: activity.KindReboot, At: testNow.Add(-time.Hour),
			Data: activity.Data{UpFor: 86400 * 3, BootedAt: &booted}},
		store.NewActivity{OrgID: globex.OrgID, HostID: globex.ID, Kind: activity.KindReboot, At: testNow.Add(-30 * time.Minute)},
		store.NewActivity{OrgID: acme.OrgID, Kind: activity.KindChange, At: testNow.Add(-10 * time.Minute),
			Data: activity.Data{Action: "apt.repo_key", State: "done", URL: "javascript:alert(1)", Hosts: []string{"web-01"}, HostIDs: []int64{acme.ID}}},
	); err != nil {
		t.Fatal(err)
	}
	return e
}

// createFeedToken makes a feed token as the signed-in user, from /activity
// with this query, and returns it.
func (e *env) createFeedToken(query string) (string, *httptest.ResponseRecorder) {
	e.t.Helper()
	w := e.formPost("/activity/tokens"+query, url.Values{"name": {"reader"}})
	return feedTokenRe.FindString(w.Body.String()), w
}

type testAtom struct {
	XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
	ID      string   `xml:"id"`
	Title   string   `xml:"title"`
	Updated string   `xml:"updated"`
	Entries []struct {
		ID      string `xml:"id"`
		Title   string `xml:"title"`
		Updated string `xml:"updated"`
		Link    struct {
			Href string `xml:"href,attr"`
		} `xml:"link"`
		Category struct {
			Term string `xml:"term,attr"`
		} `xml:"category"`
		Content struct {
			Type string `xml:"type,attr"`
			Body string `xml:",chardata"`
		} `xml:"content"`
	} `xml:"entry"`
}

func parseAtom(t *testing.T, b []byte) testAtom {
	t.Helper()
	var f testAtom
	if err := xml.Unmarshal(b, &f); err != nil {
		t.Fatalf("not Atom: %v\n%s", err, b)
	}
	return f
}

func TestActivityPage(t *testing.T) {
	t.Parallel()
	e := activityEnv(t)
	e.asBob()
	w := e.get("/activity", signedIn(e))
	page := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Server-Timing"), "events;dur=") {
		t.Fatalf("status %d", w.Code)
	}
	for _, want := range []string{`href="/hosts/acme/web-01"`, "2 packages upgraded (1 security)", "rebooted",
		"apt.repo_key</code> applied", "Subscribe in a feed reader", "http://127.0.0.1:8080/feeds/activity.atom"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "globex") || strings.Contains(page, "<script>alert") || strings.Contains(page, "javascript:") {
		t.Error("page shows another org's event, unescaped markup or a script link")
	}
	if page := e.get("/activity?kind=reboot", signedIn(e)).Body.String(); strings.Contains(page, "2 packages upgraded") || !strings.Contains(page, "rebooted") {
		t.Error("?kind=reboot doesn't filter")
	}
}

func TestActivityFeed(t *testing.T) {
	t.Parallel()
	e := activityEnv(t)
	e.asBob()
	// Signed-out and tokenless: 401, never a redirect to sign in.
	for _, path := range []string{"/feeds/activity.atom", "/feeds/activity.atom?token=nope",
		"/feeds/activity.atom?token=hmd_activity_" + strings.Repeat("A", 43)} {
		if w := e.get(path); w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d", path, w.Code)
		}
	}

	token, w := e.createFeedToken("?kind=updates,reboot")
	if token == "" {
		t.Fatalf("no token shown: %d", w.Code)
	}
	// The token is shown in a feed URL with the page's filter.
	if !strings.Contains(w.Body.String(), "/feeds/activity.atom?kind=reboot%2Cupdates&amp;token="+token) {
		t.Errorf("the new feed URL is missing or lost the filter")
	}
	// Shown once: the page doesn't show it again.
	if feedTokenRe.MatchString(e.get("/activity", signedIn(e)).Body.String()) {
		t.Error("the token is shown again")
	}

	w = e.get("/feeds/activity.atom?token=" + token)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/atom+xml; charset=utf-8" {
		t.Fatalf("feed: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	f := parseAtom(t, w.Body.Bytes())
	if len(f.Entries) != 3 { // acme's: updates, reboot, change; not globex's
		t.Fatalf("%d entries", len(f.Entries))
	}
	if f.Entries[0].Category.Term != activity.KindChange || f.Entries[2].Category.Term != activity.KindUpdates {
		t.Errorf("not newest first: %s … %s", f.Entries[0].Category.Term, f.Entries[2].Category.Term)
	}
	up := f.Entries[2]
	if up.Content.Type != "html" || up.Link.Href != "http://127.0.0.1:8080/hosts/acme/web-01/changes" ||
		up.Title != "web-01: 2 packages upgraded (1 security)" {
		t.Errorf("updates entry = %+v", up)
	}
	// The HTML content escapes the host's package names: a reader renders
	// them as text.
	if strings.Contains(up.Content.Body, "<script>") || strings.Contains(up.Content.Body, `"><img`) ||
		!strings.Contains(up.Content.Body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("content isn't escaped: %s", up.Content.Body)
	}
	if strings.Contains(f.Entries[0].Content.Body, "javascript:") {
		t.Error("a non-http proposal URL is linked")
	}
	if strings.Contains(w.Body.String(), token) {
		t.Error("the feed contains its own token")
	}

	// Filters, the Bearer header, and a conditional GET.
	r := httptest.NewRequest(http.MethodGet, "/feeds/activity.atom?kind=reboot", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w2 := httptest.NewRecorder()
	e.h.ServeHTTP(w2, r)
	if f := parseAtom(t, w2.Body.Bytes()); w2.Code != http.StatusOK || len(f.Entries) != 1 || f.Entries[0].Category.Term != activity.KindReboot {
		t.Errorf("?kind=reboot by Bearer: %d", w2.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "/feeds/activity.atom?token="+token, nil)
	r.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w3 := httptest.NewRecorder()
	e.h.ServeHTTP(w3, r)
	if w3.Code != http.StatusNotModified || w3.Body.Len() != 0 {
		t.Errorf("If-None-Match: %d", w3.Code)
	}

	// An admin sees every org; another purpose's token doesn't work here.
	mcpToken, _, _ := e.st.CreateToken(t.Context(), "test", 2, "mcp", store.PurposeMCP)
	if w := e.get("/feeds/activity.atom?token=" + mcpToken); w.Code != http.StatusUnauthorized {
		t.Errorf("an MCP token reads the feed: %d", w.Code)
	}

	// Revoked: 401.
	toks, _ := e.st.ListMCPTokens(t.Context(), 2)
	var id int64
	for _, tk := range toks {
		if tk.Purpose == store.PurposeActivity {
			id = tk.ID
		}
	}
	if w := e.formPost("/activity/tokens/revoke", url.Values{"id": {strconv.FormatInt(id, 10)}}); w.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", w.Code)
	}
	if w := e.get("/feeds/activity.atom?token=" + token); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked token: %d", w.Code)
	}
	// Bob can't revoke another purpose's token from this page.
	if w := e.formPost("/activity/tokens/revoke", url.Values{"id": {"0"}}); w.Code != http.StatusNotFound {
		t.Errorf("revoke nothing: %d", w.Code)
	}
}

func TestActivityFeedDisabledUser(t *testing.T) {
	t.Parallel()
	e := activityEnv(t)
	e.asBob()
	token, _ := e.createFeedToken("")
	if w := e.get("/feeds/activity.atom?token=" + token); w.Code != http.StatusOK {
		t.Fatalf("feed: %d", w.Code)
	}
	if err := e.st.SetUserDisabled(t.Context(), "test", "bob@example.com", true); err != nil {
		t.Fatal(err)
	}
	if w := e.get("/feeds/activity.atom?token=" + token); w.Code != http.StatusUnauthorized {
		t.Errorf("a disabled user's token: %d", w.Code)
	}
}

// Bad tokens from one address are cut off after feedFailLimit.
func TestActivityFeedRateLimit(t *testing.T) {
	t.Parallel()
	e := activityEnv(t)
	var last int
	for range feedFailLimit + 1 {
		last = e.get("/feeds/activity.atom?token=bad").Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("after %d bad tokens: %d", feedFailLimit+1, last)
	}
}

// The token is in the feed URL's query, which is never logged: the slow
// request log has the path only.
func TestActivityFeedTokenNotLogged(t *testing.T) {
	t.Parallel()
	e := activityEnv(t)
	e.asBob()
	token, _ := e.createFeedToken("")
	var buf bytes.Buffer
	s := &server{log: slog.New(slog.NewTextHandler(&buf, nil))}
	h := s.logSlower(e.h, 0) // log every request
	for _, tok := range []string{token, "bad-" + token} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/feeds/activity.atom?token="+tok, nil))
	}
	if !strings.Contains(buf.String(), "/feeds/activity.atom") || strings.Contains(buf.String(), token) ||
		strings.Contains(buf.String(), "token=") {
		t.Errorf("log: %s", buf.String())
	}
}
