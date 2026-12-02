// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

const proposalAction = "https://changes.example.com/propose?action={action}&org={org}&host={host}&{params}"

func proposalEnv(t *testing.T) (*env, store.IngestHost) {
	t.Helper()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.ChangeLink.ActionURL = proposalAction })
	h := seedNodeHost(t, e)
	return e, h
}

func orgID(t *testing.T, e *env, slug string) int64 {
	t.Helper()
	orgs, _ := e.st.ListOrgs(t.Context())
	for _, o := range orgs {
		if o.Slug == slug {
			return o.ID
		}
	}
	t.Fatalf("no org %s", slug)
	return 0
}

func TestParseChangeLink(t *testing.T) {
	c := ChangeLink{ActionURL: proposalAction, UpdatesURL: "https://changes.example.com/updates?org={org}&host={host}"}
	link := c.actionLink("nodejs.update", "acme", "web-01", url.Values{"node": {"/opt/node/22"}})
	got, ok := c.parseChangeLink(link)
	if !ok || got.action != "nodejs.update" || got.org != "acme" || got.host != "web-01" || got.params["node"] != "/opt/node/22" || len(got.hosts) != 1 {
		t.Fatalf("%+v %v", got, ok)
	}
	bulk, ok := c.parseChangeLink(c.hostsActionLink("ssh.hostkey_remove", "acme", []string{"web-01", "web-02"}))
	if !ok || bulk.host != "" || strings.Join(bulk.hosts, ",") != "web-01,web-02" {
		t.Errorf("bulk %+v", bulk)
	}
	up, ok := c.parseChangeLink(c.updatesLink("acme", "web-01", 3))
	if !ok || up.action != "updates.install" || up.host != "web-01" {
		t.Errorf("updates %+v", up)
	}
	for _, other := range []string{"https://example.com/x", "https://changes.example.com/elsewhere?action=x"} {
		if _, ok := c.parseChangeLink(other); ok {
			t.Errorf("parsed %s", other)
		}
	}
	// The ref is what the link drafts, and only that.
	same, _ := c.parseChangeLink(link + "&ref=0123456789abcdef")
	if same.ref() != got.ref() || len(got.ref()) != 16 || bulk.ref() == got.ref() {
		t.Error("ref")
	}
	if withRef("https://x.example.com/a?b=1#f", "r") != "https://x.example.com/a?b=1&ref=r#f" || withRef("https://x.example.com/a", "r") != "https://x.example.com/a?ref=r" {
		t.Error("withRef")
	}
}

var refRe = regexp.MustCompile(`action=nodejs\.update&amp;org=acme&amp;host=web-01&amp;node=%2Fopt%2Fnode%2F22&amp;ref=([0-9a-f]{16})"`)

func TestProposalStatesOnLinks(t *testing.T) {
	t.Parallel()
	e, h := proposalEnv(t)
	ctx := t.Context()
	page := func() string { return e.get("/hosts/acme/web-01", signedIn(e)).Body.String() }

	// No token, no proposals: links as they were.
	if p := page(); strings.Contains(p, "&amp;ref=") || strings.Contains(p, "change-pill") {
		t.Fatal("annotated without a token")
	}
	// A token: every change link carries its ref.
	if _, _, err := e.st.CreateChangeToken(ctx, "test", orgID(t, e, "acme"), "tool"); err != nil {
		t.Fatal(err)
	}
	m := refRe.FindStringSubmatch(page())
	if m == nil {
		t.Fatal("no ref on the update link")
	}
	ref := m[1]
	// The tool reports it awaiting approval: the button is softened, the
	// pill links to the proposal.
	if _, err := e.st.RecordChange(ctx, store.ChangeReport{OrgID: h.OrgID, ExtID: "p-1", Ref: ref, Action: "nodejs.update",
		HostIDs: []int64{h.ID}, State: store.ChangeAwaitingApproval, URL: "https://changes.example.com/p/1", Detail: `needs <b>review</b>`,
		At: testNow.Add(-time.Hour)}, testNow); err != nil {
		t.Fatal(err)
	}
	p := page()
	if !strings.Contains(p, `class="proposed `) && !strings.Contains(p, `class="proposed"`) {
		t.Error("button not softened")
	}
	if !strings.Contains(p, `<a class="pill change-pill warn" href="https://changes.example.com/p/1" target="_blank" rel="noopener noreferrer" title="awaiting approval since`) ||
		!strings.Contains(p, `>Already proposed · awaiting approval</a>`) || strings.Contains(p, "<b>review</b>") {
		t.Errorf("pill: %s", around(p, "change-pill"))
	}
	// Other links on the page aren't touched by it.
	if strings.Count(p, "change-pill") != 1 {
		t.Errorf("%d pills", strings.Count(p, "change-pill"))
	}
	// Matched by action and params too, without the ref (the tool drafted
	// it from a link of its own): the removal of /opt/node/18.
	if _, err := e.st.RecordChange(ctx, store.ChangeReport{OrgID: h.OrgID, ExtID: "p-2", Action: "nodejs.remove",
		Params: map[string]string{"node": "/opt/node/18"}, ParamsKey: store.ChangeParamsKey(map[string]string{"node": "/opt/node/18"}),
		HostIDs: []int64{h.ID}, State: store.ChangeDone, URL: "https://changes.example.com/p/2", At: testNow.Add(-2 * time.Hour)}, testNow); err != nil {
		t.Fatal(err)
	}
	if p := page(); !strings.Contains(p, `>Last proposal done ✓</a>`) {
		t.Errorf("done pill: %s", around(p, "p/2"))
	}
	// Long finished: no pill.
	e.clock.add(15 * 24 * time.Hour)
	if p := page(); strings.Contains(p, "Last proposal done") || !strings.Contains(p, "p/2") {
		t.Error("old proposal's pill still shown, or gone from the timeline")
	}
	// A viewer sees the timeline but no buttons (and so no pills on them).
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h.OrgID: store.RoleViewer}}}
	p = page()
	if !strings.Contains(p, `id="proposals"`) || !strings.Contains(p, "nodejs.update") || strings.Contains(p, "change-pill") {
		t.Error("viewer's host page")
	}
}

func TestProposalPillBulk(t *testing.T) {
	tgt := changeTarget{action: "ssh.hostkey_remove", org: "acme", hosts: []string{"web-01", "web-02", "web-03"}, params: map[string]string{"type": "dsa"}}
	c := store.Change{OrgSlug: "acme", Action: "ssh.hostkey_remove", ParamsKey: "type=dsa", State: store.ChangeRunning,
		URL: "https://changes.example.com/p/9", At: testNow, Hosts: []store.ChangeHost{{Name: "web-01"}, {Name: "web-02"}}}
	pill, inFlight := proposalPill(tgt, tgt.ref(), []store.Change{c}, testNow)
	if !inFlight || !strings.Contains(pill, "Already proposed for 2 of 3") {
		t.Errorf("%v %s", inFlight, pill)
	}
	// Another org's, or another action's: no match.
	c.OrgSlug = "globex"
	if pill, _ := proposalPill(tgt, tgt.ref(), []store.Change{c}, testNow); pill != "" {
		t.Error("matched another org")
	}
	// A non-https URL is never a link.
	c.OrgSlug, c.URL = "acme", "javascript:alert(1)"
	if pill, _ := proposalPill(tgt, tgt.ref(), []store.Change{c}, testNow); strings.Contains(pill, "href") || !strings.Contains(pill, "<span") {
		t.Errorf("unsafe url: %s", pill)
	}
}

func TestProposalsPage(t *testing.T) {
	t.Parallel()
	e, h := proposalEnv(t)
	ctx := t.Context()
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {auth.CSRFToken(goodToken)}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	for i, c := range []struct {
		state string
		age   time.Duration
	}{{store.ChangeFailed, time.Hour}, {store.ChangeRunning, 2 * time.Hour}, {store.ChangeApproved, 30 * time.Hour}, {store.ChangeDone, 3 * time.Hour}} {
		if _, err := e.st.RecordChange(ctx, store.ChangeReport{OrgID: h.OrgID, ExtID: "p-" + string(rune('a'+i)), Action: "updates.install",
			HostIDs: []int64{h.ID}, State: c.state, URL: "https://changes.example.com/p/" + c.state, At: testNow.Add(-c.age)}, testNow); err != nil {
			t.Fatal(err)
		}
	}
	p := e.get("/proposals", signedIn(e)).Body.String()
	att, rest, _ := strings.Cut(p, `id="under-way"`)
	under, recent, _ := strings.Cut(rest, `id="recent"`)
	if !strings.Contains(att, "p/approved") || !strings.Contains(att, ">stuck<") || !strings.Contains(att, "p/failed") ||
		strings.Index(att, "p/approved") > strings.Index(att, "p/failed") {
		t.Errorf("attention: stuck first, then failed")
	}
	if !strings.Contains(under, "p/running") || !strings.Contains(recent, "p/done") {
		t.Error("under way / recent")
	}
	// An admin creates a token, shown once.
	w := e.post("/proposals/tokens", form("org", "acme", "name", "tool"), signedIn(e), origin(e.baseURL))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hmd_changes_") {
		t.Fatalf("create: %d", w.Code)
	}
	tokens, _ := e.st.ListChangeTokens(ctx)
	if len(tokens) != 1 || strings.Contains(e.get("/proposals", signedIn(e)).Body.String(), "hmd_changes_") {
		t.Fatal("token listed, or shown again")
	}
	if w := e.post("/proposals/tokens/revoke", form("org", "acme", "id", "1"), signedIn(e), origin(e.baseURL)); w.Code != http.StatusSeeOther {
		t.Errorf("revoke: %d", w.Code)
	}
	if tokens, _ := e.st.ListChangeTokens(ctx); tokens[0].RevokedAt.IsZero() {
		t.Error("not revoked")
	}
	// An operator can't create one; a viewer sees the states but no tokens.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h.OrgID: store.RoleOperator}}}
	if w := e.post("/proposals/tokens", form("org", "acme"), signedIn(e), origin(e.baseURL)); w.Code != http.StatusForbidden {
		t.Errorf("operator created a token: %d", w.Code)
	}
	if p := e.get("/proposals", signedIn(e)).Body.String(); strings.Contains(p, `id="tokens"`) || !strings.Contains(p, "p/running") {
		t.Error("operator's page")
	}
	// Another org's viewer sees none of it.
	e.auth.viewer.Scope = store.Scope{Orgs: map[int64]store.Role{}}
	if p := e.get("/proposals", signedIn(e)).Body.String(); strings.Contains(p, "changes.example.com/p/") {
		t.Error("out-of-scope proposals shown")
	}
}

func around(page, s string) string {
	i := strings.Index(page, s)
	if i < 0 {
		return "(absent)"
	}
	return page[max(0, i-300):min(len(page), i+300)]
}
