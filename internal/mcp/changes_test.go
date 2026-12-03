// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

// changeToken issues a change-status token for org.
func (e *env) changeToken(org string) string {
	e.t.Helper()
	o, err := e.st.ListOrgs(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, x := range o {
		if x.Slug == org {
			tok, _, err := e.st.CreateChangeToken(e.t.Context(), "test", x.ID, "tool")
			if err != nil {
				e.t.Fatal(err)
			}
			return tok
		}
	}
	e.t.Fatalf("no org %s", org)
	return ""
}

func (e *env) report(token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", ChangesPath, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

func changeJSON(state, at string, extra ...string) string {
	m := map[string]any{"id": "p-1", "ref": "0123456789abcdef", "action": "nginx.tls_profile", "operations": []string{"nginx.tls_intermediate@1"},
		"org": "acme", "hosts": []string{"web-acme"}, "params": map[string]string{"profile": "intermediate", "ref": "0123456789abcdef"},
		"state": state, "auto": false, "url": "https://changes.example.com/proposals/1", "at": at, "detail": "waiting for\nreview"}
	for i := 0; i+1 < len(extra); i += 2 {
		var v any
		if err := json.Unmarshal([]byte(extra[i+1]), &v); err != nil {
			v = extra[i+1]
		}
		m[extra[i]] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestChangeStatusEndpoint(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	tok := e.changeToken("acme")
	t1 := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	t2 := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)

	// Auth: none, an MCP token, a revoked or unknown one, another org's.
	for name, tk := range map[string]string{"none": "", "mcp": e.token, "unknown": "hmd_changes_" + strings.Repeat("A", 43), "globex": e.changeToken("globex")} {
		if w := e.report(tk, changeJSON("drafted", t1)); w.Code != http.StatusUnauthorized {
			t.Errorf("%s token: %d %s", name, w.Code, w.Body)
		}
	}
	// Shape.
	for name, body := range map[string]string{
		"state":  changeJSON("merged", t1),
		"url":    changeJSON("drafted", t1, "url", "http://changes.example.com/x"),
		"ref":    changeJSON("drafted", t1, "ref", "XYZ"),
		"at":     changeJSON("drafted", "yesterday"),
		"hosts":  changeJSON("drafted", t1, "hosts", "[]"),
		"params": changeJSON("drafted", t1, "params", `{"profile":1}`),
		"json":   "{",
	} {
		if w := e.report(tok, body); w.Code != http.StatusBadRequest {
			t.Errorf("bad %s: %d", name, w.Code)
		}
	}
	if w := e.report(tok, changeJSON("drafted", t1)); w.Code != http.StatusNoContent {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	// Idempotent, then newer.
	e.report(tok, changeJSON("drafted", t1))
	if w := e.report(tok, changeJSON("awaiting_approval", t2)); w.Code != http.StatusNoContent {
		t.Fatalf("report: %d", w.Code)
	}
	// An older state, arriving late, doesn't win.
	if w := e.report(tok, changeJSON("drafted", time.Now().Add(-45*time.Minute).UTC().Format(time.RFC3339))); w.Code != http.StatusNoContent {
		t.Fatalf("late report: %d", w.Code)
	}
	h, _ := e.st.HostByName(ctx, "acme", "web-acme")
	cs, err := e.st.ChangesForHost(ctx, h.ID, 10)
	if err != nil || len(cs) != 1 {
		t.Fatalf("changes %v %v", cs, err)
	}
	c := cs[0]
	if c.State != store.ChangeAwaitingApproval || c.Ref != "0123456789abcdef" || c.Action != "nginx.tls_profile" || c.ParamsKey != "profile=intermediate" ||
		c.Detail != "waiting for review" || len(c.Events) != 3 || c.Events[0].State != "drafted" || c.Events[2].State != "awaiting_approval" {
		t.Errorf("change %+v", c)
	}
	// Unknown hosts: accepted (no retries), nothing stored.
	if w := e.report(tok, changeJSON("drafted", t1, "id", "p-2", "hosts", `["nope"]`)); w.Code != http.StatusNoContent {
		t.Errorf("unknown host: %d", w.Code)
	}
	if all, _ := e.st.Changes(ctx, time.Now().Add(-time.Hour*24), 10); len(all) != 1 {
		t.Errorf("stored %d", len(all))
	}
	// Not Heimdall's: action and ref null.
	if w := e.report(tok, changeJSON("running", t2, "id", "p-3", "ref", "null", "action", "null", "params", "null")); w.Code != http.StatusNoContent {
		t.Errorf("foreign: %d %s", w.Code, w.Body)
	}
	// Only POST.
	r := httptest.NewRequest("GET", ChangesPath, nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", w.Code)
	}

}

func TestPatchCandidates(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	now := time.Now()
	fun, local := storetest.SeedKernelCases(t, e.st, "acme", now)
	tok := e.changeToken("acme")
	// A reboot proposal for web-01 is under way.
	if w := e.report(tok, changeJSON("approved", now.Add(-time.Minute).UTC().Format(time.RFC3339), "action", "system.reboot",
		"hosts", `["`+local.Name+`"]`, "params", "{}", "ref", "null")); w.Code != http.StatusNoContent {
		t.Fatalf("report %d %s", w.Code, w.Body)
	}
	// web-02 has an open anomaly.
	if _, err := e.st.AddAnomaly(ctx, fun.ID, 0, store.Anomaly{Rule: "package_change", Severity: "medium", Summary: "test"}, now); err != nil {
		t.Fatal(err)
	}
	res := e.tool("patch_candidates", map[string]any{"org": "acme"})
	data := res["data"].(map[string]any)
	if data["generated_at"] == nil {
		t.Error("no generated_at")
	}
	hosts := data["hosts"].([]any)
	by := map[string]map[string]any{}
	for _, h := range hosts {
		m := h.(map[string]any)
		by[m["host"].(string)] = m
	}
	rb := by[local.Name]
	if rb == nil || rb["env"] != "prod" || rb["in_flight"] != true || rb["blocked_reason"] != nil {
		t.Fatalf("web-01: %v", rb)
	}
	var reboot map[string]any
	for _, n := range rb["needed"].([]any) {
		if m := n.(map[string]any); m["action"] == "system.reboot" {
			reboot = m
		}
	}
	if reboot == nil || reboot["urgency"] != "urgent" || reboot["urgent_since"] == nil || reboot["in_flight"] != true ||
		!strings.Contains(reboot["reason"].(string), "urgent kernel finding") {
		t.Errorf("reboot need: %v", reboot)
	}
	old := by[fun.Name]
	if old == nil || old["blocked_reason"] != "open anomaly: package_change" || old["in_flight"] != false {
		t.Fatalf("web-02: %v", old)
	}
	found := false
	for _, n := range old["needed"].([]any) {
		if m := n.(map[string]any); m["action"] == "kernel.remove" && m["urgency"] == "routine" {
			found = true
		}
	}
	if !found {
		t.Errorf("web-02 needs no kernel removal: %v", old["needed"])
	}
	// The host tool lists the host's proposals.
	hd := e.tool("host", map[string]any{"host": local.Name})["data"].(map[string]any)
	if props, _ := hd["proposals"].([]any); len(props) != 1 || hd["proposal_in_flight"] != true ||
		props[0].(map[string]any)["action"] != "system.reboot" || props[0].(map[string]any)["state"] != "approved" {
		t.Errorf("host proposals: %v %v", hd["proposals"], hd["proposal_in_flight"])
	}
	// Scope: a viewer of acme sees no globex host.
	for _, h := range hosts {
		if h.(map[string]any)["org"] != "acme" {
			t.Errorf("out of scope: %v", h)
		}
	}
}

func TestEnvRing(t *testing.T) {
	for slug, want := range map[string]string{"prod": "prod", "production": "prod", "staging": "staging", "dev": "dev", "test": "dev", "office": ""} {
		if got := envRing(slug); got != want {
			t.Errorf("%s: %q", slug, got)
		}
	}
}

// A hand-off's Amp thread shows in the host's proposals with its source
// and pull request; the tool can't report under its id.
func TestHostProposalsAmp(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	now := time.Now()
	_, local := storetest.SeedKernelCases(t, e.st, "acme", now)
	const thread = "T-12345678-aaaa-bbbb-cccc-000000000001"
	th := store.AmpThread{ThreadID: thread, OrgID: local.OrgID, HostID: local.ID, SiteRoot: "/srv/app", Repo: "https://github.com/acme/app",
		Kind: "security", RequestID: "0123456789abcdef", Agent: "amp", StartedBy: "jane", StartedAt: now, NextPollAt: now}
	if _, err := e.st.AddAmpThread(ctx, th); err != nil {
		t.Fatal(err)
	}
	th, _ = e.st.AmpThreadByID(ctx, thread)
	pr := "https://github.com/acme/app/pull/4"
	if err := e.st.UpdateAmpThread(ctx, th, store.AmpThreadUpdate{State: "idle", PRURL: pr, NextPoll: now, Finished: true, Change: store.ChangeDone, Detail: "PR: " + pr}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	hd := e.tool("host", map[string]any{"host": local.Name})["data"].(map[string]any)
	props, _ := hd["proposals"].([]any)
	if len(props) != 1 {
		t.Fatalf("proposals %v", hd["proposals"])
	}
	p := props[0].(map[string]any)
	if p["source"] != "amp" || p["pr_url"] != pr || p["action"] != "handoff.security" || p["state"] != "done" || p["id"] != "amp:"+thread {
		t.Errorf("amp proposal %v", p)
	}
	tok := e.changeToken("acme")
	if w := e.report(tok, changeJSON("running", now.UTC().Format(time.RFC3339), "id", `"amp:`+thread+`"`, "hosts", `["`+local.Name+`"]`)); w.Code == http.StatusNoContent {
		t.Error("the tool overwrote an Amp thread's proposal")
	}
}
