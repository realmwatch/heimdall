// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/snapshot"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
	"github.com/realmwatch/heimdall/internal/updates"
)

// seedCollectorHost is org/host reporting from a collector at version,
// with crypto (nil: none).
func seedCollectorHost(t *testing.T, e *env, org, host, version string, c *store.HostCrypto) store.IngestHost {
	t.Helper()
	ctx := t.Context()
	e.st.CreateOrg(ctx, "test", org, strings.ToUpper(org[:1])+org[1:])
	e.st.CreateEnv(ctx, "test", org, "prod", "")
	e.st.AddHost(ctx, "test", org, "prod", host, nil)
	h, err := e.st.HostByName(ctx, org, host)
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	json.Unmarshal(storetest.KernelCaseSnapshot(t, storetest.OldKernelHost, testNow), &snap)
	snap["collector"].(map[string]any)["version"] = version
	raw, _ := json.Marshal(snap)
	s, err := snapshot.DecodeBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SaveReport(ctx, store.NewSnapshot{Host: h, Source: "push", ReceivedAt: testNow, PayloadSHA256: sha256.Sum256(raw), Snapshot: s}, nil); err != nil {
		t.Fatal(err)
	}
	if c != nil {
		if err := e.st.SetHostCrypto(ctx, h.ID, *c, testNow); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

var current = strings.TrimPrefix(updates.CollectorChanged, "v")

// The dashboard names the hosts whose collector is too old, what's blind
// there and how to upgrade; nothing when every collector is current.
func TestCollectorGapDashboard(t *testing.T) {
	t.Parallel()
	const action = "https://changes.example.com/propose?action={action}&org={org}&host={host}&{params}"
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) {
		c.Version = "v9.0.0"
		c.ChangeLink.ActionURL = action
		c.ChangeLink.CollectorUpgradeAction = true
	})
	seedCollectorHost(t, e, "acme", "web-01", "0.5.51", nil)
	seedCollectorHost(t, e, "acme", "web-02", current, nil)
	seedCollectorHost(t, e, "acme", "web-03", "0.5.52", nil)

	body := e.get("/", signedIn(e)).Body.String()
	gap := between(body, `class="card collector-gap-banner"`, "</section>")
	for _, want := range []string{
		"2 of 3 hosts run a collector older than " + current,
		"<strong>TLS acceptance tests and SSH host key files</strong> <span class=\"muted\">(collector 0.5.53, 2 hosts)</span>",
		"<strong>Cryptographic inventory</strong> <span class=\"muted\">(collector 0.5.52, 1 host)</span>",
		`<a href="/hosts/acme/web-01#collector-gap">web-01</a>`, "<td>0.5.51</td>",
		`href="https://changes.example.com/propose?action=collector.upgrade&amp;org=acme&amp;host=&amp;hosts=web-01%2Cweb-03"`,
		"Propose collector upgrade (2)",
	} {
		if !strings.Contains(gap, want) {
			t.Errorf("banner lacks %q:\n%s", want, gap)
		}
	}
	if strings.Contains(gap, "web-02") || strings.Contains(gap, "heimdall-collect upgrade") || strings.Contains(gap, "Unused PHP") {
		t.Errorf("banner names a current host, the hint or a feature nobody lacks:\n%s", gap)
	}
	// web-01, the oldest, first.
	if strings.Index(gap, ">web-01<") > strings.Index(gap, ">web-03<") {
		t.Error("hosts lacking the most should come first")
	}

	// A viewer gets the hint, not the proposal.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{1: store.RoleViewer}}}
	gap = between(e.get("/", signedIn(e)).Body.String(), `class="card collector-gap-banner"`, "</section>")
	if strings.Contains(gap, "collector.upgrade") || !strings.Contains(gap, "sudo heimdall-collect upgrade") {
		t.Errorf("viewer banner:\n%s", gap)
	}

	ok := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.Version = "v9.0.0" })
	seedCollectorHost(t, ok, "acme", "web-02", current, nil)
	if strings.Contains(ok.get("/", signedIn(ok)).Body.String(), "collector-gap-banner") {
		t.Error("banner shown with every collector current")
	}
}

// /crypto's banner counts only what the page needs, and an untested
// verdict says which collector would settle it.
func TestCollectorGapCrypto(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	seedCollectorHost(t, e, "acme", "web-01", "0.5.52", &cryptoOther) // no SSH lists: unknown
	seedCollectorHost(t, e, "acme", "web-02", current, &cryptoOther)

	body := e.get("/crypto", signedIn(e)).Body.String()
	gap := between(body, `class="card collector-gap-banner"`, "</section>")
	if !strings.Contains(gap, "1 of 2 hosts run a collector older than") || !strings.Contains(gap, "TLS acceptance tests") || strings.Contains(gap, "Node.js") {
		t.Errorf("crypto banner:\n%s", gap)
	}
	card := between(body, `id="issue-ssh-unknown"`, "</article>")
	if !strings.Contains(card, `<a class="pill warn needs-collector" href="/hosts/acme/web-01#collector-gap"`) ||
		strings.Count(card, "collector 0.5.53 needed") != 1 {
		t.Errorf("only web-01's unknown should name the collector it needs:\n%s", card)
	}

	host := e.get("/hosts/acme/web-01", signedIn(e)).Body.String()
	if !strings.Contains(between(host, `id="crypto"`, "</section>"), `href="#collector-gap"`) {
		t.Error("host card lacks the collector note")
	}
	sec := between(host, `id="collector-gap"`, "</section>")
	if !strings.Contains(sec, "Collector 0.5.52 doesn't report these") || !strings.Contains(sec, "TLS acceptance tests and SSH host key files") ||
		strings.Contains(sec, "Cryptographic inventory") || !strings.Contains(sec, "sudo heimdall-collect upgrade") {
		t.Errorf("host collector section:\n%s", sec)
	}
	if strings.Contains(e.get("/hosts/acme/web-02", signedIn(e)).Body.String(), `id="collector-gap"`) {
		t.Error("a current collector has a blind-spot section")
	}
}

// Windows' collector has none of the Linux features: nothing's missing.
func TestCollectorGapWindows(t *testing.T) {
	g := newCollectorGap(ChangeLink{}, []report.Host{{Org: "acme", Name: "win-01", Collector: &report.CollectorState{Version: "0.4.0", MissingFeatures: []updates.CollectorFeature{}}}}, nil, nil, func(int64) bool { return true })
	if g != nil {
		t.Errorf("gap %+v", g)
	}
}
