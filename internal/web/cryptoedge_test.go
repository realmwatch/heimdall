// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

func TestCryptoPageEdgeAndTraffic(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) {
		c.Cloudflare = true
		c.ChangeLink.ActionURL = "https://changes.example.com/propose?action={action}&org={org}&host={host}&{params}"
		c.ChangeLink.BulkActions = []string{"nginx.tls_log"}
	})
	_, other := e.seedCloudflare()
	ctx := t.Context()
	if err := e.st.SetSurfaceSettings(ctx, cfZone, store.SurfaceOK, "", "flexible", "on", "1.0", testNow); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSurfaceEdgeCrypto(ctx, cfZone, store.EdgeCrypto{TLS13: "on", OriginPQ: "off", DNSSEC: "disabled", DNSSECState: store.SurfaceOK, CertKeys: []string{"ECDSA", "RSA"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSurfaceSettings(ctx, cfZone2, store.SurfaceOK, "", "strict", "on", "1.2", testNow); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSurfaceEdgeCrypto(ctx, cfZone2, store.EdgeCrypto{TLS13: "on", OriginPQ: "preferred", DNSSEC: "active", DNSSECState: store.SurfaceOK}); err != nil {
		t.Fatal(err)
	}
	logged := cryptoWeb01
	logged.Traffic = &store.CryptoTraffic{Log: store.TrafficOK, Requests: 400,
		Protocols: []store.TrafficCount{{Name: "TLSv1.3", N: 390}, {Name: "TLSv1", N: 10}},
		Groups:    []store.TrafficCount{{Name: "X25519MLKEM768", N: 100}, {Name: "x25519", N: 300}},
		OldNames:  []store.TrafficCount{{Name: "old.example.com", N: 10}}}
	seedCryptoHost(t, e, "acme", "web-03", logged)
	unlogged := cryptoWeb01
	unlogged.Traffic = &store.CryptoTraffic{Log: store.TrafficNone}
	seedCryptoHost(t, e, "acme", "web-04", unlogged)

	page := e.get("/crypto", signedIn(e)).Body.String()
	edge := between(page, `id="crypto-edge"`, `</section>`)
	for _, want := range []string{
		`example.com`, `example.net`, `<span class="pill bad">flexible</span>`, `<span class="pill bad">1.0</span>`,
		`title="off">off</span>`, `ECDSA, RSA`, `<span class="pill ok">active</span>`,
		"Cloudflare reaches the server without TLS", "No post-quantum key agreement from Cloudflare to the server",
		"The zone isn&#39;t signed (no DNSSEC)", "Cloudflare&#39;s edge accepts TLS 1.0",
	} {
		if !strings.Contains(edge, want) {
			t.Errorf("edge section lacks %q", want)
		}
	}
	pq := between(page, `id="crypto-pq-h"`, `</section>`)
	for _, want := range []string{
		"25% of 400 TLS requests in the last day were post-quantum, on 1 host; 10 used TLS 1.0 or 1.1 (1 host); 1 more host not counted",
		"1 of 2 zones prefer post-quantum key agreement with the origin; 1 off",
	} {
		if !strings.Contains(pq, want) {
			t.Errorf("readiness lacks %q", want)
		}
	}
	// web-04 logs nothing: the card proposes the log, in bulk.
	issues := between(page, `id="crypto-issues-h"`, `id="crypto-pq-h"`)
	if !strings.Contains(issues, `id="issue-tls-traffic-unlogged"`) ||
		!strings.Contains(issues, `href="https://changes.example.com/propose?action=nginx.tls_log&amp;org=acme&amp;host=&amp;hosts=web-04"`) {
		t.Errorf("unlogged card: %s", between(issues, `id="issue-tls-traffic-unlogged"`, `</article>`))
	}

	// The host page shows what was negotiated.
	host := e.get("/hosts/acme/web-03", signedIn(e)).Body.String()
	for _, want := range []string{`id="crypto-traffic"`, "<b>400</b> TLS requests", "25% post-quantum", "10 on TLS 1.0/1.1", "old.example.com <span class=\"muted\">×10</span>"} {
		if !strings.Contains(host, want) {
			t.Errorf("host page lacks %q", want)
		}
	}

	// A viewer of the other org sees only the zone whose names lead there.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{other: store.RoleViewer}}}
	edge = between(e.get("/crypto", signedIn(e)).Body.String(), `id="crypto-edge"`, `</section>`)
	if !strings.Contains(edge, "example.com") || strings.Contains(edge, "example.net") {
		t.Errorf("other org's edge: %s", edge)
	}
}
