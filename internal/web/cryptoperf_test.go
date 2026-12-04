// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/ingest"
	"github.com/realmwatch/heimdall/internal/store"
)

// seedCryptoFleet is a hub at a realistic size: 12 hosts with 900
// packages and a crypto inventory each, 500 live news incidents, and 300
// Cloudflare records in 5 zones.
func seedCryptoFleet(t *testing.T, e *env) {
	t.Helper()
	ctx := t.Context()
	e.st.CreateOrg(ctx, "test", "acme", "Acme")
	e.st.CreateEnv(ctx, "test", "acme", "prod", "")
	raw, err := os.ReadFile("../snapshot/testdata/debian12.json")
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	json.Unmarshal(raw, &snap)
	snap["collected_at"] = testNow.Format(time.RFC3339)
	pkgs := snap["packages"].([]any)
	for i := len(pkgs); i < 900; i++ {
		pkgs = append(pkgs, map[string]any{"name": fmt.Sprintf("lib-pkg-%03d", i), "version": "1.2.3-1", "arch": "amd64"})
	}
	pkgs = append(pkgs, map[string]any{"name": "nginx", "version": "1.22.1-9", "arch": "amd64"})
	snap["packages"] = pkgs
	raw, _ = json.Marshal(snap)
	acc := ingest.Accepter{Store: e.st, Now: func() time.Time { return testNow }}
	c := cryptoWeb01
	for i := 0; i < 40; i++ {
		c.TLS = append(c.TLS, store.CryptoTLS{Name: fmt.Sprintf("site%02d.example.com", i), Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384",
			Group: "X25519", Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption", NotAfter: testNow.Add(50 * 24 * time.Hour)})
	}
	for i := 0; i < 12; i++ {
		name := fmt.Sprintf("web-%02d", i+1)
		if _, _, err := e.st.AddHost(ctx, "test", "acme", "prod", name, []string{"web"}); err != nil {
			t.Fatal(err)
		}
		h, _ := e.st.HostByName(ctx, "acme", name)
		if res, err := acc.Accept(ctx, h, "push", raw); err != nil || res.Status != http.StatusCreated {
			t.Fatalf("seed snapshot: %+v %v", res, err)
		}
		if err := e.st.SetHostCrypto(ctx, h.ID, c, testNow); err != nil {
			t.Fatal(err)
		}
	}
	var items []store.NewsItem
	for i := 0; i < 500; i++ {
		items = append(items, store.NewsItem{Slug: fmt.Sprintf("incident-%d", i), Category: "patch", Title: fmt.Sprintf("Incident %d: a flaw in some product", i),
			URL: fmt.Sprintf("https://news.example.com/%d", i), Severity: "high", PatchStatus: "available", Status: "live", Product: "Widget",
			Tags: []string{"rce", "linux"}, Summary: "A long summary of the incident that mentions Debian Security Advisory DSA-5555-1 and several products, " +
				"with enough words to look like a real summary from a feed, describing impact, exploitation and patches in some detail.",
			StartedAt: testNow, UpdatedAt: testNow, FetchedAt: testNow})
	}
	if _, err := e.st.ReplaceNews(ctx, "https://news.example.com/feed", items, "", "", testNow); err != nil {
		t.Fatal(err)
	}
	var zones []store.CloudflareZone
	recs := map[string][]store.CloudflareRecord{}
	for z := 0; z < 5; z++ {
		id := fmt.Sprintf("%032x", z+1)
		zn := fmt.Sprintf("example%d.com", z)
		zones = append(zones, store.CloudflareZone{ID: id, Name: zn, Plan: "Pro Website", Status: "active"})
		for r := 0; r < 60; r++ {
			recs[id] = append(recs[id], store.CloudflareRecord{Name: fmt.Sprintf("site%02d.%s", r, zn), Type: "A", Content: fmt.Sprintf("203.0.113.%d", r), Proxied: r%2 == 0, TTL: 1})
		}
	}
	if err := e.st.ReplaceCloudflareZones(ctx, zones, recs, testNow); err != nil {
		t.Fatal(err)
	}
}

// TestCryptoPagePerf times /crypto (and the dashboard, for comparison) on
// a realistic fleet. Off by default: HEIMDALL_PERF=1 go test -run
// TestCryptoPagePerf -cpuprofile cpu.out ./internal/web/
func TestCryptoPagePerf(t *testing.T) {
	if os.Getenv("HEIMDALL_PERF") == "" {
		t.Skip("set HEIMDALL_PERF=1")
	}
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.News, c.Cloudflare = true, true })
	seedCryptoFleet(t, e)
	for _, path := range []string{"/crypto", "/"} {
		if w := e.get(path, signedIn(e)); w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		const n = 10
		start := time.Now()
		for range n {
			e.get(path, signedIn(e))
		}
		t.Logf("%s: %v per request", path, time.Since(start)/n)
	}
}
