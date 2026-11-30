// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/snapshot"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

// seedCryptoHost is org/host with a report and the given crypto inventory.
func seedCryptoHost(t *testing.T, e *env, org, host string, c store.HostCrypto) store.IngestHost {
	t.Helper()
	ctx := t.Context()
	e.st.CreateOrg(ctx, "test", org, strings.ToUpper(org[:1])+org[1:])
	e.st.CreateEnv(ctx, "test", org, "prod", "")
	e.st.AddHost(ctx, "test", org, "prod", host, nil)
	h, err := e.st.HostByName(ctx, org, host)
	if err != nil {
		t.Fatal(err)
	}
	raw := storetest.KernelCaseSnapshot(t, storetest.OldKernelHost, testNow)
	s, err := snapshot.DecodeBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SaveReport(ctx, store.NewSnapshot{Host: h, Source: "push", ReceivedAt: testNow, PayloadSHA256: sha256.Sum256(raw), Snapshot: s}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetHostCrypto(ctx, h.ID, c, testNow); err != nil {
		t.Fatal(err)
	}
	return h
}

var (
	cryptoWeb01 = store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "RSA", Bits: 2048}, {Type: "ED25519", Bits: 256}},
		SSHSource: "g",
		SSH: map[string][]string{
			"kex":     {"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "diffie-hellman-group14-sha1"},
			"ciphers": {"chacha20-poly1305@openssh.com", "aes256-ctr"},
		},
		LoginKeys: map[string]int{"RSA": 3},
		TLS: []store.CryptoTLS{
			{Name: "example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519MLKEM768",
				Key: store.CryptoKey{Type: "ECDSA", Bits: 256}, SigAlg: "ecdsa-with-SHA384", NotAfter: testNow.Add(60 * 24 * time.Hour)},
			{Name: "old.example.com", Protocol: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256", Group: "X25519",
				Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption"},
		},
	}
	cryptoWeb02 = store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "ED25519", Bits: 256}},
		SSHSource: "g",
		SSH:       map[string][]string{"kex": {"curve25519-sha256"}},
		TLS: []store.CryptoTLS{{Name: "shop.example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519",
			Key: store.CryptoKey{Type: "RSA", Bits: 4096}, SigAlg: "sha256WithRSAEncryption"}},
	}
	cryptoOther = store.HostCrypto{HostKeys: []store.CryptoKey{{Type: "DSA", Bits: 1024}}}
)

func TestHostPageCryptoCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	seedCryptoHost(t, e, "acme", "web-01", cryptoWeb01)
	page := e.get("/hosts/acme/web-01", signedIn(e)).Body.String()
	_, card, ok := strings.Cut(page, `id="crypto"`)
	if !ok {
		t.Fatal("no crypto card")
	}
	card, _, _ = strings.Cut(card, "</section>")
	for _, want := range []string{
		`<span class="sev sev-medium">medium</span>`,
		`<code>diffie-hellman-group14-sha1</code> <span class="pill bad">weak</span>`, "SSH key exchange · SHA-1 key exchange",
		`<span class="pill ok">yes</span> <code>sntrup761x25519-sha512@openssh.com</code>`,
		`<code>RSA-2048</code> <span class="pill warn">legacy</span>`,
		`<code>RSA</code></span> <span class="muted small">×3</span>`,
		"<td>example.com</td>", `<code>X25519MLKEM768</code> <span class="pill ok">PQ hybrid</span></span>`,
		`<td>old.example.com</td>`, "no PQ",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("crypto card lacks %q", want)
		}
	}
	if strings.Count(card, "no PQ") != 1 {
		t.Error("only old.example.com lacks a post-quantum group")
	}

	// An empty inventory still gets a card, but no finding.
	seedCryptoHost(t, e, "acme", "web-03", store.HostCrypto{})
	p := e.get("/hosts/acme/web-03", signedIn(e)).Body.String()
	if c := between(p, `id="crypto"`, "</section>"); c == "" || strings.Contains(c, "sev-medium") {
		t.Errorf("empty inventory card: %q", c)
	}
}

func TestCryptoPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.News = true })
	web1 := seedCryptoHost(t, e, "acme", "web-01", cryptoWeb01)
	seedCryptoHost(t, e, "acme", "web-02", cryptoWeb02)
	seedCryptoHost(t, e, "globex", "db-01", cryptoOther)
	if _, err := e.st.ReplaceNews(t.Context(), "https://news.example.test/incidents.json", []store.NewsItem{
		{Slug: "mlkem-timing", Category: "patch", Title: "Timing leak found in an ML-KEM library", URL: "https://news.example.test/i/mlkem",
			Severity: "high", PatchStatus: "no-fix-needed", Status: "live", Summary: "Patch the library.",
			StartedAt: testNow.Add(-time.Hour), UpdatedAt: testNow},
	}, "", "", testNow); err != nil {
		t.Fatal(err)
	}

	page := e.get("/crypto", signedIn(e)).Body.String()
	for _, want := range []string{
		`<span class="n">3</span><span class="l">Reporting</span>`,
		`<span class="n">2</span><span class="l">Weak cryptography</span>`, // web-01's SHA-1 kex, db-01's DSA
		`<span class="n">1</span><span class="l">RSA-2048</span>`,
		`<span class="n">1</span><span class="l">No post-quantum SSH</span>`, // web-02 (db-01 reported no sshd lists)
		`<span class="n">1<span class="muted small">/2</span></span><span class="l">No post-quantum TLS</span>`,
		`href="/crypto?alg=X25519MLKEM768"`, `title="Timing leak found in an ML-KEM library">in the news</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("/crypto lacks %q", want)
		}
	}
	// Only the lattice algorithm is in the news.
	if n := strings.Count(page, ">in the news</a>"); n != 1 {
		t.Errorf("%d in-the-news pills", n)
	}
	// Weak first.
	if strings.Index(page, "<code>DSA-1024</code>") > strings.Index(page, "<code>curve25519-sha256</code>") {
		t.Error("weak algorithms aren't listed first")
	}

	// Which hosts use RSA-2048, and where.
	p := e.get("/crypto?alg=rsa-2048", signedIn(e)).Body.String()
	if !strings.Contains(p, `<a href="/hosts/acme/web-01#crypto">web-01</a></td><td>SSH host key; TLS certificate key · old.example.com</td>`) ||
		strings.Contains(p, `>web-02</a>`) {
		t.Errorf("alg search:\n%s", between(p, "crypto-hits-h", "</section>"))
	}
	// By family.
	p = e.get("/crypto?family=dsa", signedIn(e)).Body.String()
	if !strings.Contains(p, `>db-01</a></td><td>DSA-1024 (SSH host key)</td>`) || strings.Contains(p, `>web-01</a>`) {
		t.Errorf("family search:\n%s", between(p, "crypto-hits-h", "</section>"))
	}
	// Without post-quantum key exchange.
	p = e.get("/crypto?nopq=tls", signedIn(e)).Body.String()
	if !strings.Contains(p, `>web-02</a></td><td>shop.example.com (X25519)</td>`) || strings.Contains(p, `>web-01</a></td>`) {
		t.Errorf("nopq search:\n%s", between(p, "crypto-hits-h", "</section>"))
	}
	// Status filter.
	p = e.get("/crypto?status=weak", signedIn(e)).Body.String()
	if !strings.Contains(p, "<code>DSA-1024</code>") || strings.Contains(p, "<code>curve25519-sha256</code>") {
		t.Error("status filter")
	}

	// A viewer of acme only never sees globex's host.
	asRole(e, web1.OrgID, store.RoleViewer)
	p = e.get("/crypto?family=dsa", signedIn(e)).Body.String()
	if strings.Contains(p, "db-01") || !strings.Contains(p, `<span class="n">2</span><span class="l">Reporting</span>`) {
		t.Error("org scoping")
	}
}

func between(s, from, to string) string {
	_, s, _ = strings.Cut(s, from)
	s, _, _ = strings.Cut(s, to)
	return s
}
