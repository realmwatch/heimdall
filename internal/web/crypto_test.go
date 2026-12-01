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
	cryptoOther = store.HostCrypto{HostKeys: []store.CryptoKey{{Type: "DSA", Bits: 1024}}}
)

func TestHostPageCryptoCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	seedCryptoHost(t, e, "acme", "web-01", cryptoWeb01)
	page := e.get("/hosts/acme/web-01", signedIn(e)).Body.String()
	card := between(page, `id="crypto"`, "</section>")
	if card == "" {
		t.Fatal("no crypto card")
	}
	for _, want := range []string{
		`<span class="sev sev-medium">medium</span>`,
		// The issues first, worst first, each with its fix.
		`<span class="verdict v-accepted">Accepted now</span><h3>sshd offers weak algorithms</h3>`,
		`<p class="small">diffie-hellman-group14-sha1</p>`,
		`<pre id="hfix-ssh-weak">KexAlgorithms -diffie-hellman-group14-sha1</pre>`,
		`<span class="verdict v-plan">Plan for it</span><h3>RSA-2048 keys</h3>`,
		`1 certificate (old.example.com); SSH host key`,
		// Then what it uses, folded.
		`<summary>What it uses</summary>`,
		`<span class="pill ok">yes</span> <code>sntrup761x25519-sha512@openssh.com</code>`,
		`<code>RSA-2048</code> <span class="pill warn">legacy</span>`,
		`<code>RSA</code></span> <span class="muted small">×3</span>`,
		"<td>example.com</td>", `<code>X25519MLKEM768</code> <span class="pill ok">PQ hybrid</span></span>`,
	} {
		if !strings.Contains(card, want) {
			t.Errorf("crypto card lacks %q", want)
		}
	}
	if strings.Index(card, "v-accepted") > strings.Index(card, "v-plan") {
		t.Error("issues aren't worst first")
	}
	if strings.Count(card, "no PQ") != 1 {
		t.Error("only old.example.com lacks a post-quantum group")
	}

	// The usual server: a leftover DSA file isn't weak; nginx's old
	// profile that OpenSSL refuses isn't either; OpenSSH's version gives
	// its defaults.
	seedCryptoHost(t, e, "acme", "web-04", cryptoTypical)
	p := between(e.get("/hosts/acme/web-04", signedIn(e)).Body.String(), `id="crypto"`, "</section>")
	for _, want := range []string{
		`<span class="verdict v-leftover">Leftover file</span><h3>Old SSH host key files nothing uses</h3>`,
		`DSA-1024 (/etc/ssh/ssh_host_dsa_key): not loaded by sshd`,
		`<pre id="hfix-ssh-leftover">sudo rm /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub</pre>`,
		`<span class="verdict v-refused">Configured but refused</span><h3>nginx still allows old TLS protocols or ciphers</h3>`,
		`TLS 1.0 refused; TLS 1.1 refused; 3DES refused; RSA key exchange refused`,
		`<span class="pill muted" title="sshd doesn't load this file">leftover file</span>`,
		`(OpenSSH 9.6p1's defaults: sshd -G needs root)`,
		`<span class="pill ok">yes</span> <code>sntrup761x25519-sha512@openssh.com</code>`,
		`OpenSSL 3.0.13. Probes: TLS 1.0 refused, TLS 1.1 refused, 3DES refused, RSA key exchange refused.`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("typical host card lacks %q", want)
		}
	}
	if strings.Contains(p, "sev-medium") {
		t.Error("leftovers and refused settings raise a finding")
	}

	// Without OpenSSH's version: unknown, not fine.
	unknown := cryptoTypical
	unknown.SSHVersion = ""
	seedCryptoHost(t, e, "acme", "web-05", unknown)
	p = between(e.get("/hosts/acme/web-05", signedIn(e)).Body.String(), `id="crypto"`, "</section>")
	if !strings.Contains(p, `<span class="verdict v-unknown">Unknown</span><h3>What sshd offers is unknown</h3>`) ||
		!strings.Contains(p, `<span class="pill muted">unknown</span>`) {
		t.Errorf("unknown SSH: %s", p)
	}

	// An empty inventory still gets a card, but no finding.
	seedCryptoHost(t, e, "acme", "web-03", store.HostCrypto{})
	p = e.get("/hosts/acme/web-03", signedIn(e)).Body.String()
	if c := between(p, `id="crypto"`, "</section>"); c == "" || strings.Contains(c, "sev-medium") {
		t.Errorf("empty inventory card: %q", c)
	}
}

// cryptoTypical is a web server as most report: sshd_config sets no
// algorithms and sshd -G needs root, an old DSA key file sshd doesn't
// load, nginx's old compatibility profile that OpenSSL refuses, and an
// RSA-2048 certificate on OpenSSL 3.0.
var cryptoTypical = store.HostCrypto{
	HostKeys:  []store.CryptoKey{{Type: "DSA", Bits: 1024}, {Type: "ECDSA", Bits: 256}, {Type: "ED25519", Bits: 256}, {Type: "RSA", Bits: 3072}},
	SSHSource: "files", SSH: map[string][]string{}, SSHHostKeyDefaults: true, SSHVersion: "9.6p1", OpenSSL: "3.0.13",
	TLS: []store.CryptoTLS{{Name: "shop.example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519",
		Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption"}},
	NginxProtocols: []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"},
	NginxCiphers:   []string{"ECDHE-RSA-AES128-GCM-SHA256", "AES128-GCM-SHA256", "DES-CBC3-SHA"},
	TLSAccept:      map[string]bool{"tls1": false, "tls1_1": false, "3des": false, "rsakex": false},
}

func TestCryptoPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.News = true })
	web1 := seedCryptoHost(t, e, "acme", "web-01", cryptoWeb01)
	seedCryptoHost(t, e, "acme", "web-02", cryptoTypical)
	seedCryptoHost(t, e, "globex", "db-01", cryptoOther)
	if _, err := e.st.ReplaceNews(t.Context(), "https://news.example.test/incidents.json", []store.NewsItem{
		{Slug: "mlkem-timing", Category: "patch", Title: "Timing leak found in an ML-KEM library", URL: "https://news.example.test/i/mlkem",
			Severity: "high", PatchStatus: "no-fix-needed", Status: "live", Summary: "Patch the library.",
			StartedAt: testNow.Add(-time.Hour), UpdatedAt: testNow},
		// A Debian advisory says DSA without meaning the algorithm.
		{Slug: "apt-mitm", Category: "patch", Title: "Debian APT man-in-the-middle can swap a package after verification", URL: "https://news.example.test/i/apt",
			Severity: "high", PatchStatus: "patch-available", Status: "live", Summary: "See DSA-6012-1 (Debian Security Advisory).",
			StartedAt: testNow.Add(-time.Hour), UpdatedAt: testNow},
	}, "", "", testNow); err != nil {
		t.Fatal(err)
	}
	// Cloudflare proxies shop.example.com.
	if err := e.st.ReplaceCloudflareZones(t.Context(), []store.CloudflareZone{{ID: "z1", Name: "example.com", Status: "active"}},
		map[string][]store.CloudflareRecord{"z1": {{Name: "shop.example.com", Type: "A", Content: "203.0.113.10", Proxied: true, TTL: 1}}}, testNow); err != nil {
		t.Fatal(err)
	}

	page := e.get("/crypto", signedIn(e)).Body.String()
	issues := between(page, `id="crypto-issues-h"`, `id="crypto-pq-h"`)
	for _, want := range []string{
		// Issues, worst first: web-01's SHA-1 key exchange is accepted now.
		`<article class="card crypto-issue v-accepted" id="issue-ssh-weak">`,
		`<span class="verdict v-unknown">Unknown</span><h3>What sshd offers is unknown</h3>`,
		`<article class="card crypto-issue v-leftover" id="issue-ssh-leftover">`,
		`<span class="muted small">2 hosts</span>`, // the leftover DSA on web-02 and db-01
		`<article class="card crypto-issue v-refused" id="issue-tls-old">`,
		`<a href="/hosts/acme/web-02#crypto">web-02</a>`,
		`<pre id="fix-tls-old"># Mozilla&#39;s &#34;intermediate&#34; profile`,
		// RSA-2048 on two hosts, one of them behind Cloudflare.
		`<span class="muted small">2 hosts</span></div>`,
		`1 of these 2 site names is proxied by Cloudflare: visitors see Cloudflare&#39;s certificate`,
	} {
		if !strings.Contains(issues, want) {
			t.Errorf("/crypto issues lack %q", want)
		}
	}
	if strings.Index(issues, "issue-ssh-weak") > strings.Index(issues, "issue-ssh-unknown") ||
		strings.Index(issues, "issue-ssh-unknown") > strings.Index(issues, "issue-ssh-leftover") ||
		strings.Index(issues, "issue-ssh-leftover") > strings.Index(issues, "issue-rsa-2048") {
		t.Error("issues aren't worst first")
	}
	if !strings.Contains(page, "3 of 3 hosts reporting") {
		t.Error("no reporting count")
	}
	pq := between(page, `id="crypto-pq-h"`, "</section>")
	for _, want := range []string{
		// web-01 by sshd -G, web-02 by OpenSSH 9.6's defaults; db-01 unknown, not fine.
		`2 of 3 hosts offer a post-quantum hybrid; 1 unknown (1 from OpenSSH&#39;s defaults for its version)`,
		`1 of 2 hosts negotiate one`,
		`This site name is proxied by Cloudflare, whose edge already gives visitors post-quantum TLS`,
		`nothing to do`,
	} {
		if !strings.Contains(pq, want) {
			t.Errorf("post-quantum strip lacks %q:\n%s", want, pq)
		}
	}
	inv := between(page, `crypto-inventory`, "</details>\n")
	for _, want := range []string{
		`<h3>SSH keys <span class="muted small">`, `<h3>nginx&#39;s TLS settings`,
		`href="/crypto?alg=X25519MLKEM768"`, `title="Timing leak found in an ML-KEM library">in the news</a>`,
		`<td>TLS 1.2 suite: RSA key exchange (no forward secrecy), AES-128-GCM <abbr class="qv"`,
		`SSH host key <span class="muted">· leftover file, not loaded</span>`, `listed, OpenSSL refuses it`,
	} {
		if !strings.Contains(inv, want) {
			t.Errorf("inventory lacks %q", want)
		}
	}
	// Only the lattice algorithm is in the news: not DSA for Debian's advisory.
	if n := strings.Count(page, ">in the news</a>"); n != 1 {
		t.Errorf("%d in-the-news pills", n)
	}
	if strings.Contains(inv, "quantum-vulnerable</span>") {
		t.Error("quantum-vulnerable is spelled out per row")
	}

	// Which hosts use RSA-2048, and where.
	p := e.get("/crypto?alg=rsa-2048", signedIn(e)).Body.String()
	hits := between(p, "crypto-hits-h", "</section>")
	if !strings.Contains(hits, `<a href="/hosts/acme/web-01#crypto">web-01</a></td><td>SSH host key; TLS certificate key · old.example.com</td>`) ||
		!strings.Contains(hits, `>web-02</a></td><td>TLS certificate key · shop.example.com</td>`) || strings.Contains(hits, `>db-01</a>`) {
		t.Errorf("alg search:\n%s", hits)
	}
	// By family: leftovers say so.
	p = e.get("/crypto?family=dsa", signedIn(e)).Body.String()
	if hits := between(p, "crypto-hits-h", "</section>"); !strings.Contains(hits, `>db-01</a></td><td>DSA-1024 (SSH host key (leftover file, not loaded))</td>`) || strings.Contains(hits, `>web-01</a>`) {
		t.Errorf("family search:\n%s", hits)
	}
	// Without post-quantum key exchange; unknown SSH isn't "no".
	p = e.get("/crypto?nopq=tls", signedIn(e)).Body.String()
	if hits := between(p, "crypto-hits-h", "</section>"); !strings.Contains(hits, `>web-02</a></td><td>shop.example.com (X25519)</td>`) || strings.Contains(hits, `>web-01</a></td>`) {
		t.Errorf("nopq search:\n%s", hits)
	}
	p = e.get("/crypto?nopq=ssh", signedIn(e)).Body.String()
	if hits := between(p, "crypto-hits-h", "</section>"); strings.Contains(hits, "db-01") || !strings.Contains(hits, `<p class="empty">`) {
		t.Errorf("nopq=ssh:\n%s", hits)
	}
	// Status filter opens the inventory.
	p = e.get("/crypto?status=weak", signedIn(e)).Body.String()
	inv = between(p, `crypto-inventory`, "</details>\n")
	if !strings.HasPrefix(inv, `" open>`) || !strings.Contains(inv, "<code>DSA-1024</code>") || strings.Contains(inv, "<code>curve25519-sha256</code>") {
		t.Errorf("status filter: %.200s", inv)
	}

	// A viewer of acme only never sees globex's host.
	asRole(e, web1.OrgID, store.RoleViewer)
	p = e.get("/crypto?family=dsa", signedIn(e)).Body.String()
	if strings.Contains(p, "db-01") || !strings.Contains(p, `2 of 2 hosts reporting`) {
		t.Error("org scoping")
	}
}

func between(s, from, to string) string {
	_, s, _ = strings.Cut(s, from)
	s, _, _ = strings.Cut(s, to)
	return s
}
