// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

// cryptoPQReady is a host whose OpenSSL can do ML-KEM, but nginx isn't
// told to; sshd_config's KexAlgorithms leaves the hybrid out; and
// certbot renews its RSA-2048 certificate.
var cryptoPQReady = store.HostCrypto{
	HostKeys:  []store.CryptoKey{{Type: "ED25519", Bits: 256}},
	SSHSource: "files", SSH: map[string][]string{"kex": {"curve25519-sha256"}}, SSHHostKeyDefaults: true, SSHVersion: "9.6p1", OpenSSL: "3.5.3",
	TLS: []store.CryptoTLS{{Name: "app.example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519",
		Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption", NotAfter: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)}},
	NginxProtocols: []string{"TLSv1.2", "TLSv1.3"},
	Certbot:        []store.CryptoCertbot{{Name: "app.example.com", Domains: []string{"app.example.com"}}},
	VPNs:           []store.CryptoVPN{{Kind: "tailscale", Version: "1.78.1", Count: 1}},
	AptKeys:        []store.CryptoFileKey{{File: "vendor.gpg", Key: store.CryptoKey{Type: "RSA", Bits: 4096}}},
}

func TestCryptoPQ(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) {
		c.ChangeLink.ActionURL = cryptoActionURL
		c.ChangeLink.BulkActions = []string{"nginx.tls_pq", "os.release_upgrade", "certbot.key_type"}
	})
	h := seedCryptoHost(t, e, "acme", "web-01", cryptoTypical) // Ubuntu 24.04, OpenSSL 3.0
	seedCryptoHost(t, e, "acme", "web-02", cryptoPQReady)
	link := func(params string) string {
		return `href="https://changes.example.com/propose?action=` + params + `"`
	}

	// The OS upgrade runbook, one host at a time even with bulk_actions.
	hp := between(e.get("/hosts/acme/web-01", signedIn(e)).Body.String(), `id="crypto"`, "</section>")
	for _, want := range []string{
		link(`os.release_upgrade&amp;org=acme&amp;host=web-01&amp;from=24.04&amp;to=26.04`), `>Open the upgrade runbook</a>`,
		`Needs an OS upgrade</span>`, `upgrade path 26.04`, `href="/hosts/acme/web-01/cbom.json" download`,
	} {
		if !strings.Contains(hp, want) {
			t.Errorf("web-01 card lacks %s", want)
		}
	}

	// web-02: post-quantum TLS and SSH by config, an ECDSA certificate.
	hp = between(e.get("/hosts/acme/web-02", signedIn(e)).Body.String(), `id="crypto"`, "</section>")
	for _, want := range []string{
		link(`nginx.tls_pq&amp;org=acme&amp;host=web-02&amp;policy=practical`),
		link(`ssh.pq_kex&amp;org=acme&amp;host=web-02&amp;`),
		link(`certbot.key_type&amp;org=acme&amp;host=web-02&amp;cert=app.example.com&amp;curve=secp256r1&amp;key_type=ecdsa`),
		`>Propose an ECDSA certificate (app.example.com)</a>`, `Needs a config change</span>`,
		`<b>tailscale</b> 1.78.1`, `not post-quantum`, `apt signing key vendor.gpg`,
	} {
		if !strings.Contains(hp, want) {
			t.Errorf("web-02 card lacks %s", want)
		}
	}

	// /crypto: the readiness strip, and its filter.
	page := e.get("/crypto", signedIn(e)).Body.String()
	for _, want := range []string{
		`<strong>1</strong> Needs an OS upgrade`, `<strong>1</strong> Needs a config change`, `href="/crypto?pq=os_upgrade"`,
		`href="/crypto/cbom.json" download`, `<option value="practical" selected>`,
		`href="https://changes.example.com/propose?action=nginx.tls_pq&amp;org=acme&amp;host=&amp;hosts=web-02&amp;policy=practical"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("/crypto lacks %s", want)
		}
	}
	if strings.Contains(page, "action=os.release_upgrade&amp;org=acme&amp;host=&amp;") || strings.Contains(page, "action=certbot.key_type&amp;org=acme&amp;host=&amp;") {
		t.Error("a one-host action in bulk")
	}
	hits := between(e.get("/crypto?pq=os_upgrade", signedIn(e)).Body.String(), `crypto-hits`, "</section>")
	if !strings.Contains(hits, "web-01") || strings.Contains(hits, "web-02") || !strings.Contains(hits, "ubuntu 24.04 → 26.04") {
		t.Errorf("pq=os_upgrade: %s", hits)
	}

	// An admin sets CNSA 2.0; the actions follow.
	form := url.Values{"csrf": {auth.CSRFToken(goodToken)}, "org": {"acme"}, "policy": {"cnsa2"}}
	if w := e.post("/crypto/policy", form, signedIn(e), origin(e.baseURL)); w.Code != http.StatusSeeOther {
		t.Fatalf("policy: %d", w.Code)
	}
	page = e.get("/crypto", signedIn(e)).Body.String()
	if !strings.Contains(page, `<option value="cnsa2" selected>`) || !strings.Contains(page, "hosts=web-02&amp;policy=cnsa2") {
		t.Error("cnsa2 not applied")
	}
	if hp := e.get("/hosts/acme/web-02", signedIn(e)).Body.String(); !strings.Contains(hp, "curve=secp384r1") || !strings.Contains(hp, "CNSA 2.0 policy") {
		t.Error("web-02 under cnsa2")
	}
	form.Set("policy", "nope")
	if w := e.post("/crypto/policy", form, signedIn(e), origin(e.baseURL)); w.Code != http.StatusBadRequest {
		t.Errorf("bad policy: %d", w.Code)
	}

	// The CBOM.
	w := e.get("/crypto/cbom.json", signedIn(e))
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []struct{ Location string } `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || doc.SpecVersion != "1.6" || !strings.Contains(w.Header().Get("Content-Disposition"), "heimdall-cbom-fleet.json") {
		t.Fatalf("cbom: %v %q", err, w.Header().Get("Content-Disposition"))
	}
	types := map[string]bool{}
	var x25519 []string
	for _, c := range doc.Components {
		types[c.CryptoProperties.AssetType] = true
		if c.Name == "X25519" {
			for _, o := range c.Evidence.Occurrences {
				x25519 = append(x25519, o.Location)
			}
		}
	}
	if !types["algorithm"] || !types["protocol"] || !types["certificate"] || !types["related-crypto-material"] || len(x25519) != 2 {
		t.Errorf("cbom types %v, X25519 at %v", types, x25519)
	}
	if w := e.get("/hosts/acme/web-02/cbom.json", signedIn(e)); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "web-01") {
		t.Errorf("host cbom: %d", w.Code)
	}

	// An operator can't change the policy.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h.OrgID: store.RoleOperator}}}
	form.Set("policy", "practical")
	if w := e.post("/crypto/policy", form, signedIn(e), origin(e.baseURL)); w.Code != http.StatusForbidden {
		t.Errorf("operator set the policy: %d", w.Code)
	}
	if !strings.Contains(e.get("/crypto", signedIn(e)).Body.String(), "an org admin can change it") {
		t.Error("operator sees an editable policy")
	}
}
