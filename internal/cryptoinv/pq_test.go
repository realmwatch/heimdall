// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/store"
)

// The typical host on Ubuntu 22.04 (OpenSSL 3.0, OpenSSH 8.9): TLS
// needs 26.04, two steps; SSH is post-quantum by default already.
func TestOSUpgrade(t *testing.T) {
	c := typical()
	c.SSHVersion = "8.9p1"
	inv := AnalyzeHost(c, Packages{OSID: "ubuntu", OSVersion: "22.04"})
	i := issue(inv, IssuePQOSOld)
	if i.Kind != KindPQOSTooOld || i.Action != ActionOSReleaseUpgrade || !maps.Equal(i.Params, map[string]string{"from": "22.04", "to": "24.04"}) ||
		!strings.Contains(i.Detail, "Ubuntu 26.04 has them, two steps: 24.04, then 26.04") {
		t.Errorf("22.04: %+v", i)
	}
	if inv.UpgradeTo != "24.04" || !slices.Equal(inv.UpgradePath, []string{"24.04", "26.04"}) || inv.PQReadiness != PQOSUpgrade || inv.OSRelease != "ubuntu 22.04" {
		t.Errorf("22.04 inventory: %q %v %q", inv.UpgradeTo, inv.UpgradePath, inv.PQReadiness)
	}
	// tls_no_pq has no action: the OS comes first.
	if tp := issue(inv, IssueTLSNoPQ); tp.Action != "" || tp.Verdict != VerdictPlan || !strings.Contains(tp.Detail, "an OS upgrade first") {
		t.Errorf("tls-no-pq under an old OpenSSL: %+v", tp)
	}

	// 20.04: OpenSSH 8.2 too, and OpenSSL 1.1.1 from the package.
	c.SSHVersion, c.OpenSSL = "8.2p1", ""
	inv = AnalyzeHost(c, Packages{OSID: "ubuntu", OSVersion: "20.04", LibSSL: "1.1.1f-1ubuntu2.24"})
	i = issue(inv, IssuePQOSOld)
	if i.Params["to"] != "22.04" || !strings.Contains(i.Detail, "three steps: 22.04, then 24.04, then 26.04") ||
		!strings.Contains(i.Detail, "Ubuntu 22.04 already brings post-quantum SSH") || !strings.Contains(i.Detail, "OpenSSL 1.1.1") {
		t.Errorf("20.04: %+v", i)
	}

	// Debian 12: one step.
	inv = AnalyzeHost(typical(), Packages{SSH: "1:9.2p1-2+deb12u3", OSID: "debian", OSVersion: "12"})
	if i := issue(inv, IssuePQOSOld); i.Params["to"] != "13" || !strings.Contains(i.Detail, "Debian 13 has them, one step") {
		t.Errorf("debian 12: %+v", i)
	}

	// Ubuntu 26.04 with OpenSSL 3.5: nothing to upgrade; tls_no_pq is a
	// config change with nginx.tls_pq.
	c = typical()
	c.OpenSSL = "3.5.3"
	inv = AnalyzeHost(c, Packages{SSH: "1:10.0p1-5ubuntu5", OSID: "ubuntu", OSVersion: "26.04", Policy: store.CryptoPolicyCNSA2})
	if issue(inv, IssuePQOSOld).Key != "" {
		t.Errorf("26.04: %s", issueKeys(inv))
	}
	if tp := issue(inv, IssueTLSNoPQ); tp.Verdict != VerdictFixNow || tp.Action != ActionNginxTLSPQ || tp.Params["policy"] != "cnsa2" {
		t.Errorf("26.04 tls-no-pq: %+v", tp)
	}
	if inv.PQReadiness != PQConfig || inv.Policy != "cnsa2" {
		t.Errorf("26.04 readiness %q policy %q", inv.PQReadiness, inv.Policy)
	}
	// An OS Heimdall doesn't know: the issue, no runbook.
	inv = AnalyzeHost(typical(), Packages{SSH: "9.6p1", OSID: "rocky", OSVersion: "9.4"})
	if i := issue(inv, IssuePQOSOld); i.Key == "" || i.Action != "" || i.Params != nil {
		t.Errorf("rocky: %+v", i)
	}
}

// ssh_no_pq: OpenSSH 8.5 or later whose KexAlgorithms leaves the hybrid
// out; ssh.pq_kex has no params.
func TestSSHNoPQ(t *testing.T) {
	c := typical()
	c.SSHVersion = "9.6p1"
	c.SSH = map[string][]string{"kex": {"curve25519-sha256", "ecdh-sha2-nistp256"}}
	inv := AnalyzeHost(c, Packages{OSID: "ubuntu", OSVersion: "24.04"})
	i := issue(inv, IssueSSHNoPQ)
	if i.Kind != KindSSHNoPQ || i.Verdict != VerdictFixNow || i.Action != ActionSSHPQKex || i.Params != nil {
		t.Errorf("9.6 explicit: %+v", i)
	}
	// 8.9 with defaults: post-quantum, no issue.
	c = typical()
	c.SSHVersion = "8.9p1"
	if inv := Analyze(c, ""); issue(inv, IssueSSHNoPQ).Key != "" || inv.SSHPQ == "" {
		t.Errorf("8.9 defaults: %s", issueKeys(inv))
	}
}

// One rsa_2048 issue per certbot certificate, with certbot.key_type;
// the rest (another CA's, the host key) in one without an action.
func TestCertbotRSA(t *testing.T) {
	c := typical()
	c.TLS = append(c.TLS,
		store.CryptoTLS{Name: "www.example.com", Protocol: "TLSv1.3", Key: store.CryptoKey{Type: "RSA", Bits: 2048}},
		store.CryptoTLS{Name: "origin.example.net", Protocol: "TLSv1.3", Key: store.CryptoKey{Type: "RSA", Bits: 2048}},
		store.CryptoTLS{Name: "ec.example.org", Protocol: "TLSv1.3", Key: store.CryptoKey{Type: "RSA", Bits: 2048}})
	c.HostKeys = append(c.HostKeys[:3], store.CryptoKey{Type: "RSA", Bits: 2048})
	c.Certbot = []store.CryptoCertbot{{Name: "app.example.com", Domains: []string{"app.example.com", "www.example.com"}},
		{Name: "ec.example.org", KeyType: "ecdsa"}}
	inv := AnalyzeHost(c, Packages{SSH: "9.6p1", Policy: store.CryptoPolicyCNSA2})
	var cb, rest []Issue
	for _, i := range inv.Issues {
		if i.Kind != KindRSA2048 {
			continue
		}
		if i.CertbotCert != "" {
			cb = append(cb, i)
		} else {
			rest = append(rest, i)
		}
	}
	if len(cb) != 1 || cb[0].CertbotCert != "app.example.com" || cb[0].Action != ActionCertbotKeyType ||
		!maps.Equal(cb[0].Params, map[string]string{"cert": "app.example.com", "key_type": "ecdsa", "curve": "secp384r1"}) ||
		!slices.Equal(cb[0].Names, []string{"app.example.com", "www.example.com"}) {
		t.Errorf("certbot: %+v", cb)
	}
	// ec.example.org's lineage is already ECDSA: the next renewal fixes
	// it, so it's with the rest.
	if len(rest) != 1 || rest[0].Action != "" || !strings.Contains(rest[0].Detail, "origin.example.net, ec.example.org") || !strings.Contains(rest[0].Detail, "SSH host key") {
		t.Errorf("rest: %+v", rest)
	}
}

func TestVPNsServicesSigning(t *testing.T) {
	c := typical()
	c.SSHVersion = "9.6p1"
	c.VPNs = []store.CryptoVPN{{Kind: "wireguard", Count: 1}, {Kind: "tailscale", Version: "1.78.1", Count: 1},
		{Kind: "ipsec", Algs: []string{"aes256-sha256-modp2048", "aes256gcm16-x25519-ke1_mlkem768"}},
		{Kind: "openvpn", Algs: []string{"AES-256-CBC", "BF-CBC", "TLSv1.2"}}}
	c.Services = []store.CryptoService{{Port: 25, Kind: "smtp", CryptoTLS: store.CryptoTLS{Name: "smtp", Protocol: "TLSv1", Cipher: "ECDHE-RSA-AES128-GCM-SHA256", Group: "X25519"}}}
	c.AptKeys = []store.CryptoFileKey{{File: "old.gpg", Key: store.CryptoKey{Type: "DSA", Bits: 1024}}, {File: "ok.gpg", Key: store.CryptoKey{Type: "RSA", Bits: 4096}}}
	c.AppKeys = []store.CryptoAppKey{{Root: "/srv/app", Kind: "passport", Key: store.CryptoKey{Type: "RSA", Bits: 4096}}}
	inv := Analyze(c, "")
	pq := map[string]string{}
	for _, v := range inv.VPNs {
		pq[v.Kind] = v.PQ
	}
	if !maps.Equal(pq, map[string]string{"wireguard": "unknown", "tailscale": "no", "ipsec": "yes", "openvpn": "no"}) {
		t.Errorf("vpn pq: %v", pq)
	}
	v := issue(inv, IssueVPNNoPQ)
	if v.Kind != KindVPNNoPQ || !strings.Contains(v.Detail, "tailscale 1.78.1") || strings.Contains(v.Detail, "ipsec") || len(v.Fix) != 3 {
		t.Errorf("vpn issue: %+v", v)
	}
	var names []string
	for _, it := range inv.Items {
		if it.Area == AreaVPN {
			names = append(names, it.Name)
		}
	}
	for _, want := range []string{"wireguard", "AES-256-CBC", "SHA256", "DH-2048", "AES-256-GCM", "x25519", "mlkem768", "BF-CBC", "TLSv1.2"} {
		if !slices.Contains(names, want) {
			t.Errorf("vpn items %v lack %s", names, want)
		}
	}
	if !slices.ContainsFunc(inv.Weak, func(it Item) bool { return it.Name == "BF-CBC" }) {
		t.Error("Blowfish isn't weak")
	}
	if w := issue(inv, IssueSvcTLSWeak); w.Kind != KindSvcTLSWeak || w.Detail != "smtp:25: TLSv1" {
		t.Errorf("service weak: %+v", w)
	}
	if n := issue(inv, IssueSvcTLSNoPQ); !strings.Contains(n.Detail, "smtp:25 (X25519)") || !strings.Contains(n.Detail, "OS upgrade") {
		t.Errorf("service no pq: %+v", n)
	}
	if s := issue(inv, IssueSigningWeak); s.Kind != KindSigningWeak || s.Detail != "DSA-1024 (apt signing key old.gpg)" {
		t.Errorf("signing: %+v", s)
	}
	// The VPN plan ranks before RSA-2048's.
	keys := issueKeys(inv)
	if strings.Index(keys, "vpn-no-pq") > strings.Index(keys, "rsa-2048") {
		t.Errorf("order: %s", keys)
	}
}

func TestCNSA2(t *testing.T) {
	c := typical()
	c.SSHVersion = "10.0p1"
	c.OpenSSL = "3.5.3"
	c.TLS[0].Group, c.TLS[0].Cipher = "X25519MLKEM768", "TLS_AES_128_GCM_SHA256"
	inv := AnalyzeHost(c, Packages{OSID: "ubuntu", OSVersion: "26.04"})
	if issue(inv, IssueCNSA2Gap).Key != "" || inv.PQReadiness != PQReady {
		t.Errorf("practical: %s %q", issueKeys(inv), inv.PQReadiness)
	}
	inv = AnalyzeHost(c, Packages{OSID: "ubuntu", OSVersion: "26.04", Policy: store.CryptoPolicyCNSA2})
	g := issue(inv, IssueCNSA2Gap)
	if g.Kind != KindCNSA2Gap || !strings.Contains(g.Detail, "mlkem768x25519-sha256, not ML-KEM-1024") ||
		!strings.Contains(g.Detail, "X25519MLKEM768") || !strings.Contains(g.Detail, "TLS_AES_128_GCM_SHA256, not AES-256") || inv.PQReadiness != PQPlan {
		t.Errorf("cnsa2: %+v %q", g, inv.PQReadiness)
	}
	if !Lookup("SecP384r1MLKEM1024").CNSA2() || Lookup("X25519MLKEM768").CNSA2() || !Lookup("TLS_AES_256_GCM_SHA384").CNSA2() {
		t.Error("CNSA2 names")
	}
}

func TestCertbotNameOK(t *testing.T) {
	for name, ok := range map[string]bool{"example.com": true, "example.com-0001": true, "a..b": false, ".hidden": false, "-x": false, "": false,
		strings.Repeat("a", 255): true, strings.Repeat("a", 256): false} {
		if certbotNameOK(name) != ok {
			t.Errorf("%q: want %v", name, ok)
		}
	}
	// A lineage the action can't take: its certificate joins the rest,
	// with no action.
	c := typical()
	c.Certbot = []store.CryptoCertbot{{Name: "a..b", Domains: []string{"app.example.com"}}}
	if i := issue(Analyze(c, "9.6p1"), IssueRSA2048); i.CertbotCert != "" || i.Action != "" || i.Key == "" {
		t.Errorf("bad lineage name: %+v", i)
	}
}
