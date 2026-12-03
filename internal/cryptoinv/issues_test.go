// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

func issueKeys(inv *Inventory) string {
	var k []string
	for _, i := range inv.Issues {
		k = append(k, i.Key+":"+string(i.Verdict))
	}
	return strings.Join(k, " ")
}

func issue(inv *Inventory, key string) Issue {
	for _, i := range inv.Issues {
		if i.Key == key {
			return i
		}
	}
	return Issue{}
}

// The usual web server: sshd_config sets no algorithms (sshd -G needs
// root), an old DSA key file next to the real ones, nginx with the old
// compatibility profile, RSA-2048 certificates on OpenSSL 3.0.
func typical() store.HostCrypto {
	return store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "DSA", Bits: 1024}, {Type: "ECDSA", Bits: 256}, {Type: "ED25519", Bits: 256}, {Type: "RSA", Bits: 3072}},
		SSHSource: "files", SSH: map[string][]string{}, SSHHostKeyDefaults: true,
		TLS: []store.CryptoTLS{{Name: "app.example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519",
			Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption", NotAfter: time.Date(2037, 4, 29, 0, 0, 0, 0, time.UTC)}},
		NginxProtocols: []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"},
		NginxCiphers:   []string{"ECDHE-RSA-AES128-GCM-SHA256", "AES128-GCM-SHA256", "DES-CBC3-SHA"},
		OpenSSL:        "3.0.13",
	}
}

func TestInferredSSH(t *testing.T) {
	// OpenSSH 9.6 from the package: its defaults, post-quantum included.
	inv := Analyze(typical(), "1:9.6p1-3ubuntu13.20")
	if !inv.SSHKnown || !inv.SSHInferred || inv.SSHVersion != "9.6p1" || inv.SSHPQ != "sntrup761x25519-sha512@openssh.com" || inv.SSHState() != "pq" {
		t.Errorf("9.6: known %v inferred %v version %q pq %q", inv.SSHKnown, inv.SSHInferred, inv.SSHVersion, inv.SSHPQ)
	}
	for _, it := range inv.Items {
		if it.Area == AreaKex && !it.Inferred {
			t.Errorf("%s not marked inferred", it.Name)
		}
		if it.Name == "ssh-rsa" || it.Name == "ssh-dss" {
			t.Errorf("9.6 doesn't offer %s", it.Name)
		}
	}
	// No version at all: unknown, not fine.
	c := typical()
	inv = Analyze(c, "")
	if inv.SSHKnown || inv.SSHState() != "unknown" || issue(inv, IssueSSHUnknown).Verdict != VerdictUnknown || issue(inv, IssueSSHNoPQ).Key != "" {
		t.Errorf("no version: %s", issueKeys(inv))
	}
	// OpenSSH 8.2 (Ubuntu 20.04): no PQ, and ssh-rsa by default.
	c.SSHVersion = "8.2p1"
	inv = Analyze(c, "")
	if inv.SSHState() != "no-pq" || issue(inv, IssueSSHNoPQ).Key != "" || !strings.Contains(issue(inv, IssuePQOSOld).Detail, "OpenSSH 8.2p1 has no post-quantum") {
		t.Errorf("8.2: %s", issueKeys(inv))
	}
	if w := issue(inv, IssueSSHWeak); !strings.Contains(w.Detail, "ssh-rsa") || !strings.Contains(w.Detail, "OpenSSH 8.2p1's defaults") ||
		!slices.Contains(w.Fix, "HostKeyAlgorithms -ssh-rsa") {
		t.Errorf("8.2 weak: %+v", w)
	}
	// sshd_config's own lines change the defaults: 9.6 with the hybrid
	// taken out can have it back now.
	c.SSHVersion = "9.6p1"
	c.SSH = map[string][]string{"kex": {"-sntrup761x25519-sha512@openssh.com"}}
	inv = Analyze(c, "")
	if inv.SSHState() != "no-pq" || issue(inv, IssueSSHNoPQ).Verdict != VerdictFixNow {
		t.Errorf("9.6 without sntrup: %s", issueKeys(inv))
	}
	c.SSH = map[string][]string{"kex": {"curve25519-sha256"}}
	if inv = Analyze(c, ""); inv.SSHInferred && inv.Items[4].Inferred {
		t.Error("an explicit list isn't inferred")
	}
}

func TestLeftoverHostKeys(t *testing.T) {
	inv := Analyze(typical(), "1:9.6p1-3ubuntu13.20")
	for _, it := range inv.Weak {
		if it.Area == AreaHostKey {
			t.Errorf("a leftover DSA key is weak: %+v", it)
		}
	}
	l := issue(inv, IssueSSHLeftover)
	if l.Verdict != VerdictLeftover || !strings.Contains(l.Detail, "DSA-1024 (/etc/ssh/ssh_host_dsa_key)") || strings.Contains(l.Detail, "unless") ||
		!slices.Equal(l.Fix, []string{"sudo rm /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub"}) {
		t.Errorf("leftover: %+v", l)
	}
	// sshd_config names the DSA key: it's loaded, so weak.
	c := typical()
	c.SSHHostKeyDefaults, c.SSHHostKeyFiles = false, []string{"ssh_host_dsa_key", "ssh_host_ed25519_key"}
	inv = Analyze(c, "8.9p1")
	if issue(inv, IssueSSHLeftover).Key != "" || !strings.Contains(issue(inv, IssueSSHWeak).Detail, "host key DSA-1024") {
		t.Errorf("loaded DSA: %s", issueKeys(inv))
	}
	// OpenSSH 9.8 can't load DSA at all.
	inv = Analyze(c, "9.8p1")
	if issue(inv, IssueSSHLeftover).Verdict != VerdictLeftover {
		t.Errorf("9.8 DSA: %s", issueKeys(inv))
	}
	// A collector before 0.5.53 didn't say: assume the defaults, and say so.
	c = typical()
	c.SSHHostKeyDefaults = false
	if l := issue(Analyze(c, "9.6p1"), IssueSSHLeftover); !strings.Contains(l.Detail, "unless sshd_config names it") {
		t.Errorf("guessed: %+v", l)
	}
}

func TestTLSProbes(t *testing.T) {
	c := typical()
	// Not tested: listed.
	inv := Analyze(c, "9.6p1")
	if i := issue(inv, IssueTLSOld); i.Verdict != VerdictConfigured || !strings.Contains(i.Detail, "TLS 1.0 listed, not tested") {
		t.Errorf("untested: %+v", i)
	}
	// OpenSSL refuses the lot but RSA key exchange: accepted, and the
	// refused ones aren't weak.
	c.TLSAccept = map[string]bool{"tls1": false, "tls1_1": false, "3des": false, "rsakex": true}
	inv = Analyze(c, "9.6p1")
	i := issue(inv, IssueTLSOld)
	if i.Verdict != VerdictAccepted || i.Detail != "TLS 1.0 refused; TLS 1.1 refused; 3DES refused; RSA key exchange accepted" {
		t.Errorf("probed: %+v", i)
	}
	if len(inv.Weak) != 0 || inv.Severity != "" {
		t.Errorf("refused settings are weak: %+v", inv.Weak)
	}
	c.TLSAccept["rsakex"] = false
	if i := issue(Analyze(c, "9.6p1"), IssueTLSOld); i.Verdict != VerdictRefused {
		t.Errorf("all refused: %+v", i)
	}
	// Ranking: the leftover, RSA-2048 and post-quantum plans after.
	if got := issueKeys(Analyze(c, "9.6p1")); got != "ssh-leftover:leftover tls-old:refused pq-os-old:plan tls-no-pq:plan rsa-2048:plan" {
		t.Errorf("order: %s", got)
	}
	r := issue(Analyze(c, "9.6p1"), IssueRSA2048)
	if r.Detail != "1 certificate (app.example.com), valid until 2037" || !slices.Equal(r.Names, []string{"app.example.com"}) {
		t.Errorf("rsa: %+v", r)
	}
	if p := issue(Analyze(c, "9.6p1"), IssueTLSNoPQ); !strings.Contains(p.Detail, "OpenSSL 3.0.13 has no ML-KEM") {
		t.Errorf("no pq: %+v", p)
	}
	c.OpenSSL = "3.5.1"
	if p := issue(Analyze(c, "9.6p1"), IssueTLSNoPQ); p.Verdict != VerdictFixNow {
		t.Errorf("3.5: %+v", p)
	}
}

func TestSuiteKind(t *testing.T) {
	for name, want := range map[string]string{
		"AES128-GCM-SHA256":           "TLS 1.2 suite: RSA key exchange (no forward secrecy), AES-128-GCM",
		"ECDHE-RSA-AES256-GCM-SHA384": "TLS 1.2 suite: ECDHE key exchange, AES-256-GCM",
		"DHE-RSA-CHACHA20-POLY1305":   "TLS 1.2 suite: DHE key exchange, ChaCha20-Poly1305",
		"DES-CBC3-SHA":                "TLS 1.2 suite: RSA key exchange (no forward secrecy), 3DES",
		"TLS_AES_256_GCM_SHA384":      "TLS 1.3 suite: AES-256-GCM",
		"curve25519-sha256":           "Elliptic-curve Diffie-Hellman",
	} {
		if got := Lookup(name).What(); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestSSHEffective(t *testing.T) {
	def := []string{"a", "b-1", "b-2"}
	for _, c := range []struct {
		set  []string
		want string
		ok   bool
	}{
		{nil, "a b-1 b-2", true},
		{[]string{"+c", "a"}, "a b-1 b-2 c", true},
		{[]string{"^c"}, "c a b-1 b-2", true},
		{[]string{"-b-*"}, "a", true},
		{[]string{"x", "y"}, "x y", true},
	} {
		got, ok := sshEffective(c.set, def)
		if strings.Join(got, " ") != c.want || ok != c.ok {
			t.Errorf("%v: %v %v", c.set, got, ok)
		}
	}
	if _, ok := sshEffective([]string{"+c"}, nil); ok {
		t.Error("+ on unknown defaults is known")
	}
	if v := SSHVersionFromPackage("1:8.9p1-3ubuntu0.10"); v != "8.9p1" {
		t.Errorf("package version: %q", v)
	}
}
