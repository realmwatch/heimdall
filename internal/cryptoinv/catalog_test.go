// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

func TestLookup(t *testing.T) {
	cases := []struct {
		name   string
		family Family
		status Status
		hybrid bool
		pq     bool
		qv     bool
	}{
		{"curve25519-sha256", FamilyECDH, StatusOK, false, false, true},
		{"sntrup761x25519-sha512@openssh.com", FamilyLatticeNTR, StatusOK, true, true, false},
		{"mlkem768x25519-sha256", FamilyLatticeCyc, StatusOK, true, true, false},
		{"X25519MLKEM768", FamilyLatticeCyc, StatusOK, true, true, false},
		{"MLKEM768", FamilyLatticeCyc, StatusOK, false, true, false},
		{"diffie-hellman-group1-sha1", FamilyDH, StatusWeak, false, false, true},
		{"diffie-hellman-group14-sha1", FamilyDH, StatusWeak, false, false, true},
		{"diffie-hellman-group14-sha256", FamilyDH, StatusLegacy, false, false, true},
		{"aes256-cbc", FamilySymmetric, StatusWeak, false, true, false},
		{"3des-cbc", FamilySymmetric, StatusWeak, false, false, false},
		{"chacha20-poly1305@openssh.com", FamilySymmetric, StatusOK, false, true, false},
		{"hmac-sha1", FamilyMAC, StatusLegacy, false, false, false},
		{"hmac-sha1-etm@openssh.com", FamilyMAC, StatusLegacy, false, false, false},
		{"hmac-md5", FamilyMAC, StatusWeak, false, false, false},
		{"ssh-rsa", FamilyRSA, StatusWeak, false, false, true},
		{"ssh-rsa-cert-v01@openssh.com", FamilyRSA, StatusWeak, false, false, true},
		{"rsa-sha2-512", FamilyRSA, StatusOK, false, false, true},
		{"ssh-dss", FamilyDSA, StatusWeak, false, false, true},
		{"ssh-ed25519-cert-v01@openssh.com", FamilyEdDSA, StatusOK, false, false, true},
		{"RSA-1024", FamilyRSA, StatusWeak, false, false, true},
		{"RSA-2048", FamilyRSA, StatusLegacy, false, false, true},
		{"rsa-3072", FamilyRSA, StatusOK, false, false, true},
		{"RSA-4096", FamilyRSA, StatusOK, false, false, true},
		{"RSA", FamilyRSA, StatusOK, false, false, true},
		{"RSA-CERT", FamilyRSA, StatusOK, false, false, true},
		{"DSA", FamilyDSA, StatusWeak, false, false, true},
		{"ECDSA-256", FamilyECDSA, StatusOK, false, false, true},
		{"ED25519", FamilyEdDSA, StatusOK, false, false, true},
		{"DH-1024", FamilyDH, StatusWeak, false, false, true},
		{"DH-2048", FamilyDH, StatusLegacy, false, false, true},
		{"TLSv1", FamilyProtocol, StatusWeak, false, false, false},
		{"TLSv1.1", FamilyProtocol, StatusWeak, false, false, false},
		{"TLSv1.3", FamilyProtocol, StatusOK, false, false, false},
		{"ffdhe2048", FamilyDH, StatusLegacy, false, false, true},
		{"sha1WithRSAEncryption", FamilyRSA, StatusWeak, false, false, true},
		{"sha256WithRSAEncryption", FamilyRSA, StatusOK, false, false, true},
		{"ecdsa-with-SHA384", FamilyECDSA, StatusOK, false, false, true},
		{"ML-DSA-65", FamilyLatticeCyc, StatusOK, false, true, false},
		{"SLH-DSA-SHA2-128s", FamilyHashBased, StatusOK, false, true, false},
		{"TLS_AES_256_GCM_SHA384", FamilySymmetric, StatusOK, false, true, false},
		{"ECDHE-RSA-AES128-GCM-SHA256", FamilySymmetric, StatusOK, false, true, false},
		{"AES128-GCM-SHA256", FamilyRSA, StatusLegacy, false, false, true},
		{"DES-CBC3-SHA", FamilySymmetric, StatusWeak, false, false, false},
		{"ECDHE-RSA-RC4-SHA", FamilySymmetric, StatusWeak, false, false, false},
		{"something-new", FamilyUnknown, StatusOK, false, false, false},
	}
	for _, c := range cases {
		a := Lookup(c.name)
		if a.Family != c.family || a.Status != c.status || a.Hybrid != c.hybrid || a.PostQuantum != c.pq || a.QuantumVulnerable != c.qv {
			t.Errorf("%s: %+v, want family %s status %s hybrid %v pq %v qv %v", c.name, a, c.family, c.status, c.hybrid, c.pq, c.qv)
		}
		if a.Name != c.name {
			t.Errorf("%s: name %q", c.name, a.Name)
		}
		if (a.Status != StatusOK) && a.Note == "" {
			t.Errorf("%s: %s with no note", c.name, a.Status)
		}
	}
}

func TestKeyName(t *testing.T) {
	for in, want := range map[[2]any]string{
		{"RSA", 2048}: "RSA-2048", {"rsa", 0}: "RSA", {"ED25519", 256}: "ED25519", {"ECDSA", 384}: "ECDSA-384",
	} {
		if got := KeyName(in[0].(string), in[1].(int)); got != want {
			t.Errorf("KeyName(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestAnalyze(t *testing.T) {
	c := store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "RSA", Bits: 2048}, {Type: "ED25519", Bits: 256}, {Type: "DSA", Bits: 1024}},
		SSHSource: "g",
		SSH: map[string][]string{
			"kex":     {"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "diffie-hellman-group14-sha1", "ext-info-s", "kex-strict-s-v00@openssh.com"},
			"ciphers": {"chacha20-poly1305@openssh.com", "aes256-cbc"},
			"macs":    {"hmac-sha2-256-etm@openssh.com"},
		},
		LoginKeys: map[string]int{"RSA": 4, "ED25519": 9},
		TLS: []store.CryptoTLS{
			{Name: "example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519MLKEM768",
				Key: store.CryptoKey{Type: "ECDSA", Bits: 256}, SigAlg: "ecdsa-with-SHA384", NotAfter: time.Unix(1800000000, 0)},
			{Name: "old.example.com", Protocol: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256", Group: "X25519",
				Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha1WithRSAEncryption"},
		},
		NginxProtocols: []string{"TLSv1", "TLSv1.2", "TLSv1.3"},
		NginxCurves:    []string{"X25519MLKEM768", "X25519"},
		NginxCiphers:   []string{"HIGH", "!aNULL", "ECDHE+AESGCM", "DES-CBC3-SHA"},
	}
	inv := Analyze(c, "")
	if inv.Severity != "medium" {
		t.Errorf("severity %q", inv.Severity)
	}
	var weak []string
	for _, it := range inv.Weak {
		weak = append(weak, it.Area+":"+it.Name)
	}
	want := "ssh-kex:diffie-hellman-group14-sha1 ssh-cipher:aes256-cbc tls-sig:sha1WithRSAEncryption nginx-protocol:TLSv1 nginx-cipher:DES-CBC3-SHA"
	if got := strings.Join(weak, " "); got != want {
		t.Errorf("weak:\n%s\nwant\n%s", got, want)
	}
	if inv.SSHPQ != "sntrup761x25519-sha512@openssh.com" || !inv.SSHKnown || inv.SSHFromFiles {
		t.Errorf("ssh pq %q known %v files %v", inv.SSHPQ, inv.SSHKnown, inv.SSHFromFiles)
	}
	if inv.TLSChecked != 2 || inv.TLSPQ != 1 || inv.TLS[0].PQ() != "X25519MLKEM768" || inv.TLS[1].PQ() != "" {
		t.Errorf("tls checked %d pq %d", inv.TLSChecked, inv.TLSPQ)
	}
	if inv.TLS[1].Key.Status != StatusLegacy {
		t.Errorf("RSA-2048 cert: %s", inv.TLS[1].Key.Status)
	}
	for _, it := range inv.Items {
		if strings.HasPrefix(it.Name, "ext-info") || strings.HasPrefix(it.Name, "kex-strict") || it.Name == "HIGH" || it.Name == "ECDHE+AESGCM" {
			t.Errorf("not an algorithm: %s", it.Name)
		}
	}
	if len(inv.Logins) != 2 || inv.Logins[0].Name != "ED25519" || inv.Logins[0].Count != 9 {
		t.Errorf("logins %+v", inv.Logins)
	}
	s := inv.Summary()
	if !strings.HasPrefix(s, "Weak cryptography in use: SSH key exchange diffie-hellman-group14-sha1") || !strings.Contains(s, "(old.example.com)") {
		t.Errorf("summary %q", s)
	}

	if inv := Analyze(store.HostCrypto{HostKeys: []store.CryptoKey{{Type: "ED25519"}}}, ""); inv.Severity != "" || len(inv.Weak) != 0 || inv.Summary() != "" {
		t.Errorf("clean host: %+v", inv)
	}
	// Only sshd_config's explicit lines: modifiers stripped, removals skipped.
	inv = Analyze(store.HostCrypto{SSHSource: "files", SSH: map[string][]string{"kex": {"+mlkem768x25519-sha256", "-diffie-hellman-group1-sha1"}}}, "")
	if !inv.SSHFromFiles || inv.SSHPQ != "mlkem768x25519-sha256" || len(inv.Weak) != 0 {
		t.Errorf("files: %+v", inv)
	}
}

func TestMentions(t *testing.T) {
	cases := []struct {
		alg, text string
		want      bool
	}{
		{"mlkem768x25519-sha256", "New attack on ML-KEM implementations", true},
		{"mlkem768x25519-sha256", "new attack on ml-kem implementations", true}, // the prefilter ignores case too
		{"mlkem768x25519-sha256", "XML-KEMS are not a thing", false},
		{"X25519MLKEM768", "Kyber implementations leak timing", true},
		{"sntrup761x25519-sha512", "Kyber implementations leak timing", false},
		{"sntrup761x25519-sha512", "NTRU Prime parameters revisited", true},
		{"RSA-2048", "RSA-2048 factored, researchers claim", true},
		{"rsa-sha2-512", "RSA Conference 2027 keynotes", false},
		{"ssh-rsa", "SHA-1 chosen-prefix collision now cheaper", true},
		{"ssh-dss", "ECDSA nonce bias", false},
		{"ecdsa-sha2-nistp256", "ECDSA nonce bias", true},
		// Debian's advisories say "DSA" and mean nothing about keys.
		{"DSA-1024", "Debian APT man-in-the-middle can swap a package after verification (DSA-6012-1, Debian Security Advisory)", false},
		{"DSA", "Debian Security Advisory DSA 6012", false},
		{"ssh-dss", "OpenSSH drops DSA keys entirely", true},
	}
	for _, c := range cases {
		if got := Lookup(c.alg).Mentions(c.text); got != c.want {
			t.Errorf("%s in %q: %v", c.alg, c.text, got)
		}
	}
}
