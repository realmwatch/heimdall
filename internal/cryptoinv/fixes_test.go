// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"strings"
	"testing"
)

// Every issue has its stable kind, and the ones a change fixes say
// which.
func TestIssueKindsAndActions(t *testing.T) {
	for key, d := range IssueDefs {
		if d.Kind == "" || d.Key != key {
			t.Errorf("%s: kind %q key %q", key, d.Kind, d.Key)
		}
	}
	inv := Analyze(typical(), "1:9.6p1-3ubuntu13.20")
	got := map[string]string{}
	for _, i := range inv.Issues {
		got[i.Kind] = i.Action
	}
	want := map[string]string{
		KindTLSOldProtocols: ActionNginxTLSProfile, KindSSHDSAHostKey: ActionSSHHostKeyRemove,
		KindRSA2048: "", KindTLSNoPQ: "",
	}
	for k, a := range want {
		if ga, ok := got[k]; !ok || ga != a {
			t.Errorf("kind %s: action %q (present %v), want %q; all %v", k, ga, ok, a, got)
		}
	}
	// OpenSSH's own defaults are nothing for ssh.crypto_defaults to drop.
	if _, ok := got[KindSSHWeakAlgs]; ok {
		t.Errorf("defaults raise ssh_weak_algs: %v", got)
	}
}

// A leftover RSA-1024 file isn't DSA: a leftover, but not the DSA
// removal's job.
func TestLeftoverNotDSA(t *testing.T) {
	c := typical()
	c.HostKeys[0].Type = "RSA"
	c.SSHHostKeyFiles, c.SSHHostKeyDefaults = []string{"ssh_host_ed25519_key"}, false
	i := issue(Analyze(c, "9.6p1"), IssueSSHLeftover)
	if i.Kind != KindSSHLeftoverKey || i.Action != "" {
		t.Errorf("RSA leftover: %+v", i)
	}
}

// nginx before 1.23.4 with no ssl_protocols accepts TLS 1.0 and 1.1.
func TestNginxDefaultProtocols(t *testing.T) {
	c := typical()
	c.NginxProtocols, c.NginxCiphers = nil, nil
	if i := issue(AnalyzeHost(c, Packages{SSH: "9.6p1", Nginx: "1.18.0-6ubuntu14.4"}), IssueTLSOld); i.Kind != KindTLSOldProtocols ||
		i.Verdict != VerdictConfigured || i.Action != ActionNginxTLSProfile ||
		!strings.Contains(i.Detail, "nginx 1.18.0's default accepts TLS 1.0/1.1") || !strings.Contains(i.Detail, "TLS 1.0 on by default, not tested") {
		t.Errorf("1.18 default: %+v", i)
	}
	// The probes still decide.
	c.TLSAccept = map[string]bool{"tls1": true, "tls1_1": false}
	if i := issue(AnalyzeHost(c, Packages{Nginx: "1.18.0-6ubuntu14.4"}), IssueTLSOld); i.Verdict != VerdictAccepted || !strings.Contains(i.Detail, "TLS 1.1 refused") {
		t.Errorf("probed: %+v", i)
	}
	c.TLSAccept = map[string]bool{"tls1": false, "tls1_1": false}
	if i := issue(AnalyzeHost(c, Packages{Nginx: "1.18.0-6ubuntu14.4"}), IssueTLSOld); i.Verdict != VerdictRefused {
		t.Errorf("refused: %+v", i)
	}
	c.TLSAccept = nil
	// 1.23.4 and later default to TLS 1.2 and 1.3; and a set
	// ssl_protocols isn't the default.
	for _, p := range []Packages{{Nginx: "1.24.0-2ubuntu7"}, {Nginx: "1.26.2-1~jammy"}, {}} {
		if i := issue(AnalyzeHost(c, p), IssueTLSOld); i.Key != "" {
			t.Errorf("%+v: %+v", p, i)
		}
	}
	c.NginxProtocols = []string{"TLSv1.2", "TLSv1.3"}
	if i := issue(AnalyzeHost(c, Packages{Nginx: "1.18.0-6ubuntu14.4"}), IssueTLSOld); i.Key != "" {
		t.Errorf("set protocols: %+v", i)
	}
	// No TLS at all: nothing to say.
	c = typical()
	c.NginxProtocols, c.NginxCiphers, c.TLS = nil, nil, nil
	if i := issue(AnalyzeHost(c, Packages{Nginx: "1.18.0-6ubuntu14.4"}), IssueTLSOld); i.Key != "" {
		t.Errorf("no TLS: %+v", i)
	}
}

// sshd_config that sets weak algorithms gets ssh.crypto_defaults, and a
// warning when it turns ssh-rsa back on.
func TestSSHWeakExplicit(t *testing.T) {
	c := typical()
	c.SSH = map[string][]string{"kex": {"+diffie-hellman-group1-sha1"}}
	i := issue(Analyze(c, "9.6p1"), IssueSSHWeak)
	if i.Kind != KindSSHWeakAlgs || i.Action != ActionSSHCryptoDefaults || i.Warning != "" {
		t.Errorf("explicit kex: %+v", i)
	}
	c.SSH = map[string][]string{"pubkeyalgs": {"+ssh-rsa"}, "hostkeyalgs": {"+ssh-rsa-cert-v01@openssh.com"}}
	i = issue(Analyze(c, "9.6p1"), IssueSSHWeak)
	if i.Action != ActionSSHCryptoDefaults || !strings.Contains(i.Warning, "an old client") || !strings.Contains(i.Warning, "ssh-rsa") {
		t.Errorf("ssh-rsa: %+v", i)
	}
	// sshd -G's lists: ssh-rsa on OpenSSH 8.8 or later was set; on 8.4
	// it's the default, nothing to drop.
	g := typical()
	g.SSHSource, g.SSH = "g", map[string][]string{"kex": {"curve25519-sha256"}, "pubkeyalgs": {"ssh-ed25519", "ssh-rsa"}}
	if i := issue(Analyze(g, "9.6p1"), IssueSSHWeak); i.Action != ActionSSHCryptoDefaults || i.Warning == "" {
		t.Errorf("-G 9.6: %+v", i)
	}
	if i := issue(Analyze(g, "8.4p1"), IssueSSHWeak); i.Key != "" && (i.Action != "" || i.Warning != "") {
		t.Errorf("-G 8.4: %+v", i)
	}
}

func TestUpstreamVersion(t *testing.T) {
	for in, want := range map[string]string{"1.18.0-6ubuntu14.4": "1.18.0", "1:1.24.0-2": "1.24.0", "1.26.2-1~jammy": "1.26.2", "": "", "abc": ""} {
		if got := upstreamVersion(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if !versionBefore("1.18.0", "1.23.4") || versionBefore("1.23.4", "1.23.4") || versionBefore("1.24.0", "1.23.4") || !versionBefore("1.9.15", "1.23.4") {
		t.Error("versionBefore")
	}
}
