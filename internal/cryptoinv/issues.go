// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Verdict is how much an issue matters on a host, from what was really
// seen rather than what a config file lists.
type Verdict string

const (
	VerdictAccepted   Verdict = "accepted"   // a client gets it today
	VerdictFixNow     Verdict = "fixnow"     // nothing used is weak, but a setting would fix it now
	VerdictConfigured Verdict = "configured" // listed, not tested
	VerdictUnknown    Verdict = "unknown"
	VerdictLeftover   Verdict = "leftover" // a file nothing loads
	VerdictRefused    Verdict = "refused"  // listed, but OpenSSL refuses it
	VerdictPlan       Verdict = "plan"     // fine today; plan the change
)

// Verdicts, worst first.
var Verdicts = []Verdict{VerdictAccepted, VerdictFixNow, VerdictConfigured, VerdictUnknown, VerdictLeftover, VerdictRefused, VerdictPlan}

var verdictLabels = map[Verdict]string{
	VerdictAccepted: "Accepted now", VerdictFixNow: "Can fix now", VerdictConfigured: "Configured, not tested",
	VerdictUnknown: "Unknown", VerdictLeftover: "Leftover file", VerdictRefused: "Configured but refused", VerdictPlan: "Plan for it",
}

// Label is v for people.
func (v Verdict) Label() string { return verdictLabels[v] }

// Rank is v's place in Verdicts: lower is worse.
func (v Verdict) Rank() int {
	if i := slices.Index(Verdicts, v); i >= 0 {
		return i
	}
	return len(Verdicts)
}

// Issue is one thing to do about a host's cryptography.
type Issue struct {
	Key string `json:"key"` // an IssueDef's
	// Kind is the issue's stable name for tools (Kinds): a change
	// management tool can check that a fix cleared it.
	Kind    string   `json:"kind"`
	Verdict Verdict  `json:"verdict"`
	Detail  string   `json:"detail"`          // this host's specifics
	Names   []string `json:"names,omitempty"` // the site names it concerns
	Fix     []string `json:"fix,omitempty"`   // this host's fix lines, when the issue's own don't fit
	// Action is the change action that fixes it on this host (Action*),
	// "" when none does.
	Action string `json:"action,omitempty"`
	// Params are the action's parameters for this host (the {params}
	// of the action link), nil for none.
	Params map[string]string `json:"params,omitempty"`
	// CertbotCert is the certbot lineage an rsa_2048 issue is about
	// (its /etc/letsencrypt/renewal/<name>.conf exists), "" for the rest.
	CertbotCert string `json:"certbot_cert,omitempty"`
	// Warning is what to check before proposing the fix, "" nothing.
	Warning string `json:"warning,omitempty"`
	// NeedsCollector is the collector version ("0.5.53") that would settle
	// an untested or unknown verdict, when the host's is older; "" when
	// its collector already reports what's needed (internal/report sets it).
	NeedsCollector string `json:"needs_collector,omitempty"`
}

// Kinds: Issue.Kind's values.
const (
	KindTLSOldProtocols   = "tls_old_protocols"   // nginx lists, or defaults to, old TLS protocols or ciphers
	KindTLSWeakNegotiated = "tls_weak_negotiated" // a handshake used something weak
	KindSSHWeakAlgs       = "ssh_weak_algs"
	KindSSHDSAHostKey     = "ssh_dsa_hostkey"      // a DSA host key file sshd doesn't load
	KindSSHLeftoverKey    = "ssh_leftover_hostkey" // another weak host key file sshd doesn't load
	KindSSHUnknown        = "ssh_unknown"
	KindRSA2048           = "rsa_2048"
	KindTLSNoPQ           = "tls_no_pq"
	KindSSHNoPQ           = "ssh_no_pq"
	KindSSHWeakLoginKeys  = "ssh_weak_login_keys"
	KindPQOSTooOld        = "pq_os_too_old"     // OpenSSL or OpenSSH can't do post-quantum: an OS upgrade
	KindVPNNoPQ           = "vpn_no_pq"         // a VPN's key exchange is classical, or may be
	KindSvcTLSWeak        = "service_tls_weak"  // a mail, database or LDAP service negotiates weak TLS
	KindSvcTLSNoPQ        = "service_tls_no_pq" // ... or no post-quantum group
	KindSigningWeak       = "signing_key_weak"  // an apt signing key or app public key is breakable now
	KindCNSA2Gap          = "cnsa2_gap"         // post-quantum, but not to CNSA 2.0 (cnsa2 policy only)
)

// Actions: the change actions that fix an issue (Issue.Action), through
// a change-management tool's action link.
const (
	// ActionNginxTLSProfile switches nginx to Mozilla's intermediate
	// profile wherever old protocols or ciphers are set, or sets it at
	// http level where nginx uses its old default.
	ActionNginxTLSProfile = "nginx.tls_profile"
	// ActionSSHHostKeyRemove moves host key files sshd doesn't load to a
	// backup.
	ActionSSHHostKeyRemove = "ssh.hostkey_remove"
	// ActionSSHCryptoDefaults drops sshd_config lines that enable
	// algorithms outside OpenSSH's defaults. One host at a time.
	ActionSSHCryptoDefaults = "ssh.crypto_defaults"
	// ActionNginxTLSPQ turns on post-quantum key exchange in nginx
	// (params policy: practical or cnsa2), where OpenSSL is 3.5 or later.
	ActionNginxTLSPQ = "nginx.tls_pq"
	// ActionSSHPQKex puts a post-quantum key exchange back into sshd's
	// KexAlgorithms. No params; one host at a time.
	ActionSSHPQKex = "ssh.pq_kex"
	// ActionOSReleaseUpgrade is the release-upgrade runbook to the next
	// LTS (params from, to). One host at a time, never automatic.
	ActionOSReleaseUpgrade = "os.release_upgrade"
	// ActionCertbotKeyType reissues a certbot certificate with an ECDSA
	// key (params cert, key_type ecdsa, curve). One certificate at a time.
	ActionCertbotKeyType = "certbot.key_type"
)

// Def is the issue's description.
func (i Issue) Def() IssueDef { return IssueDefs[i.Key] }

// IssueDef says what an issue is, why it matters and how to fix it, once
// for every host it's on.
type IssueDef struct {
	Key     string
	Kind    string // Issue.Kind, unless the host's issue says otherwise
	Title   string
	Why     string
	Fix     string // a snippet to copy
	FixNote string
}

// Issue keys.
const (
	IssueTLSOld       = "tls-old"
	IssueTLSWeak      = "tls-weak"
	IssueSSHWeak      = "ssh-weak"
	IssueSSHLeftover  = "ssh-leftover"
	IssueSSHUnknown   = "ssh-unknown"
	IssueRSA2048      = "rsa-2048"
	IssueTLSNoPQ      = "tls-no-pq"
	IssueSSHNoPQ      = "ssh-no-pq"
	IssueLoginWeak    = "login-weak"
	IssuePQOSOld      = "pq-os-old"
	IssueVPNNoPQ      = "vpn-no-pq"
	IssueSvcTLSWeak   = "svc-tls-weak"
	IssueSvcTLSNoPQ   = "svc-tls-no-pq"
	IssueSigningWeak  = "signing-weak"
	IssueCNSA2Gap     = "cnsa2-gap"
	mozIntermediate   = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305"
	harvestNowDecrypt = "Traffic recorded today could be decrypted once a large quantum computer exists (\"harvest now, decrypt later\"). Hybrid key exchange closes that while keeping today's protection."
)

// IssueDefs are every issue, by key.
var IssueDefs = map[string]IssueDef{
	IssueTLSOld: {Key: IssueTLSOld, Kind: KindTLSOldProtocols, Title: "nginx still allows old TLS protocols or ciphers",
		Why: "TLS 1.0 and 1.1 are retired (RFC 8996), 3DES leaks with enough traffic (Sweet32), and RSA key exchange has no forward secrecy: whoever gets the key later can decrypt what was recorded. No current browser needs any of them.",
		Fix: "# Mozilla's \"intermediate\" profile, wherever ssl_protocols and ssl_ciphers are set\n" +
			"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers " + mozIntermediate + ";\nssl_prefer_server_ciphers off;\n\n" +
			"sudo nginx -t && sudo systemctl reload nginx",
		FixNote: "Find every place it's set: grep -rn 'ssl_protocols\\|ssl_ciphers' /etc/nginx /etc/letsencrypt. Where every probe says refused, OpenSSL already blocks them and this is tidying the config, not closing a hole."},
	IssueTLSWeak: {Key: IssueTLSWeak, Kind: KindTLSWeakNegotiated, Title: "A site negotiates weak TLS",
		Why: "A real handshake with the site used it, so visitors get it today.",
		Fix: "# A SHA-1 signature or a key under 2048 bits: reissue the certificate\nsudo certbot renew --cert-name example.com --key-type ecdsa --force-renewal\n# A weak protocol or cipher: apply Mozilla's intermediate profile (see the nginx issue)"},
	IssueSSHWeak: {Key: IssueSSHWeak, Kind: KindSSHWeakAlgs, Title: "sshd offers weak algorithms",
		Why:     "A client that asks for one gets it: SHA-1 signatures and key exchange, CBC ciphers, MD5 MACs and DSA keys are broken or retired.",
		FixNote: "sshd takes the first value it reads, so put the lines in a file it reads first (on Ubuntu /etc/ssh/sshd_config.d/10-crypto.conf), then: sudo sshd -t && sudo systemctl reload ssh"},
	IssueSSHLeftover: {Key: IssueSSHLeftover, Kind: KindSSHLeftoverKey, Title: "Old SSH host key files nothing uses",
		Why:     "sshd doesn't load them (OpenSSH stopped using DSA keys in 7.0 and removed them in 9.8), so no connection uses them; but scanners and audits still find the files.",
		FixNote: "Check first that nothing names it: sudo sshd -T | grep -i '^hostkey'"},
	IssueSSHUnknown: {Key: IssueSSHUnknown, Kind: KindSSHUnknown, Title: "What sshd offers is unknown",
		Why: "sshd -G needs root, and sshd_config doesn't list the algorithms itself, so they're OpenSSH's defaults; which those are depends on its version, which this collector didn't report. Unknown isn't the same as fine.",
		Fix: "# Update the collector to 0.5.53 or later (re-run its install.sh):\n# it reports OpenSSH's version, so the defaults can be worked out"},
	IssueRSA2048: {Key: IssueRSA2048, Kind: KindRSA2048, Title: "RSA-2048 keys",
		Why: "Fine today, but NIST deprecates 112-bit security after 2030. ECDSA P-256 certificates and Ed25519 SSH keys are stronger, smaller and faster, and switching costs nothing at the next renewal.",
		Fix: "# Let's Encrypt: switch at the next renewal\nsudo certbot renew --cert-name example.com --key-type ecdsa --force-renewal\n" +
			"# SSH: clients already prefer the Ed25519 host key; drop the RSA one's HostKey line when nothing needs it",
		FixNote: "A certificate valid for about 15 years is usually Cloudflare's Origin CA: create an ECDSA one in Cloudflare (SSL/TLS, Origin Server) and swap it in."},
	IssueTLSNoPQ: {Key: IssueTLSNoPQ, Kind: KindTLSNoPQ, Title: "No post-quantum TLS",
		Why:     harvestNowDecrypt + " nginx gets X25519MLKEM768 from OpenSSL 3.5 or later.",
		Fix:     "# With OpenSSL 3.5 or later\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
		FixNote: "OpenSSL 3.0 (Ubuntu 22.04 and 24.04) has no ML-KEM: it takes an OS release with OpenSSL 3.5 or later. Nothing to change until then."},
	IssueSSHNoPQ: {Key: IssueSSHNoPQ, Kind: KindSSHNoPQ, Title: "No post-quantum SSH",
		Why:     harvestNowDecrypt + " OpenSSH offers sntrup761x25519 from 8.5, prefers it from 9.0, and adds mlkem768x25519 in 9.9.",
		Fix:     "# OpenSSH 8.5 or later: put it back in sshd_config\nKexAlgorithms ^sntrup761x25519-sha512@openssh.com",
		FixNote: "Older OpenSSH (Ubuntu 20.04 has 8.2) needs an OS upgrade."},
	IssueLoginWeak: {Key: IssueLoginWeak, Kind: KindSSHWeakLoginKeys, Title: "People log in with weak SSH keys",
		Why: "sshd still accepts a DSA key or an RSA key under 2048 bits, and those can be broken.",
		Fix: "# Each person: make an Ed25519 key, add it, then remove the old one from authorized_keys\nssh-keygen -t ed25519"},
	IssuePQOSOld: {Key: IssuePQOSOld, Kind: KindPQOSTooOld, Title: "This OS can't do post-quantum key exchange",
		Why:     harvestNowDecrypt + " Its OpenSSL (ML-KEM for TLS from 3.5) or OpenSSH (post-quantum from 8.5) is too old, and the distro won't backport it: it takes a newer release. Ubuntu 26.04 and Debian 13 ship both.",
		FixNote: "One LTS at a time: Ubuntu 22.04 goes to 24.04, then 26.04 (24.04 still has OpenSSL 3.0, so TLS waits for the second step). Ubuntu offers an LTS-to-LTS upgrade from its first point release (26.04.1). Snapshot the server first."},
	IssueVPNNoPQ: {Key: IssueVPNNoPQ, Kind: KindVPNNoPQ, Title: "VPN key exchange isn't post-quantum",
		Why: harvestNowDecrypt + " A VPN carries everything between your sites, which makes recorded VPN traffic the first thing worth harvesting: fix it before certificates and signatures, which only matter once a quantum computer exists."},
	IssueSvcTLSWeak: {Key: IssueSvcTLSWeak, Kind: KindSvcTLSWeak, Title: "A mail, database or LDAP service negotiates weak TLS",
		Why:     "A real handshake with the service used it, so its clients get it today.",
		FixNote: "Postfix: smtpd_tls_mandatory_protocols = >=TLSv1.2 and smtpd_tls_protocols = >=TLSv1.2; Dovecot: ssl_min_protocol = TLSv1.2; PostgreSQL: ssl_min_protocol_version = 'TLSv1.2'; MySQL: tls_version = TLSv1.2,TLSv1.3."},
	IssueSvcTLSNoPQ: {Key: IssueSvcTLSNoPQ, Kind: KindSvcTLSNoPQ, Title: "Mail, database or LDAP TLS isn't post-quantum",
		Why:     harvestNowDecrypt + " These services use the same OpenSSL as nginx, so they get ML-KEM from OpenSSL 3.5, mostly by default.",
		FixNote: "With OpenSSL 3.5 or later most services offer X25519MLKEM768 by default; Postfix needs tls_eecdh_auto_curves to include it (or left at its default)."},
	IssueSigningWeak: {Key: IssueSigningWeak, Kind: KindSigningWeak, Title: "A signing key is breakable now",
		Why:     "A DSA key or an RSA key under 2048 bits can be forged with today's computers: an apt repository signed with one can be impersonated, and an app's tokens signed with one can be forged.",
		Fix:     "# An apt repository: its vendor must re-key; remove the repository if nothing needs it\n# Laravel Passport: new keys (existing tokens stop working)\nphp artisan passport:keys --force --length=4096",
		FixNote: "Every RSA, ECDSA and Ed25519 signing key is quantum-vulnerable, but there's nothing to switch to yet: apt and Passport have no post-quantum signatures."},
	IssueCNSA2Gap: {Key: IssueCNSA2Gap, Kind: KindCNSA2Gap, Title: "Post-quantum, but short of CNSA 2.0",
		Why:     "This org's policy is NSA's CNSA 2.0, which wants ML-KEM-1024 (not ML-KEM-768 or NTRU Prime), AES-256 and SHA-384 or better. What's used resists a quantum computer; it's not yet what CNSA 2.0 lists.",
		Fix:     "# nginx with OpenSSL 3.5 or later\nssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;\nssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
		FixNote: "OpenSSH has no ML-KEM-1024 key exchange yet; mlkem768x25519 is the best it offers."},
}

var probeLabels = map[string]string{"tls1": "TLS 1.0", "tls1_1": "TLS 1.1", "3des": "3DES", "rsakex": "RSA key exchange"}

var sshKeywords = map[string]string{AreaKex: "KexAlgorithms", AreaCipher: "Ciphers", AreaMAC: "MACs", AreaHostKeyAlg: "HostKeyAlgorithms", AreaPubKeyAlg: "PubkeyAcceptedAlgorithms"}

// issues works out inv's issues, worst first.
func issues(inv *Inventory) []Issue {
	var out []Issue

	// nginx's old profile, as the probes found it.
	configured := map[string]bool{}
	var other []string
	for _, it := range inv.Items {
		if !strings.HasPrefix(it.Area, "nginx-") {
			continue
		}
		if p := it.Probe(); p != "" {
			configured[p] = true
		} else if it.Status == StatusWeak && !slices.Contains(other, it.Name) {
			other = append(other, it.Name)
		}
	}
	// nginx before 1.23.4 accepts TLS 1.0 and 1.1 unless ssl_protocols
	// says otherwise.
	defaultOld := inv.NginxDefaultProtocols && versionBefore(inv.NginxVersion, "1.23.4")
	byDefault := map[string]bool{}
	if defaultOld {
		for _, p := range []string{"tls1", "tls1_1"} {
			byDefault[p] = !configured[p]
			configured[p] = true
		}
	}
	var parts []string
	v := Verdict("")
	worse := func(w Verdict) {
		if v == "" || w.Rank() < v.Rank() {
			v = w
		}
	}
	for _, p := range []string{"tls1", "tls1_1", "3des", "rsakex"} {
		ok, tested := inv.TLSAccept[p]
		switch {
		case tested && ok:
			parts = append(parts, probeLabels[p]+" accepted")
			worse(VerdictAccepted)
		case !configured[p]:
		case tested:
			parts = append(parts, probeLabels[p]+" refused")
			worse(VerdictRefused)
		default:
			if byDefault[p] {
				parts = append(parts, probeLabels[p]+" on by default, not tested")
			} else {
				parts = append(parts, probeLabels[p]+" listed, not tested")
			}
			worse(VerdictConfigured)
		}
	}
	if len(other) > 0 {
		parts = append(parts, "also lists "+strings.Join(other, ", "))
		worse(VerdictConfigured)
	}
	if v != "" {
		d := strings.Join(parts, "; ")
		if defaultOld {
			d = "nginx " + inv.NginxVersion + "'s default accepts TLS 1.0/1.1 (no ssl_protocols is set): " + d
		}
		out = append(out, Issue{Key: IssueTLSOld, Verdict: v, Detail: d, Action: ActionNginxTLSProfile, Params: map[string]string{"profile": "intermediate"}})
	}

	// What handshakes really used.
	var served []string
	var servedNames []string
	for _, r := range inv.TLS {
		var weak []string
		for _, it := range []*Item{r.Protocol, r.Cipher, r.Key, r.Sig} {
			if it != nil && it.Status == StatusWeak {
				weak = append(weak, it.Name)
			}
		}
		if len(weak) > 0 {
			served = append(served, r.Name+": "+strings.Join(weak, ", "))
			servedNames = append(servedNames, r.Name)
		}
	}
	if len(served) > 0 {
		out = append(out, Issue{Key: IssueTLSWeak, Verdict: VerdictAccepted, Detail: strings.Join(served, "; "), Names: servedNames})
	}

	// sshd.
	var weakSSH, oldSigs []string
	inferred, explicit := false, false
	drop := map[string][]string{}
	for _, it := range inv.Items {
		kw := sshKeywords[it.Area]
		if kw == "" || it.Status != StatusWeak {
			continue
		}
		explicit = explicit || it.explicit
		if it.explicit && (it.Area == AreaHostKeyAlg || it.Area == AreaPubKeyAlg) && oldSignature(it.Name) && !slices.Contains(oldSigs, it.Name) {
			oldSigs = append(oldSigs, it.Name)
		}
		if !slices.Contains(weakSSH, it.Name) {
			weakSSH = append(weakSSH, it.Name)
		}
		inferred = inferred || it.Inferred
		if !slices.Contains(drop[kw], it.Name) {
			drop[kw] = append(drop[kw], it.Name)
		}
	}
	var fix []string
	for _, a := range []string{AreaKex, AreaCipher, AreaMAC, AreaHostKeyAlg, AreaPubKeyAlg} {
		if names := drop[sshKeywords[a]]; len(names) > 0 {
			fix = append(fix, sshKeywords[a]+" -"+strings.Join(names, ","))
		}
	}
	var leftovers, leftFix []string
	dsaLeft := false
	for _, k := range inv.HostKeys {
		switch {
		case k.Leftover && k.Status != StatusOK:
			dsaLeft = dsaLeft || strings.HasPrefix(k.Name, "DSA")
			file := "/etc/ssh/" + hostKeyFile(strings.SplitN(k.Name, "-", 2)[0])
			leftovers = append(leftovers, k.Name+" ("+file+")")
			leftFix = append(leftFix, "sudo rm "+file+" "+file+".pub")
		case !k.Leftover && k.Status == StatusWeak:
			weakSSH = append(weakSSH, "host key "+k.Name)
			fix = append(fix, "# remove the HostKey line for /etc/ssh/"+hostKeyFile(strings.SplitN(k.Name, "-", 2)[0]))
		}
	}
	if len(weakSSH) > 0 {
		d := strings.Join(weakSSH, ", ")
		if inferred {
			d += " (OpenSSH " + inv.SSHVersion + "'s defaults)"
		}
		i := Issue{Key: IssueSSHWeak, Verdict: VerdictAccepted, Detail: d, Fix: fix}
		if explicit {
			i.Action = ActionSSHCryptoDefaults
		}
		if len(oldSigs) > 0 {
			i.Warning = "sshd_config turns " + strings.Join(oldSigs, " and ") + " back on, which OpenSSH leaves off by default: an old client (a deploy tool, a CI runner, an old SSH library) probably needs it. Check before proposing."
		}
		out = append(out, i)
	}
	if len(leftovers) > 0 {
		d := strings.Join(leftovers, ", ") + ": not loaded by sshd"
		if inv.HostKeysGuessed {
			d += ", unless sshd_config names it"
		}
		i := Issue{Key: IssueSSHLeftover, Verdict: VerdictLeftover, Detail: d, Fix: leftFix}
		if dsaLeft {
			i.Kind, i.Action, i.Params = KindSSHDSAHostKey, ActionSSHHostKeyRemove, map[string]string{"type": "dsa"}
		}
		out = append(out, i)
	}
	switch {
	case !inv.SSHKnown && inv.src == "":
		out = append(out, Issue{Key: IssueSSHUnknown, Verdict: VerdictUnknown, Detail: "sshd_config isn't readable by the collector"})
	case !inv.SSHKnown:
		out = append(out, Issue{Key: IssueSSHUnknown, Verdict: VerdictUnknown, Detail: "sshd -G didn't run, sshd_config doesn't set KexAlgorithms, and OpenSSH's version is unknown"})
	case inv.SSHPQ == "" && sshAtLeast(inv.SSHVersion, 8, 5):
		// OpenSSH 8.5 and later offer one by default, so KexAlgorithms
		// is set and leaves it out. Older: pq_os_too_old.
		pq := "sntrup761x25519"
		if sshAtLeast(inv.SSHVersion, 9, 9) {
			pq = "mlkem768x25519 and sntrup761x25519"
		}
		out = append(out, Issue{Key: IssueSSHNoPQ, Verdict: VerdictFixNow, Action: ActionSSHPQKex,
			Detail: "OpenSSH " + inv.SSHVersion + " has " + pq + ", but sshd_config's KexAlgorithms leaves it out"})
	case inv.SSHPQ == "" && inv.SSHVersion == "":
		out = append(out, Issue{Key: IssueSSHNoPQ, Verdict: VerdictPlan, Detail: "OpenSSH (version unknown): no post-quantum key exchange offered"})
	}
	if os := osIssue(inv); os != nil {
		out = append(out, *os)
	}
	if v := vpnIssue(inv); v != nil {
		out = append(out, *v)
	}

	// Post-quantum TLS.
	if inv.TLSChecked > 0 && inv.TLSPQ == 0 {
		var names []string
		for _, r := range inv.TLS {
			names = append(names, r.Name)
		}
		i := Issue{Key: IssueTLSNoPQ, Verdict: VerdictPlan, Names: names,
			Detail: fmt.Sprintf("%d site name%s, none negotiated a post-quantum group", len(names), plural(len(names)))}
		switch {
		case opensslAtLeast(inv.OpenSSL, 3, 5):
			i.Verdict = VerdictFixNow
			i.Detail += "; OpenSSL " + inv.OpenSSL + " can: set ssl_ecdh_curve"
			if inv.nginx {
				i.Action, i.Params = ActionNginxTLSPQ, map[string]string{"policy": inv.Policy}
			}
		case inv.OpenSSL != "":
			i.Detail += "; OpenSSL " + inv.OpenSSL + " has no ML-KEM (it takes 3.5 or later): an OS upgrade first"
		}
		out = append(out, i)
	}
	out = append(out, serviceIssues(inv)...)
	if c := cnsa2Issue(inv); c != nil {
		out = append(out, *c)
	}

	// RSA-2048, certificates and loaded host keys. A certificate certbot
	// renews gets its own issue, with the action that reissues it.
	var rsaNames, rsaParts []string
	lineages := map[string][]string{}
	var lineageOrder []string
	for _, r := range inv.TLS {
		if r.Key == nil || r.Key.Name != "RSA-2048" {
			continue
		}
		if l := certbotLineage(inv, r.Name); l != nil && (l.KeyType == "" || l.KeyType == "rsa") && certbotNameOK(l.Name) {
			if _, ok := lineages[l.Name]; !ok {
				lineageOrder = append(lineageOrder, l.Name)
			}
			lineages[l.Name] = append(lineages[l.Name], r.Name)
			continue
		}
		rsaNames = append(rsaNames, r.Name)
	}
	for _, l := range lineageOrder {
		names := lineages[l]
		d := "certbot certificate " + l
		if len(names) > 1 || names[0] != l {
			d += " (" + shortList(names, 3) + ")"
		}
		if y := latestYear(inv.TLS, names); y > 0 {
			d += ", valid until " + strconv.Itoa(y)
		}
		out = append(out, Issue{Key: IssueRSA2048, Verdict: VerdictPlan, Detail: d, Names: names, CertbotCert: l,
			Action: ActionCertbotKeyType, Params: map[string]string{"cert": l, "key_type": "ecdsa", "curve": certbotCurve(inv.Policy)},
			Fix: []string{"sudo certbot renew --cert-name " + l + " --key-type ecdsa --elliptic-curve " + certbotCurve(inv.Policy) + " --force-renewal"}})
	}
	if len(rsaNames) > 0 {
		s := fmt.Sprintf("%d certificate%s (%s)", len(rsaNames), plural(len(rsaNames)), shortList(rsaNames, 3))
		if y := latestYear(inv.TLS, rsaNames); y > 0 {
			s += ", valid until " + strconv.Itoa(y)
		}
		rsaParts = append(rsaParts, s)
	}
	for _, k := range inv.HostKeys {
		if k.Name == "RSA-2048" && !k.Leftover {
			rsaParts = append(rsaParts, "SSH host key")
		}
	}
	if len(rsaParts) > 0 {
		out = append(out, Issue{Key: IssueRSA2048, Verdict: VerdictPlan, Detail: strings.Join(rsaParts, "; "), Names: rsaNames})
	}

	if s := signingIssue(inv); s != nil {
		out = append(out, *s)
	}

	// Logins.
	var weakLogins []string
	for _, it := range inv.Logins {
		if it.Status == StatusWeak {
			weakLogins = append(weakLogins, fmt.Sprintf("%s ×%d", it.Name, it.Count))
		}
	}
	if len(weakLogins) > 0 {
		out = append(out, Issue{Key: IssueLoginWeak, Verdict: VerdictAccepted, Detail: strings.Join(weakLogins, ", ")})
	}

	out = trafficIssues(inv, out) // what the TLS log says (traffic.go)

	for i := range out {
		if out[i].Kind == "" {
			out[i].Kind = IssueDefs[out[i].Key].Kind
		}
	}
	slices.SortStableFunc(out, func(a, b Issue) int { return a.Verdict.Rank() - b.Verdict.Rank() })
	return out
}

// oldSignature reports whether an SSH signature algorithm is one
// OpenSSH turned off by default: ssh-rsa (SHA-1) or ssh-dss, and their
// certificate forms.
func oldSignature(name string) bool {
	base, _, _ := strings.Cut(name, "-cert-v01@")
	return base == "ssh-rsa" || base == "ssh-dss"
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func shortList(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + fmt.Sprintf(" and %d more", len(s)-n)
}

func latestYear(rows []TLSRow, names []string) int {
	y := 0
	for _, r := range rows {
		if slices.Contains(names, r.Name) && !r.NotAfter.IsZero() && r.NotAfter.Year() > y {
			y = r.NotAfter.Year()
		}
	}
	return y
}

// opensslAtLeast reports whether OpenSSL version v is major.minor or
// later.
func opensslAtLeast(v string, major, minor int) bool {
	f := strings.SplitN(v, ".", 3)
	if len(f) < 2 {
		return false
	}
	a, err1 := strconv.Atoi(f[0])
	b, err2 := strconv.Atoi(strings.TrimRight(f[1], "abcdefghijklmnopqrstuvwxyz"))
	return err1 == nil && err2 == nil && (a > major || a == major && b >= minor)
}

// FixText is the snippet to copy: this host's fix lines, or the issue's.
func (i Issue) FixText() string {
	if len(i.Fix) > 0 {
		return strings.Join(i.Fix, "\n")
	}
	return i.Def().Fix
}

// AcceptText is what the acceptance probes found ("TLS 1.0 refused, RSA
// key exchange accepted"), or "".
func (inv *Inventory) AcceptText() string {
	var parts []string
	for _, p := range []string{"tls1", "tls1_1", "3des", "rsakex"} {
		if ok, tested := inv.TLSAccept[p]; tested {
			parts = append(parts, probeLabels[p]+map[bool]string{true: " accepted", false: " refused"}[ok])
		}
	}
	return strings.Join(parts, ", ")
}
