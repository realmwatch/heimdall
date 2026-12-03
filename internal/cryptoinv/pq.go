// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/realmwatch/heimdall/internal/store"
)

// Post-quantum readiness (Inventory.PQReadiness) under the org's policy.
const (
	PQReady     = "ready"      // every key exchange it uses resists a quantum computer
	PQConfig    = "config"     // its software can, a setting is in the way
	PQOSUpgrade = "os_upgrade" // its OpenSSL or OpenSSH can't: it takes an OS upgrade
	PQPlan      = "plan"       // post-quantum, but not to the policy's level (CNSA 2.0)
	PQUnknown   = "unknown"
)

// PQLabels name each readiness state for people.
var PQLabels = map[string]string{
	PQReady: "Ready", PQConfig: "Needs a config change", PQOSUpgrade: "Needs an OS upgrade",
	PQPlan: "Short of CNSA 2.0", PQUnknown: "Unknown",
}

// PQStates are the readiness states, in page order.
var PQStates = []string{PQOSUpgrade, PQConfig, PQPlan, PQUnknown, PQReady}

// readiness is inv's post-quantum state, from its issues.
func readiness(inv *Inventory) string {
	has := func(kind string, v ...Verdict) bool {
		return slices.ContainsFunc(inv.Issues, func(i Issue) bool {
			return i.Kind == kind && (len(v) == 0 || slices.Contains(v, i.Verdict))
		})
	}
	switch {
	case has(KindPQOSTooOld):
		return PQOSUpgrade
	case has(KindTLSNoPQ, VerdictFixNow) || has(KindSSHNoPQ):
		return PQConfig
	case !inv.SSHKnown:
		return PQUnknown
	case has(KindCNSA2Gap):
		return PQPlan
	}
	return PQReady
}

// releases are the LTS releases in order, and the first that ships
// OpenSSH 8.5 or later (post-quantum SSH) and OpenSSL 3.5 or later
// (ML-KEM for TLS).
var releases = map[string]struct {
	name     string
	lts      []string
	ssh, tls string
}{
	"ubuntu": {name: "Ubuntu", lts: []string{"16.04", "18.04", "20.04", "22.04", "24.04", "26.04"}, ssh: "22.04", tls: "26.04"},
	"debian": {name: "Debian", lts: []string{"9", "10", "11", "12", "13"}, ssh: "12", tls: "13"},
}

// releaseLess reports whether release a ("22.04", "12") is before b.
func releaseLess(a, b string) bool {
	return versionBefore(a, b)
}

// upgradePath is the releases from inv's OS up to the first that can
// do what it needs, one step at a time (the next LTS each time), or nil
// when its OS isn't one Heimdall knows.
func upgradePath(inv *Inventory, needSSH, needTLS bool) []string {
	r, ok := releases[inv.osID]
	if !ok || inv.osVer == "" {
		return nil
	}
	target := r.ssh
	if needTLS {
		target = r.tls
	}
	if !releaseLess(inv.osVer, target) {
		return nil
	}
	var out []string
	for _, v := range r.lts {
		if releaseLess(inv.osVer, v) && !releaseLess(target, v) {
			out = append(out, v)
		}
	}
	return out
}

// osIssue is pq_os_too_old: the host's OpenSSL or OpenSSH can't do
// post-quantum key exchange, so it takes an OS upgrade; nil when they
// can or their versions are unknown.
func osIssue(inv *Inventory) *Issue {
	needTLS := inv.OpenSSL != "" && !opensslAtLeast(inv.OpenSSL, 3, 5) && (inv.TLSChecked > 0 || inv.nginx || len(inv.Services) > 0)
	_, _, sshOK := sshVersion(inv.SSHVersion)
	needSSH := sshOK && !sshAtLeast(inv.SSHVersion, 8, 5)
	if !needTLS && !needSSH {
		return nil
	}
	var why []string
	if needTLS {
		why = append(why, "OpenSSL "+inv.OpenSSL+" has no ML-KEM for TLS (it takes 3.5 or later)")
	}
	if needSSH {
		why = append(why, "OpenSSH "+inv.SSHVersion+" has no post-quantum key exchange (it takes 8.5 or later)")
	}
	i := &Issue{Key: IssuePQOSOld, Verdict: VerdictPlan, Detail: strings.Join(why, "; ")}
	path := upgradePath(inv, needSSH, needTLS)
	r, known := releases[inv.osID]
	switch {
	case !known:
		i.Detail += ": it takes an OS release that ships them"
		return i
	case len(path) == 0:
		i.Detail += ": " + r.name + " " + inv.osVer + " should have them; check where OpenSSL and OpenSSH come from"
		return i
	}
	inv.UpgradeTo, inv.UpgradePath = path[0], path
	last := path[len(path)-1]
	switch len(path) {
	case 1:
		i.Detail += fmt.Sprintf(": %s %s has them, one step", r.name, last)
	default:
		i.Detail += fmt.Sprintf(": %s %s has them, %s steps: %s", r.name, last, numberWord(len(path)), strings.Join(path, ", then "))
	}
	if needTLS && needSSH && path[0] != last {
		i.Detail += fmt.Sprintf(" (%s %s already brings post-quantum SSH)", r.name, r.ssh)
	}
	i.Action, i.Params = ActionOSReleaseUpgrade, map[string]string{"from": inv.osVer, "to": path[0]}
	if inv.osID == "ubuntu" {
		i.Fix = []string{"sudo do-release-upgrade   # " + inv.osVer + " → " + path[0]}
		if len(path) > 1 {
			i.Fix = append(i.Fix, "# then again from "+path[0]+": "+strings.Join(path[1:], ", "))
		}
	} else {
		i.Fix = []string{"# Debian " + inv.osVer + " → " + path[0] + ": follow the release notes (point apt at the new release, then apt full-upgrade)"}
	}
	return i
}

func numberWord(n int) string {
	if w, ok := map[int]string{2: "two", 3: "three", 4: "four", 5: "five"}[n]; ok {
		return w
	}
	return strconv.Itoa(n)
}

var (
	ipsecAESRe = regexp.MustCompile(`^aes(128|192|256)(gcm(8|12|16|64|96|128)?|ctr|ccm(8|12|16)?)?$`)
	ipsecDHRe  = regexp.MustCompile(`^modp([0-9]{3,5})(s[0-9]+)?$`)
	ipsecKERe  = regexp.MustCompile(`^(ke[0-9]_)?(mlkem(512|768|1024))$`)
)

// ipsecName maps one strongSwan proposal keyword to a catalog name, ""
// when the catalog has none.
func ipsecName(tok string) string {
	tok = strings.ToLower(tok)
	if m := ipsecAESRe.FindStringSubmatch(tok); m != nil {
		switch {
		case strings.HasPrefix(m[2], "gcm"), strings.HasPrefix(m[2], "ccm"):
			return "AES-" + m[1] + "-GCM"
		case m[2] == "ctr":
			return "aes" + m[1] + "-ctr"
		}
		return "AES-" + m[1] + "-CBC"
	}
	if m := ipsecDHRe.FindStringSubmatch(tok); m != nil {
		return "DH-" + m[1]
	}
	if m := ipsecKERe.FindStringSubmatch(tok); m != nil {
		return m[2]
	}
	switch tok {
	case "chacha20poly1305":
		return "CHACHA20-POLY1305"
	case "3des":
		return "DES-EDE3-CBC"
	case "des":
		return "DES-CBC"
	case "blowfish", "blowfish128", "blowfish256":
		return "BF-CBC"
	case "sha1", "sha", "prfsha1":
		return "SHA1"
	case "sha256", "sha2_256", "prfsha256":
		return "SHA256"
	case "sha384", "sha2_384", "prfsha384":
		return "SHA384"
	case "sha512", "sha2_512", "prfsha512":
		return "SHA512"
	case "md5", "prfmd5":
		return "MD5"
	case "ecp256":
		return "secp256r1"
	case "ecp384":
		return "secp384r1"
	case "ecp521":
		return "secp521r1"
	case "curve25519", "x25519":
		return "x25519"
	case "curve448", "x448":
		return "x448"
	}
	return ""
}

// vpnOf describes a VPN, adding each algorithm its config names.
func vpnOf(v store.CryptoVPN, add func(name string)) VPN {
	out := VPN{Kind: v.Kind, Version: v.Version, Count: v.Count, PQ: "no"}
	seen := map[string]bool{}
	one := func(n string) Algorithm {
		a := Lookup(n)
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			add(n)
		}
		return a
	}
	switch v.Kind {
	case "wireguard":
		one("wireguard")
		out.PQ, out.Note = "unknown", "Curve25519 key exchange; post-quantum only with a preshared key on every peer, which the collector can't read"
	case "tailscale":
		one("wireguard")
		out.Note = "WireGuard without preshared keys, and a Curve25519 control plane"
	case "ipsec":
		for _, p := range v.Algs {
			for _, tok := range strings.Split(p, "-") {
				if n := ipsecName(tok); n != "" {
					if a := one(n); a.Family == FamilyLatticeCyc {
						out.PQ = "yes"
					}
				}
			}
		}
		if out.PQ != "yes" {
			out.Note = "IKE key exchange is classical; strongSwan 6.0 or later adds ML-KEM (ke1_mlkem768)"
		}
		if len(v.Algs) == 0 {
			out.Note = "strongSwan's default proposals: classical key exchange"
		}
	case "openvpn":
		for _, n := range v.Algs {
			if a := one(n); a.Family == FamilyLatticeCyc && a.Hybrid {
				out.PQ = "yes"
			}
		}
		if out.PQ != "yes" {
			out.Note = "its TLS control channel's key exchange is classical unless tls-groups lists X25519MLKEM768 (OpenVPN 2.6 with OpenSSL 3.5)"
		}
	}
	return out
}

// vpnIssue is vpn_no_pq: a VPN whose key exchange doesn't resist a
// quantum computer, or might not. Recorded VPN traffic is the plainest
// "harvest now, decrypt later" target.
func vpnIssue(inv *Inventory) *Issue {
	var parts, fix []string
	for _, v := range inv.VPNs {
		if v.PQ == "yes" {
			continue
		}
		s := v.Kind
		if v.Version != "" {
			s += " " + v.Version
		}
		parts = append(parts, s+": "+v.Note)
		f := map[string]string{
			"wireguard": "# WireGuard: give every peer a preshared key, on both ends\nwg genpsk   # then PresharedKey = <it> in each [Peer]",
			"tailscale": "# Tailscale: nothing to set yet; follow its post-quantum rollout",
			"ipsec":     "# strongSwan 6.0 or later: add ML-KEM to each proposal\n# proposals = aes256gcm16-sha384-x25519-ke1_mlkem768",
			"openvpn":   "# OpenVPN 2.6 built with OpenSSL 3.5 or later\ntls-groups X25519MLKEM768:X25519",
		}[v.Kind]
		if f != "" && !slices.Contains(fix, f) {
			fix = append(fix, f)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return &Issue{Key: IssueVPNNoPQ, Verdict: VerdictPlan, Detail: strings.Join(parts, "; "), Fix: fix}
}

// serviceIssues are a host's other TLS services' issues: weak TLS
// negotiated (service_tls_weak) and no post-quantum group
// (service_tls_no_pq).
func serviceIssues(inv *Inventory) []Issue {
	var weak, weakNames, noPQ []string
	for _, r := range inv.Services {
		var w []string
		for _, it := range []*Item{r.Protocol, r.Cipher, r.Key, r.Sig} {
			if it != nil && it.Status == StatusWeak {
				w = append(w, it.Name)
			}
		}
		if len(w) > 0 {
			weak = append(weak, r.Name+": "+strings.Join(w, ", "))
			weakNames = append(weakNames, r.Name)
		}
		if r.PQ() == "" {
			g := "no group reported"
			if r.Group != nil {
				g = r.Group.Name
			}
			noPQ = append(noPQ, r.Name+" ("+g+")")
		}
	}
	var out []Issue
	if len(weak) > 0 {
		out = append(out, Issue{Key: IssueSvcTLSWeak, Verdict: VerdictAccepted, Detail: strings.Join(weak, "; "), Names: weakNames})
	}
	if len(noPQ) > 0 {
		d := strings.Join(noPQ, ", ")
		if inv.OpenSSL != "" && !opensslAtLeast(inv.OpenSSL, 3, 5) {
			d += "; OpenSSL " + inv.OpenSSL + " has no ML-KEM, so it takes an OS upgrade first"
		}
		out = append(out, Issue{Key: IssueSvcTLSNoPQ, Verdict: VerdictPlan, Detail: d})
	}
	return out
}

// signingIssue is signing_key_weak: an apt signing key or an app's
// public key that's breakable now (DSA, RSA under 2048 bits).
func signingIssue(inv *Inventory) *Issue {
	var parts []string
	for _, it := range inv.Signing {
		if it.Status == StatusWeak {
			parts = append(parts, it.Name+" ("+it.Label()+" "+it.Where+")")
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return &Issue{Key: IssueSigningWeak, Verdict: VerdictAccepted, Detail: strings.Join(parts, "; ")}
}

// cnsa2Issue is cnsa2_gap: under the CNSA 2.0 policy, the key exchange
// and ciphers that are post-quantum or strong but not CNSA 2.0's.
func cnsa2Issue(inv *Inventory) *Issue {
	if inv.Policy != store.CryptoPolicyCNSA2 {
		return nil
	}
	var parts []string
	if inv.SSHPQ != "" && !slices.ContainsFunc(inv.Items, func(it Item) bool { return it.Area == AreaKex && it.CNSA2() }) {
		parts = append(parts, "sshd's post-quantum key exchange is "+inv.SSHPQ+", not ML-KEM-1024 (no OpenSSH release offers it yet)")
	}
	var groups, ciphers []string
	for _, r := range append(slices.Clone(inv.TLS), inv.Services...) {
		if r.Group != nil && r.Group.PostQuantum && !r.Group.CNSA2() && !slices.Contains(groups, r.Group.Name) {
			groups = append(groups, r.Group.Name)
		}
		if r.Cipher != nil && r.Protocol != nil && strings.EqualFold(r.Protocol.Name, "TLSv1.3") && !r.Cipher.CNSA2() && !slices.Contains(ciphers, r.Cipher.Name) {
			ciphers = append(ciphers, r.Cipher.Name)
		}
	}
	if len(groups) > 0 {
		parts = append(parts, "TLS negotiates "+strings.Join(groups, ", ")+", not ML-KEM-1024 (SecP384r1MLKEM1024)")
	}
	if len(ciphers) > 0 {
		parts = append(parts, "TLS negotiates "+strings.Join(ciphers, ", ")+", not AES-256")
	}
	if len(parts) == 0 {
		return nil
	}
	return &Issue{Key: IssueCNSA2Gap, Verdict: VerdictPlan, Detail: strings.Join(parts, "; ")}
}

// certbotLineage is the certbot lineage that issues the certificate a
// site name served, or nil: one named after it or whose webroot map
// names it.
func certbotLineage(inv *Inventory, name string) *store.CryptoCertbot {
	for i, c := range inv.Certbot {
		if strings.EqualFold(c.Name, name) || slices.Contains(c.Domains, strings.ToLower(name)) {
			return &inv.Certbot[i]
		}
	}
	return nil
}

var certNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// certbotNameOK reports whether a lineage name is one certbot.key_type
// takes as its cert param.
func certbotNameOK(name string) bool {
	return certNameRe.MatchString(name) && !strings.Contains(name, "..")
}

// certbotCurve is the ECDSA curve certbot.key_type asks for under the
// policy.
func certbotCurve(policy string) string {
	if policy == store.CryptoPolicyCNSA2 {
		return "secp384r1"
	}
	return "secp256r1"
}
