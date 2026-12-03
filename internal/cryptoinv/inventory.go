// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

// Areas, where on a host an algorithm is used.
const (
	AreaHostKey      = "ssh-hostkey"
	AreaKex          = "ssh-kex"
	AreaCipher       = "ssh-cipher"
	AreaMAC          = "ssh-mac"
	AreaHostKeyAlg   = "ssh-hostkeyalg"
	AreaPubKeyAlg    = "ssh-pubkeyalg"
	AreaLogin        = "ssh-login"
	AreaTLSProtocol  = "tls-protocol"
	AreaTLSCipher    = "tls-cipher"
	AreaTLSGroup     = "tls-group"
	AreaTLSKey       = "tls-key"
	AreaTLSSig       = "tls-sig"
	AreaNginxProto   = "nginx-protocol"
	AreaNginxCurve   = "nginx-curve"
	AreaNginxCiphers = "nginx-cipher"
	AreaVPN          = "vpn"
	AreaAptKey       = "apt-key"
	AreaAppKey       = "app-key"
)

// AreaLabels name each area for people.
var AreaLabels = map[string]string{
	AreaHostKey: "SSH host key", AreaKex: "SSH key exchange", AreaCipher: "SSH cipher", AreaMAC: "SSH MAC",
	AreaHostKeyAlg: "SSH host key algorithm", AreaPubKeyAlg: "SSH login key algorithm", AreaLogin: "SSH logins",
	AreaTLSProtocol: "TLS protocol", AreaTLSCipher: "TLS cipher", AreaTLSGroup: "TLS key exchange",
	AreaTLSKey: "TLS certificate key", AreaTLSSig: "TLS certificate signature",
	AreaNginxProto: "nginx ssl_protocols", AreaNginxCurve: "nginx ssl_ecdh_curve", AreaNginxCiphers: "nginx ssl_ciphers",
	AreaVPN: "VPN", AreaAptKey: "apt signing key", AreaAppKey: "App public key",
}

var sshAreas = map[string]string{"kex": AreaKex, "ciphers": AreaCipher, "macs": AreaMAC, "hostkeyalgs": AreaHostKeyAlg, "pubkeyalgs": AreaPubKeyAlg}

// Item is one algorithm in use somewhere on a host.
type Item struct {
	Area  string `json:"area"`
	Where string `json:"where"` // "sshd", a site name or "nginx config"
	Algorithm
	Count int `json:"count,omitempty"` // logins with this key type (AreaLogin)
	// Leftover: a host key file sshd doesn't load, so nothing uses it.
	Leftover bool `json:"leftover,omitempty"`
	// Refused: nginx's config lists it, but a handshake offering only
	// it failed (OpenSSL's security level turns it off).
	Refused bool `json:"refused,omitempty"`
	// Inferred: from OpenSSH's defaults for its version, not sshd -G.
	Inferred bool `json:"inferred,omitempty"`
	// explicit: an sshd setting sshd_config sets itself, not one of
	// OpenSSH's defaults for its version.
	explicit bool
}

// InUse reports whether the item is really used or offered: not a
// leftover file, not a setting OpenSSL refuses.
func (i Item) InUse() bool { return !i.Leftover && !i.Refused }

// Label is Area for people.
func (i Item) Label() string { return AreaLabels[i.Area] }

// TLSRow is what one site name served.
type TLSRow struct {
	Name     string
	Protocol *Item
	Cipher   *Item
	Group    *Item
	Key      *Item
	Sig      *Item
	NotAfter time.Time
}

// Expires is NotAfter, or nil when unknown.
func (r TLSRow) Expires() *time.Time {
	if r.NotAfter.IsZero() {
		return nil
	}
	return &r.NotAfter
}

// PQ is the post-quantum group this name negotiated, or "".
func (r TLSRow) PQ() string {
	if r.Group != nil && r.Group.PostQuantum {
		return r.Group.Name
	}
	return ""
}

// Inventory is a host's cryptography, through the catalog.
type Inventory struct {
	Items []Item `json:"items"`
	// Weak are the items that are broken or disallowed now; a host with
	// any has a medium-severity finding (Severity).
	Weak     []Item `json:"weak"`
	Severity string `json:"severity,omitempty"`

	// SSHKnown: sshd's key exchange list is known: from sshd -G, from
	// sshd_config, or from OpenSSH's defaults for its version
	// (SSHInferred). SSHFromFiles: sshd -G didn't run, so the lists come
	// from sshd_config and the defaults.
	SSHKnown     bool   `json:"ssh_known"`
	SSHFromFiles bool   `json:"ssh_from_files,omitempty"`
	SSHInferred  bool   `json:"ssh_inferred,omitempty"`
	SSHVersion   string `json:"ssh_version,omitempty"` // OpenSSH's, "9.6p1"
	SSHPQ        string `json:"ssh_pq,omitempty"`      // the first post-quantum key exchange sshd offers
	// HostKeysGuessed: which host keys sshd loads assumes sshd_config
	// names none (a collector before 0.5.53 didn't say).
	HostKeysGuessed bool `json:"host_keys_guessed,omitempty"`
	// NginxVersion is the nginx package's upstream version ("1.18.0"),
	// "" without nginx or unknown. NginxDefaultProtocols: nginx's config
	// sets no ssl_protocols, so it uses its built-in default, which
	// before 1.23.4 includes TLS 1.0 and 1.1.
	NginxVersion          string `json:"nginx_version,omitempty"`
	NginxDefaultProtocols bool   `json:"nginx_default_protocols,omitempty"`
	// OpenSSL is the server's openssl version; TLSAccept, by
	// store.TLSAccepts, whether nginx accepted a handshake offering only
	// that (absent: not tested).
	OpenSSL   string          `json:"openssl,omitempty"`
	TLSAccept map[string]bool `json:"tls_accept,omitempty"`
	// Traffic is what TLS requests negotiated over the last day
	// (traffic.go); nil when the host doesn't report it.
	Traffic *Traffic `json:"traffic,omitempty"`
	// Issues are what to do about it, worst first.
	Issues     []Issue `json:"issues"`
	src        string  // HostCrypto.SSHSource
	TLSChecked int     `json:"tls_checked"` // site names the collector handshook with
	TLSPQ      int     `json:"tls_pq"`      // of those, how many negotiated a post-quantum group
	// LoginsWatched: the login watch reports, so no Logins means nobody
	// logged in with a key in its window.
	LoginsWatched bool `json:"logins_watched"`

	HostKeys []Item   `json:"-"`
	SSH      []Item   `json:"-"` // notable SSH algorithms: weak, legacy or post-quantum
	Logins   []Item   `json:"-"`
	TLS      []TLSRow `json:"-"`
	Nginx    []Item   `json:"-"` // notable nginx settings

	// Policy is the org's post-quantum policy (store.CryptoPolicy*).
	// PQReadiness is the host's post-quantum state under it (PQ*).
	// OSRelease is "ubuntu 22.04"; UpgradeTo the release a
	// pq_os_too_old issue's runbook goes to next ("24.04"), and
	// UpgradePath every release up to one that can ("24.04", "26.04").
	Policy      string   `json:"policy"`
	PQReadiness string   `json:"pq_readiness"`
	OSRelease   string   `json:"os_release,omitempty"`
	UpgradeTo   string   `json:"upgrade_to,omitempty"`
	UpgradePath []string `json:"upgrade_path,omitempty"`
	// Services are TLS services other than nginx's 443 (mail, databases,
	// LDAP), named "<kind>:<port>"; VPNs the VPNs; Signing the apt and
	// app public keys (collector 0.5.57 on).
	Services []TLSRow `json:"-"`
	VPNs     []VPN    `json:"vpns,omitempty"`
	Signing  []Item   `json:"-"`
	// Certbot are certbot's certificate lineages.
	Certbot []store.CryptoCertbot `json:"-"`
	nginx   bool                  // nginx is installed or configured
	osID    string
	osVer   string
}

// VPN is a VPN on the host, and whether its key exchange resists a
// quantum computer: PQ "yes", "no" or "unknown" (WireGuard with a
// preshared key on every peer does, and the collector can't read the
// keys to tell).
type VPN struct {
	Kind    string `json:"kind"`
	Version string `json:"version,omitempty"`
	Count   int    `json:"count,omitempty"`
	PQ      string `json:"pq"`
	Note    string `json:"note,omitempty"`
}

// SSHState is "pq" (sshd offers a post-quantum key exchange), "no-pq"
// or "unknown".
func (inv *Inventory) SSHState() string {
	switch {
	case !inv.SSHKnown:
		return "unknown"
	case inv.SSHPQ != "":
		return "pq"
	}
	return "no-pq"
}

// Packages are the versions of a host's packages that analysis reads,
// as the package manager reports them ("" not installed or unknown).
type Packages struct {
	SSH    string // openssh-server's, for OpenSSH's defaults when the collector didn't report OpenSSH's version
	Nginx  string // nginx's, for its default ssl_protocols
	LibSSL string // libssl3's (or libssl3t64's), for OpenSSL's version when the collector didn't report it
	// OSID and OSVersion are the OS release ("ubuntu", "22.04"), for the
	// release that can do post-quantum.
	OSID, OSVersion string
	// Policy is the org's post-quantum policy ("" practical).
	Policy string
}

// Analyze runs a host's reported state through the catalog. sshPackage
// is its openssh-server package version ("" unknown).
func Analyze(c store.HostCrypto, sshPackage string) *Inventory {
	return AnalyzeHost(c, Packages{SSH: sshPackage})
}

// AnalyzeHost runs a host's reported state through the catalog, with
// its package versions.
func AnalyzeHost(c store.HostCrypto, pkgs Packages) *Inventory {
	sshPackage := pkgs.SSH
	inv := &Inventory{Items: []Item{}, Weak: []Item{}, Issues: []Issue{}, OpenSSL: c.OpenSSL, TLSAccept: c.TLSAccept, Traffic: analyzeTraffic(c.Traffic),
		Policy: pkgs.Policy, osID: strings.ToLower(pkgs.OSID), osVer: pkgs.OSVersion, Certbot: c.Certbot}
	if inv.Policy != store.CryptoPolicyCNSA2 {
		inv.Policy = store.CryptoPolicyPractical
	}
	if inv.osID != "" {
		inv.OSRelease = strings.TrimSpace(inv.osID + " " + inv.osVer)
	}
	if inv.OpenSSL == "" {
		inv.OpenSSL = upstreamVersion(pkgs.LibSSL)
	}
	inv.NginxVersion = upstreamVersion(pkgs.Nginx)
	inv.NginxDefaultProtocols = len(c.NginxProtocols) == 0 && inv.NginxVersion != "" &&
		(len(c.TLS) > 0 || len(c.NginxCiphers) > 0 || len(c.NginxCurves) > 0)
	add := func(it Item) *Item {
		it.Algorithm = Lookup(it.Name)
		inv.Items = append(inv.Items, it)
		return &inv.Items[len(inv.Items)-1]
	}
	notable := func(it *Item) bool {
		return it.Status != StatusOK || it.Hybrid || it.Family == FamilyLatticeCyc || it.Family == FamilyLatticeNTR
	}
	inv.SSHVersion = c.SSHVersion
	if inv.SSHVersion == "" {
		inv.SSHVersion = SSHVersionFromPackage(sshPackage)
	}

	// Host keys: loaded, or a file sshd doesn't load.
	loaded := c.SSHHostKeyFiles
	if len(loaded) == 0 {
		loaded = defaultHostKeys(inv.SSHVersion)
		inv.HostKeysGuessed = !c.SSHHostKeyDefaults
	}
	for _, k := range c.HostKeys {
		file := hostKeyFile(k.Type)
		left := !slices.Contains(loaded, file) || k.Type == "DSA" && sshAtLeast(inv.SSHVersion, 9, 8)
		inv.HostKeys = append(inv.HostKeys, *add(Item{Area: AreaHostKey, Where: "sshd", Algorithm: Algorithm{Name: KeyName(k.Type, k.Bits)}, Leftover: left}))
	}

	// sshd's lists: sshd -G's, or sshd_config's applied to OpenSSH's
	// defaults for its version.
	inv.SSHFromFiles, inv.src = c.SSHSource == "files", c.SSHSource
	var defs map[string][]string
	if inv.SSHFromFiles {
		defs = sshDefaults(inv.SSHVersion)
	}
	versionDefs := sshDefaults(inv.SSHVersion)
	for _, list := range store.SSHLists {
		names, known := c.SSH[list], c.SSHSource == "g" && len(c.SSH) > 0
		if inv.SSHFromFiles {
			names, known = sshEffective(c.SSH[list], defs[list])
		}
		if list == "kex" {
			inv.SSHKnown = known
		}
		fromDefaults := inv.SSHFromFiles && defs != nil && (len(c.SSH[list]) == 0 || strings.ContainsAny(c.SSH[list][0][:1], "+-^"))
		if fromDefaults && known {
			inv.SSHInferred = true
		}
		for _, name := range names {
			name = strings.TrimLeft(name, "+^")
			if name == "" || strings.HasPrefix(name, "-") || ignoredSSH(name) {
				continue
			}
			explicit := slices.ContainsFunc(c.SSH[list], func(s string) bool { return strings.TrimLeft(s, "+^") == name })
			if !inv.SSHFromFiles {
				explicit = versionDefs == nil || !slices.Contains(versionDefs[list], name)
			}
			it := add(Item{Area: sshAreas[list], Where: "sshd", Algorithm: Algorithm{Name: name}, Inferred: fromDefaults && !slices.Contains(c.SSH[list], name), explicit: explicit})
			if list == "kex" && it.PostQuantum && inv.SSHPQ == "" {
				inv.SSHPQ = it.Name
			}
			if notable(it) {
				inv.SSH = append(inv.SSH, *it)
			}
		}
	}
	if inv.SSHPQ != "" {
		inv.SSHKnown = true // offered whatever else is
	}

	inv.LoginsWatched = c.LoginKeys != nil
	types := make([]string, 0, len(c.LoginKeys))
	for t := range c.LoginKeys {
		types = append(types, t)
	}
	slices.Sort(types)
	for _, t := range types {
		inv.Logins = append(inv.Logins, *add(Item{Area: AreaLogin, Where: "sshd", Algorithm: Algorithm{Name: t}, Count: c.LoginKeys[t]}))
	}
	for _, t := range c.TLS {
		row := TLSRow{Name: t.Name, NotAfter: t.NotAfter}
		one := func(area, name string) *Item {
			if name == "" {
				return nil
			}
			it := *add(Item{Area: area, Where: t.Name, Algorithm: Algorithm{Name: name}})
			return &it
		}
		row.Protocol = one(AreaTLSProtocol, t.Protocol)
		row.Cipher = one(AreaTLSCipher, t.Cipher)
		row.Group = one(AreaTLSGroup, t.Group)
		if t.Key.Type != "" {
			row.Key = one(AreaTLSKey, KeyName(t.Key.Type, t.Key.Bits))
		}
		row.Sig = one(AreaTLSSig, t.SigAlg)
		inv.TLS = append(inv.TLS, row)
		inv.TLSChecked++
		if row.PQ() != "" {
			inv.TLSPQ++
		}
	}
	nginx := func(area, name string) {
		it := add(Item{Area: area, Where: "nginx config", Algorithm: Algorithm{Name: name}})
		if ok, tested := c.TLSAccept[it.Probe()]; tested && !ok {
			it.Refused = true
		}
		if notable(it) {
			inv.Nginx = append(inv.Nginx, *it)
		}
	}
	for _, p := range c.NginxProtocols {
		nginx(AreaNginxProto, p)
	}
	for _, g := range c.NginxCurves {
		nginx(AreaNginxCurve, g)
	}
	for _, x := range c.NginxCiphers {
		if strings.HasPrefix(x, "!") || strings.HasPrefix(x, "-") || strings.Contains(x, "+") ||
			(!strings.Contains(x, "-") && !strings.HasPrefix(x, "TLS_")) {
			continue // an exclusion or a keyword (HIGH, aNULL, ...), not a suite
		}
		nginx(AreaNginxCiphers, x)
	}
	for _, s := range c.Services {
		row := TLSRow{Name: fmt.Sprintf("%s:%d", s.Kind, s.Port), NotAfter: s.NotAfter}
		one := func(area, name string) *Item {
			if name == "" {
				return nil
			}
			it := *add(Item{Area: area, Where: row.Name, Algorithm: Algorithm{Name: name}})
			return &it
		}
		row.Protocol = one(AreaTLSProtocol, s.Protocol)
		row.Cipher = one(AreaTLSCipher, s.Cipher)
		row.Group = one(AreaTLSGroup, s.Group)
		if s.Key.Type != "" {
			row.Key = one(AreaTLSKey, KeyName(s.Key.Type, s.Key.Bits))
		}
		row.Sig = one(AreaTLSSig, s.SigAlg)
		inv.Services = append(inv.Services, row)
	}
	for _, v := range c.VPNs {
		inv.VPNs = append(inv.VPNs, vpnOf(v, func(name string) {
			add(Item{Area: AreaVPN, Where: v.Kind, Algorithm: Algorithm{Name: name}})
		}))
	}
	for _, k := range c.AptKeys {
		inv.Signing = append(inv.Signing, *add(Item{Area: AreaAptKey, Where: k.File, Algorithm: Algorithm{Name: KeyName(k.Key.Type, k.Key.Bits)}}))
	}
	for _, k := range c.AppKeys {
		inv.Signing = append(inv.Signing, *add(Item{Area: AreaAppKey, Where: k.Root, Algorithm: Algorithm{Name: KeyName(k.Key.Type, k.Key.Bits)}}))
	}
	inv.nginx = inv.NginxVersion != "" || len(c.NginxProtocols)+len(c.NginxCurves)+len(c.NginxCiphers) > 0
	for _, it := range inv.Items {
		if it.Status == StatusWeak && it.InUse() {
			inv.Weak = append(inv.Weak, it)
		}
	}
	if len(inv.Weak) > 0 {
		inv.Severity = "medium"
	}
	inv.Issues = issues(inv)
	inv.PQReadiness = readiness(inv)
	return inv
}

// Probe is the collector's acceptance probe (store.TLSAccepts) that
// tests an nginx setting, or "".
func (i Item) Probe() string {
	switch strings.ToLower(i.Name) {
	case "tlsv1", "tlsv1.0":
		return "tls1"
	case "tlsv1.1":
		return "tls1_1"
	}
	if i.Area != AreaNginxCiphers && i.Area != AreaTLSCipher {
		return ""
	}
	switch {
	case strings.Contains(i.Note, "3DES"):
		return "3des"
	case strings.HasPrefix(i.Note, "RSA key exchange"):
		return "rsakex"
	}
	return ""
}

// ignoredSSH are names in sshd's lists that aren't algorithms: protocol
// extension markers.
func ignoredSSH(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}

// Summary is the finding's one line: what's weak and where.
func (inv *Inventory) Summary() string {
	if inv == nil || len(inv.Weak) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var parts []string
	for _, it := range inv.Weak {
		s := fmt.Sprintf("%s %s", it.Label(), it.Name)
		if it.Where != "sshd" && it.Where != "nginx config" {
			s += " (" + it.Where + ")"
		}
		if !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	if len(parts) > 6 {
		parts = append(parts[:6], fmt.Sprintf("%d more", len(parts)-6))
	}
	return "Weak cryptography in use: " + strings.Join(parts, "; ")
}

// upstreamVersion is a package version's upstream part: "1.18.0" from
// "1.18.0-6ubuntu14.4", "1.26.2" from "1.26.2-1~jammy" or "1:1.24.0-2";
// "" when it doesn't start with a number.
func upstreamVersion(v string) string {
	if _, after, ok := strings.Cut(v, ":"); ok {
		v = after
	}
	end := strings.IndexFunc(v, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if end >= 0 {
		v = v[:end]
	}
	v = strings.Trim(v, ".")
	if v == "" || !strings.Contains(v, ".") {
		return ""
	}
	return v
}

// versionBefore reports whether dotted version v is older than want
// (both like "1.23.4").
func versionBefore(v, want string) bool {
	a, b := strings.Split(v, "."), strings.Split(want, ".")
	for i := range max(len(a), len(b)) {
		x, y := 0, 0
		if i < len(a) {
			x, _ = strconv.Atoi(a[i])
		}
		if i < len(b) {
			y, _ = strconv.Atoi(b[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
