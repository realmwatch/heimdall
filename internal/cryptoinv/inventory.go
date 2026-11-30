// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"fmt"
	"slices"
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
)

// AreaLabels name each area for people.
var AreaLabels = map[string]string{
	AreaHostKey: "SSH host key", AreaKex: "SSH key exchange", AreaCipher: "SSH cipher", AreaMAC: "SSH MAC",
	AreaHostKeyAlg: "SSH host key algorithm", AreaPubKeyAlg: "SSH login key algorithm", AreaLogin: "SSH logins",
	AreaTLSProtocol: "TLS protocol", AreaTLSCipher: "TLS cipher", AreaTLSGroup: "TLS key exchange",
	AreaTLSKey: "TLS certificate key", AreaTLSSig: "TLS certificate signature",
	AreaNginxProto: "nginx ssl_protocols", AreaNginxCurve: "nginx ssl_ecdh_curve", AreaNginxCiphers: "nginx ssl_ciphers",
}

var sshAreas = map[string]string{"kex": AreaKex, "ciphers": AreaCipher, "macs": AreaMAC, "hostkeyalgs": AreaHostKeyAlg, "pubkeyalgs": AreaPubKeyAlg}

// Item is one algorithm in use somewhere on a host.
type Item struct {
	Area  string `json:"area"`
	Where string `json:"where"` // "sshd", a site name or "nginx config"
	Algorithm
	Count int `json:"count,omitempty"` // logins with this key type (AreaLogin)
}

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

	// SSHKnown: sshd's algorithm lists were reported. SSHFromFiles: only
	// what sshd_config sets explicitly is known (sshd -G didn't run), so
	// OpenSSH's defaults may add more.
	SSHKnown     bool   `json:"ssh_known"`
	SSHFromFiles bool   `json:"ssh_from_files,omitempty"`
	SSHPQ        string `json:"ssh_pq,omitempty"` // the first post-quantum key exchange sshd offers
	TLSChecked   int    `json:"tls_checked"`      // site names the collector handshook with
	TLSPQ        int    `json:"tls_pq"`           // of those, how many negotiated a post-quantum group
	// LoginsWatched: the login watch reports, so no Logins means nobody
	// logged in with a key in its window.
	LoginsWatched bool `json:"logins_watched"`

	HostKeys []Item   `json:"-"`
	SSH      []Item   `json:"-"` // notable SSH algorithms: weak, legacy or post-quantum
	Logins   []Item   `json:"-"`
	TLS      []TLSRow `json:"-"`
	Nginx    []Item   `json:"-"` // notable nginx settings
}

// Analyze runs a host's reported state through the catalog.
func Analyze(c store.HostCrypto) *Inventory {
	inv := &Inventory{Items: []Item{}, Weak: []Item{}}
	add := func(area, where, name string, count int) *Item {
		it := Item{Area: area, Where: where, Algorithm: Lookup(name), Count: count}
		inv.Items = append(inv.Items, it)
		if it.Status == StatusWeak {
			inv.Weak = append(inv.Weak, it)
		}
		return &inv.Items[len(inv.Items)-1]
	}
	notable := func(it *Item) bool {
		return it.Status != StatusOK || it.Hybrid || it.Family == FamilyLatticeCyc || it.Family == FamilyLatticeNTR
	}

	for _, k := range c.HostKeys {
		inv.HostKeys = append(inv.HostKeys, *add(AreaHostKey, "sshd", KeyName(k.Type, k.Bits), 0))
	}
	inv.SSHKnown = c.SSHSource != "" && len(c.SSH) > 0
	inv.SSHFromFiles = c.SSHSource == "files"
	for _, list := range store.SSHLists {
		for _, name := range c.SSH[list] {
			name = strings.TrimLeft(name, "+^")
			if name == "" || strings.HasPrefix(name, "-") || ignoredSSH(name) {
				continue
			}
			it := add(sshAreas[list], "sshd", name, 0)
			if list == "kex" && it.PostQuantum && inv.SSHPQ == "" {
				inv.SSHPQ = it.Name
			}
			if notable(it) {
				inv.SSH = append(inv.SSH, *it)
			}
		}
	}
	inv.LoginsWatched = c.LoginKeys != nil
	types := make([]string, 0, len(c.LoginKeys))
	for t := range c.LoginKeys {
		types = append(types, t)
	}
	slices.Sort(types)
	for _, t := range types {
		inv.Logins = append(inv.Logins, *add(AreaLogin, "sshd", t, c.LoginKeys[t]))
	}
	for _, t := range c.TLS {
		row := TLSRow{Name: t.Name, NotAfter: t.NotAfter}
		one := func(area, name string) *Item {
			if name == "" {
				return nil
			}
			it := *add(area, t.Name, name, 0)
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
	for _, p := range c.NginxProtocols {
		if it := add(AreaNginxProto, "nginx config", p, 0); notable(it) {
			inv.Nginx = append(inv.Nginx, *it)
		}
	}
	for _, g := range c.NginxCurves {
		if it := add(AreaNginxCurve, "nginx config", g, 0); notable(it) {
			inv.Nginx = append(inv.Nginx, *it)
		}
	}
	for _, x := range c.NginxCiphers {
		if strings.HasPrefix(x, "!") || strings.HasPrefix(x, "-") || strings.Contains(x, "+") ||
			(!strings.Contains(x, "-") && !strings.HasPrefix(x, "TLS_")) {
			continue // an exclusion or a keyword (HIGH, aNULL, ...), not a suite
		}
		if it := add(AreaNginxCiphers, "nginx config", x, 0); notable(it) {
			inv.Nginx = append(inv.Nginx, *it)
		}
	}
	if len(inv.Weak) > 0 {
		inv.Severity = "medium"
	}
	return inv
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
