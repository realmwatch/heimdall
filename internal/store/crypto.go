// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"encoding/json"
	"time"
)

// CryptoKey is a public key's type and size (Bits 0 when unknown).
type CryptoKey struct {
	Type string `json:"type"` // RSA, ECDSA, ED25519, DSA, ...
	Bits int    `json:"bits,omitempty"`
}

// CryptoTLS is what nginx served for one site name in a TLS handshake
// with the collector on 127.0.0.1:443. Empty strings are unknown.
type CryptoTLS struct {
	Name     string    `json:"name"`
	Protocol string    `json:"protocol,omitempty"` // TLSv1.3
	Cipher   string    `json:"cipher,omitempty"`   // TLS_AES_256_GCM_SHA384
	Group    string    `json:"group,omitempty"`    // X25519MLKEM768, X25519, DH-2048
	Key      CryptoKey `json:"key"`                // the certificate's public key
	SigAlg   string    `json:"sig_alg,omitempty"`  // sha256WithRSAEncryption
	NotAfter time.Time `json:"not_after,omitzero"`
}

// HostCrypto is what a host's collector said about the cryptography its
// SSH and TLS use (X-Heimdall-Crypto).
type HostCrypto struct {
	HostKeys []CryptoKey `json:"host_keys"`
	// SSHSource is where the SSH algorithm lists came from: "g" (sshd -G,
	// the effective lists), "files" (only what sshd_config sets
	// explicitly; the rest are OpenSSH's defaults) or "" (unknown).
	SSHSource string `json:"ssh_source,omitempty"`
	// SSH holds sshd's algorithm lists, by kex, ciphers, macs,
	// hostkeyalgs and pubkeyalgs, in sshd's order of preference.
	SSH map[string][]string `json:"ssh"`
	// LoginKeys counts successful public-key logins by key type over the
	// login watch's window (today and yesterday, UTC): empty when it saw
	// none, nil when the login watch isn't installed.
	LoginKeys map[string]int `json:"login_keys"`
	TLS       []CryptoTLS    `json:"tls"`
	// NginxProtocols, NginxCurves and NginxCiphers are every value of
	// ssl_protocols, ssl_ecdh_curve and ssl_ciphers in nginx's config.
	NginxProtocols []string `json:"nginx_protocols,omitempty"`
	NginxCurves    []string `json:"nginx_curves,omitempty"`
	NginxCiphers   []string `json:"nginx_ciphers,omitempty"`
	// SSHHostKeyFiles are the HostKey files sshd_config names (base
	// names); SSHHostKeyDefaults: it names none, so sshd loads its
	// default set. Neither: not reported (a collector before 0.5.53).
	SSHHostKeyFiles    []string `json:"ssh_host_key_files,omitempty"`
	SSHHostKeyDefaults bool     `json:"ssh_host_key_defaults,omitempty"`
	// SSHVersion is OpenSSH's version ("9.6p1"), OpenSSL openssl's
	// ("3.0.13"); "" unknown.
	SSHVersion string `json:"ssh_version,omitempty"`
	OpenSSL    string `json:"openssl,omitempty"`
	// TLSAccept is whether nginx accepted a handshake offering only
	// each of TLSAccepts; a probe the collector couldn't run is absent.
	TLSAccept map[string]bool `json:"tls_accept,omitempty"`
	// Collector 0.5.57 on: TLS on other ports (mail, databases, LDAP),
	// VPNs, certbot's lineages, apt's signing keys and apps' public keys.
	Services []CryptoService `json:"services,omitempty"`
	VPNs     []CryptoVPN     `json:"vpns,omitempty"`
	Certbot  []CryptoCertbot `json:"certbot,omitempty"`
	AptKeys  []CryptoFileKey `json:"apt_keys,omitempty"`
	AppKeys  []CryptoAppKey  `json:"app_keys,omitempty"`
	// Traffic is what TLS connections negotiated (tlstraffic.go); nil:
	// not reported (no nginx, or a collector before 0.5.57).
	Traffic *CryptoTraffic `json:"traffic,omitempty"`
	SeenAt  time.Time      `json:"-"`
}

// CryptoService is a TLS handshake with a service other than nginx's
// 443: Kind is smtp, submission, imap, pop3, ldap, postgres, mysql
// (through STARTTLS), smtps, imaps, pop3s, ldaps or https-alt.
type CryptoService struct {
	Port int    `json:"port"`
	Kind string `json:"kind"`
	CryptoTLS
}

// CryptoVPN is a VPN on the host: Kind wireguard, tailscale, ipsec or
// openvpn; Count its interfaces, connections or configs (0 unknown);
// Algs what its readable config names (strongSwan proposals, OpenVPN
// ciphers and tls-version-min as TLSv1.2).
type CryptoVPN struct {
	Kind    string   `json:"kind"`
	Version string   `json:"version,omitempty"`
	Count   int      `json:"count,omitempty"`
	Algs    []string `json:"algs,omitempty"`
}

// CryptoCertbot is a certificate lineage certbot renews
// (/etc/letsencrypt/renewal/<Name>.conf): its key_type ("" unset, which
// before certbot 2.0 means RSA) and the domains its webroot map names.
type CryptoCertbot struct {
	Name    string   `json:"name"`
	KeyType string   `json:"key_type,omitempty"`
	Domains []string `json:"domains,omitempty"`
}

// CryptoFileKey is a public key in a file: an apt keyring's primary key.
type CryptoFileKey struct {
	File string    `json:"file"`
	Key  CryptoKey `json:"key"`
}

// CryptoAppKey is an app's public key: Kind "passport" (Laravel
// Passport's storage/oauth-public.key) under the site Root.
type CryptoAppKey struct {
	Root string    `json:"root"`
	Kind string    `json:"kind"`
	Key  CryptoKey `json:"key"`
}

// TLSAccepts are the collector's acceptance probes: TLS 1.0, TLS 1.1, a
// 3DES suite and an RSA key-exchange suite.
var TLSAccepts = []string{"tls1", "tls1_1", "3des", "rsakex"}

// SSHLists are HostCrypto.SSH's keys, in the order pages show them.
var SSHLists = []string{"kex", "ciphers", "macs", "hostkeyalgs", "pubkeyalgs"}

// Caps on what's stored per host.
const (
	MaxCryptoHostKeys = 10
	MaxCryptoTLS      = 25
	MaxCryptoList     = 40
)

// SetHostCrypto records a host's cryptographic inventory, replacing the
// last.
func (s *Store) SetHostCrypto(ctx context.Context, hostID int64, c HostCrypto, at time.Time) error {
	if c.HostKeys == nil {
		c.HostKeys = []CryptoKey{}
	}
	if c.SSH == nil {
		c.SSH = map[string][]string{}
	}
	if c.TLS == nil {
		c.TLS = []CryptoTLS{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO host_crypto (host_id, state, seen_at) VALUES (?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET state = excluded.state, seen_at = excluded.seen_at`,
		hostID, string(b), at.UTC().Format(timeLayout))
	return err
}

// HostCryptos is every host's cryptographic inventory, by host ID; hosts
// whose collector never reported it are absent.
func (s *Store) HostCryptos(ctx context.Context) (map[int64]HostCrypto, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT host_id, state, seen_at FROM host_crypto`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]HostCrypto{}
	for rows.Next() {
		var id int64
		var state, at string
		if err := rows.Scan(&id, &state, &at); err != nil {
			return nil, err
		}
		var c HostCrypto
		if err := json.Unmarshal([]byte(state), &c); err != nil {
			continue
		}
		c.SeenAt = parseTime(at)
		out[id] = c
	}
	return out, rows.Err()
}
