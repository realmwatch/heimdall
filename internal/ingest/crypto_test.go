// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

func TestParseCrypto(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	c, ok := parseCrypto("v1 hostkey=RSA:2048 hostkey=ED25519:256 hostkey=ECDSA:- hostkey=rsa:2048 hostkey=RSA:big sshsrc=g"+
		" kex=sntrup761x25519-sha512@openssh.com,curve25519-sha256,bad$(x),curve25519-sha256 ciphers=chacha20-poly1305@openssh.com macs=- hostkeyalgs=ssh-ed25519"+
		" loginkeys=RSA:12,ED25519:40,bad:x,lower:3"+
		" tls=Example.com|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519MLKEM768|ECDSA:256|ecdsa-with-SHA384|1800000000"+
		" tls=old.example.com|TLSv1.2|ECDHE-RSA-AES128-GCM-SHA256|X25519|RSA:2048|sha256WithRSAEncryption|-"+
		" tls=down.example.com|-|-|-|-|-|- tls=bad_name|TLSv1.3|-|-|-|-|- tls=short|TLSv1.3"+
		" nginxtls=protocols:TLSv1.2,TLSv1.3;curves:X25519MLKEM768,X25519;ciphers:HIGH,!aNULL junk", now)
	if !ok {
		t.Fatal("rejected")
	}
	want := store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "RSA", Bits: 2048}, {Type: "ED25519", Bits: 256}, {Type: "ECDSA"}},
		SSHSource: "g",
		SSH: map[string][]string{
			"kex":         {"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			"ciphers":     {"chacha20-poly1305@openssh.com"},
			"hostkeyalgs": {"ssh-ed25519"},
		},
		LoginKeys: map[string]int{"RSA": 12, "ED25519": 40},
		TLS: []store.CryptoTLS{
			{Name: "example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519MLKEM768",
				Key: store.CryptoKey{Type: "ECDSA", Bits: 256}, SigAlg: "ecdsa-with-SHA384", NotAfter: time.Unix(1800000000, 0).UTC()},
			{Name: "old.example.com", Protocol: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256", Group: "X25519",
				Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption"},
		},
		NginxProtocols: []string{"TLSv1.2", "TLSv1.3"},
		NginxCurves:    []string{"X25519MLKEM768", "X25519"},
		NginxCiphers:   []string{"HIGH", "!aNULL"},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("parseCrypto =\n%+v\nwant\n%+v", c, want)
	}
	// No sshd source: algorithm lists aren't kept.
	if c, ok := parseCrypto("v1 kex=curve25519-sha256", now); !ok || len(c.SSH) != 0 {
		t.Errorf("no sshsrc: %+v %v", c, ok)
	}
	if c, ok := parseCrypto("v1", now); !ok || len(c.HostKeys) != 0 || len(c.TLS) != 0 || c.LoginKeys != nil {
		t.Errorf("v1 alone: %+v %v", c, ok)
	}
	// The login watch saw no key logins: known, and none.
	if c, ok := parseCrypto("v1 loginkeys=-", now); !ok || c.LoginKeys == nil || len(c.LoginKeys) != 0 {
		t.Errorf("loginkeys=-: %+v %v", c, ok)
	}
	for _, bad := range []string{"", "v2 hostkey=RSA:2048", strings.Repeat("x", 13000)} {
		if _, ok := parseCrypto(bad, now); ok {
			t.Errorf("parseCrypto(%.20q) accepted", bad)
		}
	}
}

// The 0.5.53 additions, and that unknown names are ignored (an older hub
// keeps working with a newer collector, and this one with the next).
func TestParseCryptoVersions(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	c, ok := parseCrypto("v1 sshsrc=files sshhostkeys=ssh_host_ed25519_key,ssh_host_rsa_key,bad/name sshver=9.6p1 openssl=3.0.13"+
		" tlsaccept=tls1:0,tls1_1:-,3des:0,rsakex:1,bogus:1 future=thing", now)
	if !ok || c.SSHVersion != "9.6p1" || c.OpenSSL != "3.0.13" || c.SSHHostKeyDefaults ||
		!reflect.DeepEqual(c.SSHHostKeyFiles, []string{"ssh_host_ed25519_key", "ssh_host_rsa_key"}) ||
		!reflect.DeepEqual(c.TLSAccept, map[string]bool{"tls1": false, "3des": false, "rsakex": true}) {
		t.Errorf("versions: %+v %v", c, ok)
	}
	if c, _ := parseCrypto("v1 sshhostkeys=- sshver=9.6p1;rm openssl=3", now); !c.SSHHostKeyDefaults || c.SSHVersion != "" || c.OpenSSL != "" {
		t.Errorf("defaults, bad versions: %+v", c)
	}
}

// Collector 0.5.57's parts: other TLS services, VPNs, certbot, apt and
// app keys; bad ones dropped.
func TestParseCryptoPQInventory(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	c, ok := parseCrypto("v1 svc=25|smtp|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519|RSA:2048|sha256WithRSAEncryption|- svc=99|telnet|TLSv1.3|x|-|-|-|-"+
		" svc=993|imaps|-|-|-|-|-|- vpn=wireguard|-|2|- vpn=ipsec|-|1|aes256-sha256-modp2048,bad;x vpn=pptp|-|1|-"+
		" certbot=example.com|-|example.com,www.example.com,BAD_ certbot=ec.example.org|ecdsa|- certbot=../x|rsa|-"+
		" aptkey=vendor.gpg|RSA:4096 aptkey=bad/name|RSA:4096 appkey=/srv/app|passport|RSA:4096 appkey=/srv/../etc|passport|RSA:4096 appkey=/srv/x|jwt|RSA:2048", now)
	if !ok {
		t.Fatal("not ok")
	}
	if len(c.Services) != 1 || c.Services[0].Port != 25 || c.Services[0].Kind != "smtp" || c.Services[0].Group != "X25519" || c.Services[0].Key.Bits != 2048 {
		t.Errorf("services: %+v", c.Services)
	}
	want := []store.CryptoVPN{{Kind: "wireguard", Count: 2}, {Kind: "ipsec", Count: 1, Algs: []string{"aes256-sha256-modp2048"}}}
	if !reflect.DeepEqual(c.VPNs, want) {
		t.Errorf("vpns: %+v", c.VPNs)
	}
	if !reflect.DeepEqual(c.Certbot, []store.CryptoCertbot{{Name: "example.com", Domains: []string{"example.com", "www.example.com"}}, {Name: "ec.example.org", KeyType: "ecdsa"}}) {
		t.Errorf("certbot: %+v", c.Certbot)
	}
	if !reflect.DeepEqual(c.AptKeys, []store.CryptoFileKey{{File: "vendor.gpg", Key: store.CryptoKey{Type: "RSA", Bits: 4096}}}) {
		t.Errorf("apt keys: %+v", c.AptKeys)
	}
	if !reflect.DeepEqual(c.AppKeys, []store.CryptoAppKey{{Root: "/srv/app", Kind: "passport", Key: store.CryptoKey{Type: "RSA", Bits: 4096}}}) {
		t.Errorf("app keys: %+v", c.AppKeys)
	}
}
