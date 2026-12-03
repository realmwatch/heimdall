// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

// CryptoHeader is the host's cryptographic inventory: its SSH host keys,
// the algorithms sshd offers, the key types people logged in with, and
// what nginx serves on 443 for each site name:
//
//	X-Heimdall-Crypto: v1 hostkey=<TYPE>:<bits> ... sshsrc=g|files
//	  kex=<a>,<b> ciphers=... macs=... hostkeyalgs=... pubkeyalgs=...
//	  loginkeys=<TYPE>:<n>,...
//	  tls=<name>|<proto>|<cipher>|<group>|<TYPE>:<bits>|<sigalg>|<notAfter unix> ...
//	  nginxtls=protocols:<a>,<b>;curves:<a>,<b>;ciphers:<a>,<b>
//	  sshhostkeys=<file>,...|- sshver=<9.6p1> openssl=<3.0.13>
//	  tlsaccept=tls1:<1|0|->,tls1_1:...,3des:...,rsakex:...
//
// Every hub ignores names it doesn't know, so new ones can be added
// without breaking older hubs; tls= keeps its seven parts for the same
// reason.
//
// Unknown values are "-". A header for the same reason as
// SiteReposHeader. Bad entries are dropped; they never fail the push.
// Without it (an older collector) the stored state is left as it is.
const CryptoHeader = "X-Heimdall-Crypto"

var (
	cryptoTypeRe = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{0,23}$`)
	cryptoAlgRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.@_+^-]{0,79}$|^[+^][A-Za-z0-9][A-Za-z0-9.@_-]{0,79}$|^[-!][A-Za-z0-9][A-Za-z0-9.@_-]{0,79}$`)
	cryptoNameRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	cryptoFileRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,100}$`)
	sshVerRe     = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}(p[0-9]{1,2})?$`)
	opensslVerRe = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,3})?[a-z]?$`)
)

// parseCrypto parses a CryptoHeader value; ok is false when it's
// malformed. now bounds a certificate's expiry.
func parseCrypto(v string, now time.Time) (c store.HostCrypto, ok bool) {
	if len(v) > 12<<10 {
		return c, false
	}
	f := strings.Fields(v)
	if len(f) == 0 || f[0] != "v1" {
		return c, false
	}
	c.HostKeys, c.SSH, c.TLS = []store.CryptoKey{}, map[string][]string{}, []store.CryptoTLS{}
	tlsSeen := map[string]bool{}
	for _, e := range f[1:] {
		k, val, found := strings.Cut(e, "=")
		if !found || val == "" {
			continue
		}
		switch k {
		case "hostkey":
			if key, ok := cryptoKey(val); ok && len(c.HostKeys) < store.MaxCryptoHostKeys {
				c.HostKeys = append(c.HostKeys, key)
			}
		case "sshsrc":
			if val == "g" || val == "files" {
				c.SSHSource = val
			}
		case "kex", "ciphers", "macs", "hostkeyalgs", "pubkeyalgs":
			if val != "-" {
				c.SSH[k] = cryptoList(val, ",")
			}
		case "loginkeys":
			if c.LoginKeys == nil {
				c.LoginKeys = map[string]int{}
			}
			for _, p := range strings.Split(val, ",") {
				t, n, ok := strings.Cut(p, ":")
				cnt, err := strconv.Atoi(n)
				if !ok || err != nil || cnt <= 0 || !cryptoTypeRe.MatchString(t) || len(c.LoginKeys) >= 20 {
					continue
				}
				c.LoginKeys[t] += cnt
			}
		case "sshhostkeys":
			if val == "-" {
				c.SSHHostKeyDefaults = true
				continue
			}
			for _, x := range strings.Split(val, ",") {
				if cryptoFileRe.MatchString(x) && !slices.Contains(c.SSHHostKeyFiles, x) && len(c.SSHHostKeyFiles) < store.MaxCryptoHostKeys {
					c.SSHHostKeyFiles = append(c.SSHHostKeyFiles, x)
				}
			}
		case "sshver":
			if sshVerRe.MatchString(val) {
				c.SSHVersion = val
			}
		case "openssl":
			if opensslVerRe.MatchString(val) {
				c.OpenSSL = val
			}
		case "tlsaccept":
			for _, p := range strings.Split(val, ",") {
				k, r, _ := strings.Cut(p, ":")
				if !slices.Contains(store.TLSAccepts, k) || (r != "0" && r != "1") {
					continue
				}
				if c.TLSAccept == nil {
					c.TLSAccept = map[string]bool{}
				}
				c.TLSAccept[k] = r == "1"
			}
		case "tls":
			if t, ok := cryptoTLS(val, now); ok && !tlsSeen[t.Name] && len(c.TLS) < store.MaxCryptoTLS {
				tlsSeen[t.Name] = true
				c.TLS = append(c.TLS, t)
			}
		case "nginxtls":
			for _, part := range strings.Split(val, ";") {
				name, list, _ := strings.Cut(part, ":")
				switch name {
				case "protocols":
					c.NginxProtocols = cryptoList(list, ",")
				case "curves":
					c.NginxCurves = cryptoList(list, ",")
				case "ciphers":
					c.NginxCiphers = cryptoList(list, ",")
				}
			}
		}
	}
	if c.SSHSource == "" {
		c.SSH = map[string][]string{}
	}
	return c, true
}

// cryptoList splits a list, dropping bad and repeated names.
func cryptoList(v, sep string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, x := range strings.Split(v, sep) {
		if x == "-" || !cryptoAlgRe.MatchString(x) || seen[x] || len(out) == store.MaxCryptoList {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// cryptoKey parses "<TYPE>:<bits>" (bits "-" unknown).
func cryptoKey(v string) (store.CryptoKey, bool) {
	t, b, ok := strings.Cut(v, ":")
	if !ok || !cryptoTypeRe.MatchString(t) {
		return store.CryptoKey{}, false
	}
	k := store.CryptoKey{Type: t}
	if b != "-" {
		n, err := strconv.Atoi(b)
		if err != nil || n <= 0 || n > 65536 {
			return store.CryptoKey{}, false
		}
		k.Bits = n
	}
	return k, true
}

func cryptoTLS(v string, now time.Time) (store.CryptoTLS, bool) {
	p := strings.Split(v, "|")
	if len(p) != 7 || !cryptoNameRe.MatchString(p[0]) {
		return store.CryptoTLS{}, false
	}
	t := store.CryptoTLS{Name: strings.ToLower(p[0])}
	alg := func(s string) string {
		if s == "-" || !cryptoAlgRe.MatchString(s) {
			return ""
		}
		return s
	}
	t.Protocol, t.Cipher, t.Group, t.SigAlg = alg(p[1]), alg(p[2]), alg(p[3]), alg(p[5])
	if p[4] != "-" {
		if k, ok := cryptoKey(p[4]); ok {
			t.Key = k
		}
	}
	if n, err := strconv.ParseInt(p[6], 10, 64); err == nil && n > 0 && n < now.AddDate(100, 0, 0).Unix() {
		t.NotAfter = time.Unix(n, 0).UTC()
	}
	if t.Protocol == "" && t.Cipher == "" && t.Key.Type == "" {
		return store.CryptoTLS{}, false // the handshake failed
	}
	return t, true
}

func (h *Handler) recordCrypto(ctx context.Context, log *slog.Logger, host store.IngestHost, r *http.Request) {
	vals := r.Header.Values(CryptoHeader)
	if len(vals) != 1 {
		return
	}
	c, ok := parseCrypto(vals[0], h.acc.Now())
	if !ok {
		log.Warn("ignored a malformed " + CryptoHeader + " header")
		return
	}
	c.Traffic = parseTLSTraffic(r.Header.Values(TLSTrafficHeader))
	if err := h.store.SetHostCrypto(ctx, host.ID, c, h.acc.Now()); err != nil {
		log.Warn("crypto inventory not recorded", "err", err)
	}
}
