// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/realmwatch/heimdall/internal/store"
)

// TLSTrafficHeader is what nginx's TLS connections negotiated over the
// last day, counted from the log nginx.tls_log adds (collector 0.5.57 on):
//
//	X-Heimdall-TLS-Traffic: v1 log=ok n=<requests> proto=<name>:<n>,...
//	  cipher=<name>:<n>,... group=<name>:<n>,... old=<site name>:<n>,...
//	X-Heimdall-TLS-Traffic: v1 log=none|unreadable
//
// It's sent with X-Heimdall-Crypto and stored with it (HostCrypto.Traffic);
// without it the host reports no traffic. Bad entries are dropped.
const TLSTrafficHeader = "X-Heimdall-TLS-Traffic"

// maxTrafficCounts caps each list.
const maxTrafficCounts = 12

var trafficNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// tlsGroupHex names the TLS groups OpenSSL prints as hex ($ssl_curve)
// because it can't name them: the IANA code points.
var tlsGroupHex = map[string]string{
	"0x11ec": "X25519MLKEM768",
	"0x11eb": "SecP256r1MLKEM768",
	"0x11ed": "SecP384r1MLKEM1024",
	"0x6399": "X25519Kyber768Draft00",
}

// parseTLSTraffic parses a TLSTrafficHeader value: nil when it's absent,
// repeated or malformed.
func parseTLSTraffic(vals []string) *store.CryptoTraffic {
	if len(vals) != 1 || len(vals[0]) > 8<<10 {
		return nil
	}
	f := strings.Fields(vals[0])
	if len(f) < 2 || f[0] != "v1" {
		return nil
	}
	t := &store.CryptoTraffic{}
	for _, e := range f[1:] {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			continue
		}
		switch k {
		case "log":
			if v == store.TrafficOK || v == store.TrafficNone || v == store.TrafficUnreadable {
				t.Log = v
			}
		case "n":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				t.Requests = n
			}
		case "proto":
			t.Protocols = trafficCounts(v, nil)
		case "cipher":
			t.Ciphers = trafficCounts(v, nil)
		case "group":
			t.Groups = trafficCounts(v, groupName)
		case "old":
			t.OldNames = trafficCounts(v, strings.ToLower)
		}
	}
	if t.Log == "" {
		return nil
	}
	if t.Log != store.TrafficOK {
		return &store.CryptoTraffic{Log: t.Log}
	}
	return t
}

// groupName names a hex group, or makes it "other".
func groupName(g string) string {
	if n, ok := tlsGroupHex[strings.ToLower(g)]; ok {
		return n
	}
	if strings.HasPrefix(strings.ToLower(g), "0x") {
		return "other"
	}
	return g
}

// trafficCounts parses "<name>:<n>,...", renaming with name (nil: as
// is) and adding up names that end up the same; the most used first.
func trafficCounts(v string, name func(string) string) []store.TrafficCount {
	var out []store.TrafficCount
	for _, p := range strings.Split(v, ",") {
		k, ns, _ := strings.Cut(p, ":")
		n, err := strconv.Atoi(ns)
		if err != nil || n <= 0 || !trafficNameRe.MatchString(k) {
			continue
		}
		if name != nil {
			k = name(k)
		}
		if i := slices.IndexFunc(out, func(c store.TrafficCount) bool { return c.Name == k }); i >= 0 {
			out[i].N += n
			continue
		}
		if len(out) < maxTrafficCounts {
			out = append(out, store.TrafficCount{Name: k, N: n})
		}
	}
	slices.SortStableFunc(out, func(a, b store.TrafficCount) int { return cmp.Compare(b.N, a.N) })
	return out
}
