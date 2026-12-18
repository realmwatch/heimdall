// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

// AptTrustHeader is which keys apt trusts for which source (collector
// 0.5.59 on), for repositories whose vendor rotated its signing key
// (internal/apttrust):
//
//	X-Heimdall-Apt-Trust: v1 k=<keyring path>|<FPR>:<expiry>;...|?
//	  s=<file>|<uri>|<suite>|<comps>|<signed-by>
//
// A keyring is a path ("inline:<file>" for a deb822 source's inline key)
// with each primary key's full fingerprint and expiry (epoch or "-"), or
// "?" when the collector couldn't read it. A source's comps and signed-by
// are "-" for none. Bad entries are dropped.
const AptTrustHeader = "X-Heimdall-Apt-Trust"

var (
	aptKeyringRe = regexp.MustCompile(`^(/[A-Za-z0-9._/@+-]{1,250}|inline:[A-Za-z0-9._/@+-]{1,250})$`)
	aptFileRe    = regexp.MustCompile(`^[A-Za-z0-9._/@+-]{1,250}$`)
	aptURIRe     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+]*://[A-Za-z0-9._~:/@%+=-]{1,500}$`)
	aptSuiteRe   = regexp.MustCompile(`^[A-Za-z0-9._~/+-]{1,100}$`)
	aptCompRe    = regexp.MustCompile(`^[A-Za-z0-9._~/+-]{1,60}$`)
	aptSignedRe  = regexp.MustCompile(`^(inline|fpr:[0-9A-F]{40}(,[0-9A-F]{40}){0,4}|/[A-Za-z0-9._/@+-]{1,250}(,/[A-Za-z0-9._/@+-]{1,250}){0,4})$`)
	aptFPRRe     = regexp.MustCompile(`^[0-9A-F]{40}$`)
)

// parseAptTrust parses an AptTrustHeader value; ok is false when it's
// malformed.
func parseAptTrust(v string, now time.Time) (store.HostAptTrust, bool) {
	var t store.HostAptTrust
	if len(v) > 10<<10 {
		return t, false
	}
	f := strings.Fields(v)
	if len(f) == 0 || f[0] != "v1" {
		return t, false
	}
	seenK := map[string]bool{}
	for _, e := range f[1:] {
		k, val, ok := strings.Cut(e, "=")
		if !ok {
			continue
		}
		switch k {
		case "k":
			if len(t.Keyrings) >= store.MaxAptKeyrings {
				continue
			}
			path, keys, ok := strings.Cut(val, "|")
			if !ok || !aptKeyringRe.MatchString(path) || strings.Contains(path, "..") || seenK[path] {
				continue
			}
			seenK[path] = true
			kr := store.AptKeyring{Path: path, Keys: []store.AptKey{}}
			if keys == "?" {
				kr.Unreadable = true
				t.Keyrings = append(t.Keyrings, kr)
				continue
			}
			for _, kv := range strings.Split(keys, ";") {
				fpr, exp, ok := strings.Cut(kv, ":")
				if !ok || !aptFPRRe.MatchString(fpr) || len(kr.Keys) >= store.MaxAptKeys {
					continue
				}
				k := store.AptKey{FPR: fpr}
				if exp != "-" {
					n, err := strconv.ParseInt(exp, 10, 64)
					if err != nil || n <= 0 || n > now.AddDate(200, 0, 0).Unix() {
						continue
					}
					k.Expires = time.Unix(n, 0).UTC()
				}
				kr.Keys = append(kr.Keys, k)
			}
			t.Keyrings = append(t.Keyrings, kr)
		case "s":
			if len(t.Sources) >= store.MaxAptSources {
				continue
			}
			p := strings.Split(val, "|")
			if len(p) != 5 || !aptFileRe.MatchString(p[0]) || strings.Contains(p[0], "..") || !aptURIRe.MatchString(p[1]) || !aptSuiteRe.MatchString(p[2]) {
				continue
			}
			s := store.AptSource{File: p[0], URI: p[1], Suite: p[2]}
			if p[3] != "-" {
				ok := true
				for _, c := range strings.Split(p[3], ",") {
					if !aptCompRe.MatchString(c) || len(s.Components) >= 20 {
						ok = false
						break
					}
					s.Components = append(s.Components, c)
				}
				if !ok {
					continue
				}
			}
			if p[4] != "-" {
				if !aptSignedRe.MatchString(p[4]) || strings.Contains(p[4], "..") {
					continue
				}
				s.SignedBy = p[4]
			}
			t.Sources = append(t.Sources, s)
		}
	}
	return t, true
}

func (h *Handler) recordAptTrust(ctx context.Context, log *slog.Logger, host store.IngestHost, r *http.Request) {
	vals := r.Header.Values(AptTrustHeader)
	if len(vals) != 1 {
		return
	}
	t, ok := parseAptTrust(vals[0], h.acc.Now())
	if !ok {
		log.Warn("ignored a malformed " + AptTrustHeader + " header")
		return
	}
	if err := h.store.SetHostAptTrust(ctx, host.ID, t, h.acc.Now()); err != nil {
		log.Warn("apt trust not recorded", "err", err)
	}
}
