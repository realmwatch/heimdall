// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

// apt_auth on POST /api/v1/changes: after each apt refresh on a host, a
// change-management tool reports the repositories apt couldn't
// authenticate (docs/integrations.md), with or without a proposal:
//
//	{"org": "acme", "apt_auth": {"web-01": {"at": "2026-12-17T12:00:00Z",
//	  "failures": [{"uri": "https://packages.redis.io/deb", "suite": "noble",
//	  "error": "NO_PUBKEY", "key": "1DAFBC586C45B649"}]}}}
//
// An empty failures list clears the host's; per host, the newest at wins.

type aptAuthHost struct {
	At       string           `json:"at"`
	Failures []aptAuthFailure `json:"failures"`
}

type aptAuthFailure struct {
	URI   string `json:"uri"`
	Suite string `json:"suite"`
	Error string `json:"error"`
	Key   string `json:"key"`
}

var (
	aptSuiteRe = regexp.MustCompile(`^[A-Za-z0-9._~/+-]{1,100}$`)
	aptKeyRe   = regexp.MustCompile(`^([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$`)
)

// validAptAuth is one host's validated report.
type validAptAuth struct {
	host     string
	at       time.Time
	failures []store.AptAuthFailure
}

// validateAptAuth checks apt_auth, returning what's wrong ("" for nothing).
func (s *Server) validateAptAuth(m map[string]aptAuthHost) ([]validAptAuth, string) {
	if len(m) > maxChangeHosts {
		return nil, "apt_auth: at most 500 hosts"
	}
	var out []validAptAuth
	for host, a := range m {
		if !changeHostRe.MatchString(host) || strings.Contains(host, "*") {
			return nil, "apt_auth: keys are host names"
		}
		at, err := time.Parse(time.RFC3339, a.At)
		if err != nil {
			return nil, "apt_auth: at, an RFC 3339 time, for each host"
		}
		if now := s.now(); at.After(now) {
			at = now
		}
		if len(a.Failures) > store.MaxAptAuth {
			return nil, "apt_auth: at most 50 failures a host"
		}
		v := validAptAuth{host: host, at: at.UTC(), failures: []store.AptAuthFailure{}}
		for _, f := range a.Failures {
			u, err := url.Parse(f.URI)
			if len(f.URI) > 500 || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
				strings.ContainsAny(f.URI, " \t\n\"'<>\\`") {
				return nil, "apt_auth: uri, the repository's http(s) URI"
			}
			if f.Suite != "" && !aptSuiteRe.MatchString(f.Suite) {
				return nil, "apt_auth: suite, like noble or stable"
			}
			if !slices.Contains(store.AptAuthErrors, f.Error) {
				return nil, "apt_auth: error, one of " + strings.Join(store.AptAuthErrors, ", ")
			}
			if f.Key != "" && !aptKeyRe.MatchString(f.Key) {
				return nil, "apt_auth: key, the 16- or 40-hex key apt named, or empty"
			}
			v.failures = append(v.failures, store.AptAuthFailure{URI: f.URI, Suite: f.Suite, Error: f.Error, Key: strings.ToUpper(f.Key), At: v.at})
		}
		out = append(out, v)
	}
	return out, ""
}

// recordAptAuth records each known host's report, answering an internal
// error itself (false).
func (s *Server) recordAptAuth(w http.ResponseWriter, r *http.Request, orgID int64, orgSlug string, auth []validAptAuth) bool {
	for _, a := range auth {
		h, err := s.st.HostByName(r.Context(), orgSlug, a.host)
		if err != nil || h.OrgID != orgID {
			var verr *store.ValidationError
			if err == nil || errors.Is(err, store.ErrNotFound) || errors.As(err, &verr) {
				continue // not a host Heimdall knows in this org
			}
			s.log.Error("apt auth host lookup failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return false
		}
		if _, err := s.st.SetHostAptAuth(r.Context(), h.ID, a.failures, a.at); err != nil {
			s.log.Error("apt auth not recorded", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return false
		}
	}
	return true
}
