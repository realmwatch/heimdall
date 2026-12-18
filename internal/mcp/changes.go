// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/realmwatch/heimdall/internal/secret"
	"github.com/realmwatch/heimdall/internal/store"
)

// Proposal status (docs/integrations.md): a change-management tool reports
// each proposal's state here, with its org's change-status token
// (hmd_changes_…). It lives on the MCP listener, the hub's machine-facing
// endpoint, beside the threat list. Every value is validated; detail is
// shown as plain text and url only as an https link.

// ChangesPath is the proposal status route.
const ChangesPath = "/api/v1/changes"

const (
	maxChangeBody   = 16 << 10
	maxChangeHosts  = 500
	maxChangeParams = 20
	maxChangeOps    = 20
	maxDetail       = 200
	// changeRate is how many reports a token may send a minute.
	changeRate = 300
)

var (
	changeIDRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	changeRefRe    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	changeActionRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	changeOpRe     = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*(@[0-9]{1,6})?$`)
	changeParamRe  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
	changeHostRe   = regexp.MustCompile(`^[A-Za-z0-9._*-]{1,253}$`)
	changeSlugRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// changeBody is the report's JSON.
type changeBody struct {
	ID         string          `json:"id"`
	Ref        *string         `json:"ref"`
	Action     *string         `json:"action"`
	Operations []string        `json:"operations"`
	Org        string          `json:"org"`
	Hosts      []string        `json:"hosts"`
	Params     json.RawMessage `json:"params"`
	State      string          `json:"state"`
	Auto       bool            `json:"auto"`
	URL        string          `json:"url"`
	At         string          `json:"at"`
	Detail     string          `json:"detail"`
	// AptAuth is each host's apt authentication failures on its last
	// refresh (apt.go): with or without a proposal (no id).
	AptAuth map[string]aptAuthHost `json:"apt_auth"`
}

// rateWindow counts each token's reports in the current minute.
type rateWindow struct {
	mu    sync.Mutex
	start time.Time
	n     map[[32]byte]int
}

func (w *rateWindow) allow(key [32]byte, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Sub(w.start) >= time.Minute || now.Before(w.start) {
		w.start, w.n = now, map[[32]byte]int{}
	}
	w.n[key]++
	return w.n[key] <= changeRate
}

func (s *Server) serveChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !secret.LooksLike(token, secret.ChangesPrefix) {
		unauthorized(w)
		return
	}
	hash := sha256.Sum256([]byte(token))
	if !s.changeRate.allow(hash, s.now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many reports", http.StatusTooManyRequests)
		return
	}
	orgID, orgSlug, err := s.st.ChangeTokenOrg(r.Context(), hash, s.now())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("change token lookup failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		unauthorized(w)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxChangeBody+1))
	if err != nil || len(raw) > maxChangeBody {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var b changeBody
	if err := json.Unmarshal(raw, &b); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	// A token reports for its own org only: another org is a wrong token.
	if b.Org != orgSlug {
		unauthorized(w)
		return
	}
	// apt_auth alone: a host-only update, no proposal.
	auth, msg := s.validateAptAuth(b.AptAuth)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if b.ID == "" && b.AptAuth != nil {
		if !s.recordAptAuth(w, r, orgID, orgSlug, auth) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rep, msg := s.validateChange(b)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if !s.recordAptAuth(w, r, orgID, orgSlug, auth) {
		return
	}
	rep.OrgID = orgID
	for _, name := range b.Hosts {
		h, err := s.st.HostByName(r.Context(), orgSlug, name)
		if err == nil && h.OrgID == orgID {
			rep.HostIDs = append(rep.HostIDs, h.ID)
		} else if !errors.Is(err, store.ErrNotFound) && err != nil {
			var verr *store.ValidationError
			if !errors.As(err, &verr) {
				s.log.Error("change host lookup failed", "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
	}
	if len(rep.HostIDs) == 0 { // not hosts Heimdall knows: nothing to show, nothing to retry
		s.log.Info("change report for unknown hosts", "org", orgSlug, "id", rep.ExtID, "hosts", len(b.Hosts))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if _, err := s.st.RecordChange(r.Context(), rep, s.now()); err != nil {
		s.log.Error("change report failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="heimdall"`)
	http.Error(w, "invalid or missing change-status token", http.StatusUnauthorized)
}

// validateChange checks a report's shape, returning what's wrong ("" for
// nothing).
func (s *Server) validateChange(b changeBody) (store.ChangeReport, string) {
	var rep store.ChangeReport
	if !changeIDRe.MatchString(b.ID) {
		return rep, "id: 1-128 characters of A-Z a-z 0-9 . _ : -"
	}
	rep.ExtID = b.ID
	if b.Ref != nil {
		if !changeRefRe.MatchString(*b.Ref) {
			return rep, "ref: 16 lowercase hex characters, or null"
		}
		rep.Ref = *b.Ref
	}
	if b.Action != nil {
		if len(*b.Action) > 64 || !changeActionRe.MatchString(*b.Action) {
			return rep, "action: an action name like updates.install, or null"
		}
		rep.Action = *b.Action
	}
	if len(b.Operations) > maxChangeOps {
		return rep, "operations: too many"
	}
	for _, op := range b.Operations {
		if len(op) > 64 || !changeOpRe.MatchString(op) {
			return rep, "operations: names like packages.upgrade@1"
		}
	}
	rep.Operations = b.Operations
	if !changeSlugRe.MatchString(b.Org) {
		return rep, "org: an org slug"
	}
	if len(b.Hosts) == 0 || len(b.Hosts) > maxChangeHosts {
		return rep, "hosts: 1 to 500 host names"
	}
	for _, h := range b.Hosts {
		if !changeHostRe.MatchString(h) {
			return rep, "hosts: host names"
		}
	}
	if len(b.Params) > 0 && string(b.Params) != "null" {
		var params map[string]string
		if err := json.Unmarshal(b.Params, &params); err != nil {
			return rep, "params: an object of strings"
		}
		if len(params) > maxChangeParams {
			return rep, "params: too many"
		}
		for k, v := range params {
			if !changeParamRe.MatchString(k) || len(v) > 4096 || !utf8.ValidString(v) {
				return rep, "params: keys like site, values up to 4096 bytes"
			}
		}
		rep.Params = params
		rep.ParamsKey = store.ChangeParamsKey(params)
	}
	if !slices.Contains(store.ChangeStates, b.State) {
		return rep, "state: one of " + strings.Join(store.ChangeStates, ", ")
	}
	rep.State, rep.Auto = b.State, b.Auto
	u, err := url.Parse(b.URL)
	if len(b.URL) > 1024 || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return rep, "url: an https URL"
	}
	rep.URL = u.String()
	at, err := time.Parse(time.RFC3339, b.At)
	if err != nil {
		return rep, "at: an RFC 3339 time"
	}
	// A clock running ahead mustn't pin a state: no later than now.
	if now := s.now(); at.After(now) {
		at = now
	}
	rep.At = at.UTC()
	rep.Detail = plainDetail(b.Detail)
	return rep, ""
}

// plainDetail keeps a detail to one plain line of at most maxDetail
// characters.
func plainDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxDetail {
		s = string([]rune(s)[:maxDetail])
	}
	return s
}
