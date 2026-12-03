// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

// Proposal status (docs/integrations.md): a change-management tool reports
// each proposal's state to the MCP listener (internal/mcp/changes.go), and
// the hub shows it where the proposal came from.
//
// How a state finds its button: every change link on a rendered page is
// matched to the proposals reported for its hosts after rendering
// (annotateProposals), so no template has to know. A link and a proposal
// match when they're for the same org and at least one same host, and
// either the proposal echoes the link's ref, or it has the same action and
// the same params (ChangeParamsKey: canonical, without ref and hosts). An
// in-flight proposal softens its button and says "already proposed"; a
// finished one says how it ended for proposalShowFor.
//
// The ref is a hash of what the link drafts (action, org, host or hosts,
// params), so it needs no storage and the same button always carries the
// same ref. It's added only for orgs with a live change-status token:
// without one no state can come back, and links stay as they were.

// proposalShowFor is how long a finished proposal's state shows on its
// button, and how far back /proposals lists finished ones.
const proposalShowFor = 14 * 24 * time.Hour

// proposalStuckAfter is how long a proposal under way may go without news
// before /proposals calls it stuck.
const proposalStuckAfter = 24 * time.Hour

// changeTarget is what a change link drafts.
type changeTarget struct {
	action, org, host string
	hosts             []string // the bulk link's hosts, or [host]
	params            map[string]string
}

// changeTemplates are the link templates with the action each drafts (""
// for the generic template, whose {action} names it).
func (c ChangeLink) changeTemplates() [][2]string {
	var out [][2]string
	for _, t := range [][2]string{{c.ActionURL, ""}, {c.UpdatesURL, "updates.install"}, {c.CollectorURL, "collector.upgrade"}} {
		if t[0] != "" {
			out = append(out, t)
		}
	}
	return out
}

// templatePrefix is a template's fixed start, before its first
// placeholder.
func templatePrefix(tmpl string) string {
	if i := strings.IndexByte(tmpl, '{'); i >= 0 {
		return tmpl[:i]
	}
	return tmpl
}

// parseChangeLink reads what a rendered change link drafts, by its
// template. ok is false for any other link, and for a template whose
// placeholders aren't query values (the link can't be read back).
func (c ChangeLink) parseChangeLink(href string) (changeTarget, bool) {
	for _, t := range c.changeTemplates() {
		if !strings.HasPrefix(href, templatePrefix(t[0])) {
			continue
		}
		tu, err := url.Parse(strings.ReplaceAll(t[0], "{params}", ""))
		hu, herr := url.Parse(href)
		if err != nil || herr != nil || strings.Contains(tu.Path, "{") || tu.Host != hu.Host || tu.Path != hu.Path {
			continue
		}
		tq, hq := tu.Query(), hu.Query()
		ct := changeTarget{action: t[1], params: map[string]string{}}
		for k, vs := range tq {
			switch vs[0] {
			case "{action}":
				ct.action = hq.Get(k)
			case "{org}":
				ct.org = hq.Get(k)
			case "{host}":
				ct.host = hq.Get(k)
			}
		}
		for k, vs := range hq {
			if _, fixed := tq[k]; !fixed {
				ct.params[k] = strings.Join(vs, ",")
			}
		}
		if ct.host != "" {
			ct.hosts = []string{ct.host}
		} else if h := ct.params["hosts"]; h != "" {
			ct.hosts = strings.Split(h, ",")
		}
		if ct.action == "" || ct.org == "" || len(ct.hosts) == 0 {
			continue
		}
		return ct, true
	}
	return changeTarget{}, false
}

// ref is the link's ref: what it drafts, hashed.
func (t changeTarget) ref() string {
	hosts := slices.Clone(t.hosts)
	slices.Sort(hosts)
	h := sha256.Sum256([]byte("heimdall.ref\x00" + t.action + "\x00" + t.org + "\x00" + strings.Join(hosts, ",") + "\x00" +
		store.ChangeParamsKey(t.params)))
	return hex.EncodeToString(h[:8])
}

// matches reports whether a proposal is this link's (see the top).
func (t changeTarget) matches(c store.Change, ref string) bool {
	if c.OrgSlug != t.org || !(c.Ref == ref || c.Action == t.action && c.ParamsKey == store.ChangeParamsKey(t.params)) {
		return false
	}
	return slices.ContainsFunc(c.Hosts, func(h store.ChangeHost) bool { return slices.Contains(t.hosts, h.Name) })
}

// stateLabels are the states as people read them.
var stateLabels = map[string]string{
	store.ChangeDrafted: "drafted", store.ChangeAwaitingApproval: "awaiting approval", store.ChangeApproved: "approved",
	store.ChangeRunning: "running", store.ChangeVerifying: "verifying", store.ChangeDone: "done ✓", store.ChangeMismatch: "mismatch",
	store.ChangeUnverified: "unverified", store.ChangeFailed: "failed", store.ChangeRolledBack: "rolled back",
	store.ChangeRejected: "rejected", store.ChangeCancelled: "cancelled", store.ChangeExpired: "expired",
}

// stateClass is a state's pill colour.
func stateClass(state string) string {
	switch state {
	case store.ChangeDone:
		return "ok"
	case store.ChangeMismatch, store.ChangeFailed, store.ChangeRolledBack:
		return "bad"
	case store.ChangeAwaitingApproval, store.ChangeUnverified:
		return "warn"
	case store.ChangeRejected, store.ChangeCancelled, store.ChangeExpired:
		return "muted"
	}
	return "info"
}

// changeView is a proposal on a page.
type changeView struct {
	store.Change
	Label, Class string
	Stuck        bool
	SafeURL      string // URL, only when it's https
	SafePR       string // an Amp thread's pull request, only when it's https
}

func newChangeView(c store.Change, now time.Time) changeView {
	v := changeView{Change: c, Label: stateLabels[c.State], Class: stateClass(c.State),
		Stuck: c.InFlight() && now.Sub(c.At) > proposalStuckAfter}
	if u, err := url.Parse(c.URL); err == nil && u.Scheme == "https" && u.Host != "" {
		v.SafeURL = c.URL
	}
	if u, err := url.Parse(c.PRURL); err == nil && c.IsAmp() && u.Scheme == "https" && u.Host != "" {
		v.SafePR = c.PRURL
	}
	return v
}

// anchorRe is an opening <a> tag and its href.
var anchorRe = regexp.MustCompile(`<a\s[^>]*?\bhref="([^"]*)"[^>]*>`)

// annotateProposals adds refs and proposal states to the change links in
// a rendered page (see the top). It changes nothing when no org has a
// change-status token and no proposal is known.
func (s *server) annotateProposals(r *http.Request, v *auth.Viewer, page string) string {
	c := s.cfg.ChangeLink
	tmpls := c.changeTemplates()
	if len(tmpls) == 0 || !slices.ContainsFunc(tmpls, func(t [2]string) bool {
		return strings.Contains(page, html.EscapeString(templatePrefix(t[0])))
	}) {
		return page
	}
	ctx := r.Context()
	tokens, err := s.st.ListChangeTokens(ctx)
	if err != nil {
		s.log.Warn("proposal states", "err", err)
		return page
	}
	refOrgs := map[string]bool{}
	for _, t := range tokens {
		if t.RevokedAt.IsZero() {
			refOrgs[t.OrgSlug] = true
		}
	}
	now := s.now()
	all, err := s.st.Changes(ctx, now.Add(-proposalShowFor), 5000)
	if err != nil {
		s.log.Warn("proposal states", "err", err)
		return page
	}
	var changes []store.Change
	for _, ch := range all {
		if v.Scope.CanView(ch.OrgID) {
			changes = append(changes, ch)
		}
	}
	if len(refOrgs) == 0 && len(changes) == 0 {
		return page
	}
	var b strings.Builder
	prev := 0
	for _, m := range anchorRe.FindAllStringSubmatchIndex(page, -1) {
		if m[0] < prev {
			continue
		}
		raw := page[m[2]:m[3]]
		t, ok := c.parseChangeLink(html.UnescapeString(raw))
		if !ok {
			continue
		}
		ref := t.ref()
		tag := page[m[0]:m[1]]
		if refOrgs[t.org] && t.params["ref"] == "" {
			tag = tag[:m[2]-m[0]] + html.EscapeString(withRef(html.UnescapeString(raw), ref)) + tag[m[3]-m[0]:]
		}
		pill, inFlight := proposalPill(t, ref, changes, now)
		end := m[1]
		if pill != "" {
			if inFlight {
				tag = addClass(tag, "proposed")
			}
			if i := strings.Index(page[m[1]:], "</a>"); i >= 0 {
				end = m[1] + i + len("</a>")
			}
		}
		b.WriteString(page[prev:m[0]])
		b.WriteString(tag)
		b.WriteString(page[m[1]:end])
		b.WriteString(pill)
		prev = end
	}
	if prev == 0 {
		return page
	}
	b.WriteString(page[prev:])
	return b.String()
}

// withRef adds ref to a link's query.
func withRef(link, ref string) string {
	frag := ""
	if i := strings.IndexByte(link, '#'); i >= 0 {
		link, frag = link[:i], link[i:]
	}
	sep := "&"
	switch {
	case !strings.Contains(link, "?"):
		sep = "?"
	case strings.HasSuffix(link, "?") || strings.HasSuffix(link, "&"):
		sep = ""
	}
	return link + sep + "ref=" + ref + frag
}

// addClass adds a class to an opening tag.
func addClass(tag, class string) string {
	if i := strings.Index(tag, ` class="`); i >= 0 {
		i += len(` class="`)
		return tag[:i] + class + " " + tag[i:]
	}
	return strings.Replace(tag, "<a ", `<a class="`+class+`" `, 1)
}

// proposalPill is the state pill for a change link: the newest matching
// proposal, if it's under way or finished within proposalShowFor. For a
// link on several hosts it counts the hosts with one under way.
func proposalPill(t changeTarget, ref string, changes []store.Change, now time.Time) (string, bool) {
	var newest *store.Change
	covered := map[string]bool{}
	for i, c := range changes {
		if !t.matches(c, ref) {
			continue
		}
		if newest == nil || c.At.After(newest.At) {
			newest = &changes[i]
		}
		if c.InFlight() {
			for _, h := range c.Hosts {
				if slices.Contains(t.hosts, h.Name) {
					covered[h.Name] = true
				}
			}
		}
	}
	if newest == nil {
		return "", false
	}
	cv := newChangeView(*newest, now)
	inFlight := len(covered) > 0
	if !inFlight && now.Sub(newest.At) > proposalShowFor {
		return "", false
	}
	label := "Last proposal " + cv.Label
	switch {
	case inFlight && len(t.hosts) > 1:
		label = fmt.Sprintf("Already proposed for %d of %d", len(covered), len(t.hosts))
		if len(covered) == len(t.hosts) {
			label = "Already proposed · " + cv.Label
		}
	case inFlight:
		label = "Already proposed · " + cv.Label
	case newest.State == store.ChangeDone:
		label = "Last proposal done ✓"
	}
	title := cv.Label + " since " + utcText(newest.At)
	if newest.Auto {
		title += " · automatic"
	}
	if newest.Detail != "" {
		title += " · " + newest.Detail
	}
	class := "pill change-pill " + cv.Class
	if cv.SafeURL == "" {
		return fmt.Sprintf(` <span class="%s" title="%s">%s</span>`, class, html.EscapeString(title), html.EscapeString(label)), inFlight
	}
	return fmt.Sprintf(` <a class="%s" href="%s" target="_blank" rel="noopener noreferrer" title="%s">%s</a>`,
		class, html.EscapeString(cv.SafeURL), html.EscapeString(title), html.EscapeString(label)), inFlight
}

// ── /proposals ─────────────────────────────────────────────────────────────

type proposalsBody struct {
	Attention, UnderWay, Recent []changeView
	// Token management, for org admins.
	AdminOrgs []store.Org
	Tokens    []store.ChangeToken
	NewToken  string // shown once
	NewOrg    string
	Endpoint  string // where the tool reports, when MCP is on
	Error     string
}

func (s *server) proposalsPage(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	s.renderProposals(w, r, v, http.StatusOK, proposalsBody{})
}

func (s *server) renderProposals(w http.ResponseWriter, r *http.Request, v *auth.Viewer, status int, body proposalsBody) {
	ctx := r.Context()
	now := s.now()
	all, err := s.st.Changes(ctx, now.Add(-proposalShowFor), 1000)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	for _, c := range all {
		if !v.Scope.CanView(c.OrgID) {
			continue
		}
		cv := newChangeView(c, now)
		switch {
		case cv.Stuck || slices.Contains([]string{store.ChangeFailed, store.ChangeMismatch, store.ChangeRolledBack, store.ChangeUnverified}, c.State):
			body.Attention = append(body.Attention, cv)
		case c.InFlight():
			body.UnderWay = append(body.UnderWay, cv)
		default:
			body.Recent = append(body.Recent, cv)
		}
	}
	// Stuck first, oldest news first; failures newest first.
	slices.SortStableFunc(body.Attention, func(a, b changeView) int {
		if a.Stuck != b.Stuck {
			if a.Stuck {
				return -1
			}
			return 1
		}
		if a.Stuck {
			return a.At.Compare(b.At)
		}
		return b.At.Compare(a.At)
	})
	orgs, err := s.st.ListOrgs(ctx)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	admin := map[int64]bool{}
	for _, o := range orgs {
		if v.Scope.CanAdmin(o.ID) {
			body.AdminOrgs = append(body.AdminOrgs, o)
			admin[o.ID] = true
		}
	}
	if len(body.AdminOrgs) > 0 {
		tokens, err := s.st.ListChangeTokens(ctx)
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		for _, t := range tokens {
			if admin[t.OrgID] {
				body.Tokens = append(body.Tokens, t)
			}
		}
		slices.SortStableFunc(body.Tokens, func(a, b store.ChangeToken) int {
			live := func(t store.ChangeToken) int {
				if t.RevokedAt.IsZero() {
					return 0
				}
				return 1
			}
			return cmp.Compare(live(a), live(b))
		})
	}
	if s.cfg.MCP.Enabled && s.cfg.MCP.BaseURL != "" {
		body.Endpoint = strings.TrimRight(s.cfg.MCP.BaseURL, "/") + "/api/v1/changes"
	}
	s.render(w, r, status, "proposals", v, "Proposals", "proposals", body)
}

// maxChangeTokens is the most live change-status tokens an org may have.
const maxChangeTokens = 5

func (s *server) changeTokenCreate(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	ctx := r.Context()
	org, err := s.orgBySlug(r, r.PostForm.Get("org"))
	if err != nil || !v.Scope.CanAdmin(org.ID) {
		s.renderProposals(w, r, v, http.StatusForbidden, proposalsBody{Error: "You can't create tokens for that org."})
		return
	}
	tokens, err := s.st.ListChangeTokens(ctx)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	live := 0
	for _, t := range tokens {
		if t.OrgID == org.ID && t.RevokedAt.IsZero() {
			live++
		}
	}
	if live >= maxChangeTokens {
		s.renderProposals(w, r, v, http.StatusConflict, proposalsBody{Error: fmt.Sprintf("%s already has %d tokens, the most allowed. Revoke one first.", org.Slug, maxChangeTokens)})
		return
	}
	token, _, err := s.st.CreateChangeToken(ctx, actorOf(v), org.ID, r.PostForm.Get("name"))
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			s.renderProposals(w, r, v, http.StatusBadRequest, proposalsBody{Error: ve.Error()})
			return
		}
		s.fail(w, r, v, err)
		return
	}
	s.renderProposals(w, r, v, http.StatusOK, proposalsBody{NewToken: token, NewOrg: org.Slug})
}

func (s *server) changeTokenRevoke(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	org, oerr := s.orgBySlug(r, r.PostForm.Get("org"))
	if err != nil || oerr != nil || !v.Scope.CanAdmin(org.ID) {
		s.renderProposals(w, r, v, http.StatusForbidden, proposalsBody{Error: "You can't revoke that token."})
		return
	}
	if err := s.st.RevokeChangeToken(r.Context(), actorOf(v), org.ID, id, s.now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderProposals(w, r, v, http.StatusNotFound, proposalsBody{Error: "No such live token."})
			return
		}
		s.fail(w, r, v, err)
		return
	}
	http.Redirect(w, r, "/proposals#tokens", http.StatusSeeOther)
}

// hostProposals are a host's proposals for its page, newest first.
func (s *server) hostProposals(r *http.Request, hostID int64) []changeView {
	cs, err := s.st.ChangesForHost(r.Context(), hostID, 20)
	if err != nil {
		s.log.Warn("host proposals", "err", err)
		return nil
	}
	now := s.now()
	out := make([]changeView, len(cs))
	for i, c := range cs {
		out[i] = newChangeView(c, now)
	}
	return out
}
