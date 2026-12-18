// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/secret"
	"github.com/realmwatch/heimdall/internal/store"
)

// /activity and /feeds/activity.atom (docs/activity.md): what happened on
// hosts (packages upgraded, reboots, collector upgrades, finished
// proposals, hosts going quiet and coming back), on a page and as an Atom
// feed. Feed readers can't sign in, so the feed takes a personal token
// with the "activity" purpose, made on the page; it reads only the feed,
// over the orgs its user can see when it's read.

const (
	activityPageDays  = 30  // the page and the feed cover this many days...
	activityPageLimit = 300 // ...and at most this many events on the page
	activityFeedLimit = 100 // ...or in the feed
	maxActivityTokens = 10  // active feed tokens per user
)

// activityKindLabels name the kinds on the page and in the feed.
var activityKindLabels = map[string]string{
	activity.KindUpdates:   "Updates",
	activity.KindReboot:    "Reboots",
	activity.KindCollector: "Collector",
	activity.KindChange:    "Changes",
	activity.KindOffline:   "Offline",
	activity.KindBack:      "Back",
}

// activityQuery is the page's and the feed's filter: org, host and kinds.
type activityQuery struct {
	org, host string
	kinds     []string
}

// parseActivityQuery reads the filter; kinds it doesn't know are dropped.
func parseActivityQuery(q url.Values) activityQuery {
	aq := activityQuery{org: strings.TrimSpace(q.Get("org")), host: strings.TrimSpace(q.Get("host"))}
	for _, k := range strings.Split(q.Get("kind"), ",") {
		if k = strings.TrimSpace(k); slices.Contains(activity.Kinds, k) && !slices.Contains(aq.kinds, k) {
			aq.kinds = append(aq.kinds, k)
		}
	}
	if len(aq.org) > 64 {
		aq.org = ""
	}
	if len(aq.host) > 253 {
		aq.host = ""
	}
	return aq
}

// values is the filter as a query, in a fixed order (the feed's id).
func (q activityQuery) values() url.Values {
	v := url.Values{}
	if q.org != "" {
		v.Set("org", q.org)
	}
	if q.host != "" {
		v.Set("host", q.host)
	}
	if len(q.kinds) > 0 {
		k := slices.Clone(q.kinds)
		slices.Sort(k)
		v.Set("kind", strings.Join(k, ","))
	}
	return v
}

func (q activityQuery) link(path string) string {
	if e := q.values().Encode(); e != "" {
		return path + "?" + e
	}
	return path
}

func (q activityQuery) filter(sc store.Scope, since time.Time, limit int) store.ActivityFilter {
	return store.ActivityFilter{Scope: sc, Org: q.org, Host: q.host, Kinds: q.kinds, Since: since, Limit: limit}
}

// ── The page ───────────────────────────────────────────────────────────

type activityEntry struct {
	ID          int64
	Kind, Label string // the kind and its name
	Title       string
	Org         string
	Host        string // "" for a change
	HostURL     string
	ChangesURL  string // the host's changes page, for updates
	At          time.Time
	Data        activity.Data
	More        int    // package changes past the ones listed
	ChangeURL   string // the proposal in the change-management tool (http(s) only)
	StateWords  string
	UpFor       string
	ChangeHosts []activityHost
}

type activityHost struct{ Name, URL string }

type activityDay struct {
	Label   string
	Entries []activityEntry
}

type activityBody struct {
	Org      string
	Orgs     []store.Org
	ShowOrgs bool
	Host     string
	Kinds    []chip
	Days     []activityDay
	Count    int
	Full     bool // the page shows activityPageLimit events: older ones are cut
	Clear    string
	FeedBase string // <base>/feeds/activity.atom with this filter, no token
	// CreateAction is the token form's action, with this filter, so the
	// new feed address keeps it.
	CreateAction string

	// Feed tokens
	Tokens     []tokenRow
	MaxTokens  int
	TokensFull bool
	NewToken   string
	NewName    string
	NewFeedURL string // FeedBase with the new token
	Notice     string
	Error      string
}

var activityNotices = map[string]string{
	"revoked": "Feed token revoked. Feed readers using it stop getting updates on their next check.",
}

func (s *server) activityPage(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	s.renderActivity(w, r, v, http.StatusOK, activityBody{Notice: activityNotices[r.URL.Query().Get("ok")]})
}

func (s *server) renderActivity(w http.ResponseWriter, r *http.Request, v *auth.Viewer, status int, body activityBody) {
	ph := newPhases()
	org, orgs, err := s.orgFilter(r, v)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := parseActivityQuery(r.URL.Query())
	q.org = org // only an org the viewer can see
	body.Org, body.Orgs, body.ShowOrgs, body.Host = org, orgs, len(orgs) > 1, q.host
	evs, err := s.st.Activity(r.Context(), q.filter(v.Scope, s.now().Add(-activityPageDays*24*time.Hour), activityPageLimit))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	ph.done("events")
	body.Count, body.Full = len(evs), len(evs) >= activityPageLimit
	body.Days = activityDays(evs, s.now())
	all := activityQuery{org: q.org, host: q.host}
	body.Kinds = append(body.Kinds, chip{Label: "All", Href: all.link("/activity"), Current: len(q.kinds) == 0})
	for _, k := range activity.Kinds {
		one := activityQuery{org: q.org, host: q.host, kinds: []string{k}}
		body.Kinds = append(body.Kinds, chip{Label: activityKindLabels[k], Value: k, Href: one.link("/activity"),
			Current: len(q.kinds) == 1 && q.kinds[0] == k})
	}
	if q.org != "" || q.host != "" || len(q.kinds) > 0 {
		body.Clear = "/activity"
	}
	body.FeedBase, body.CreateAction = q.link(s.feedURL()), q.link("/activity/tokens")
	if body.NewToken != "" {
		sep := "?"
		if strings.Contains(body.FeedBase, "?") {
			sep = "&"
		}
		body.NewFeedURL = body.FeedBase + sep + "token=" + url.QueryEscape(body.NewToken)
	}
	tokens, err := s.st.ListMCPTokens(r.Context(), v.UserID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	body.Tokens = tokensFor(tokens, store.PurposeActivity)
	body.MaxTokens, body.TokensFull = maxActivityTokens, len(body.Tokens) >= maxActivityTokens
	ph.done("tokens")
	ph.set(w)
	s.render(w, r, status, "activity", v, "Activity", "activity", body)
}

func (s *server) feedURL() string {
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/feeds/activity.atom"
}

// activityDays groups events, newest first, by UTC day.
func activityDays(evs []store.ActivityEvent, now time.Time) []activityDay {
	var days []activityDay
	for _, e := range evs {
		label := dayLabel(e.At, now)
		if len(days) == 0 || days[len(days)-1].Label != label {
			days = append(days, activityDay{Label: label})
		}
		d := &days[len(days)-1]
		d.Entries = append(d.Entries, activityEntryOf(e))
	}
	return days
}

func dayLabel(t, now time.Time) string {
	t, now = t.UTC(), now.UTC()
	switch {
	case t.Format(time.DateOnly) == now.Format(time.DateOnly):
		return "Today"
	case t.Format(time.DateOnly) == now.AddDate(0, 0, -1).Format(time.DateOnly):
		return "Yesterday"
	}
	return t.Format("Monday, Jan 2, 2006")
}

func activityEntryOf(e store.ActivityEvent) activityEntry {
	en := activityEntry{ID: e.ID, Kind: e.Kind, Label: activityKindLabels[e.Kind], Title: e.Title(), Org: e.Org,
		Host: e.Host, At: e.At, Data: e.Data}
	if e.Host != "" {
		en.HostURL = hostURL(e.Org, e.Host)
		en.ChangesURL = en.HostURL + "/changes"
	}
	d := e.Data
	switch e.Kind {
	case activity.KindUpdates:
		en.More = max(0, d.Upgraded+d.Added+d.Removed+d.Downgraded-len(d.Packages))
	case activity.KindReboot:
		if d.UpFor > 0 {
			en.UpFor = activity.Duration(time.Duration(d.UpFor) * time.Second)
		}
	case activity.KindChange:
		en.StateWords = activity.ChangeStateWords(d.State)
		en.ChangeURL = webURL(d.URL)
		for _, h := range d.Hosts {
			en.ChangeHosts = append(en.ChangeHosts, activityHost{Name: h, URL: hostURL(e.Org, h)})
		}
	}
	return en
}

// webURL is u if it's an http(s) URL, else "".
func webURL(u string) string {
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return ""
	}
	return u
}

// ── Feed tokens ────────────────────────────────────────────────────────

// tokensFor is a user's active tokens with these purposes.
func tokensFor(ts []store.MCPToken, purposes ...string) []tokenRow {
	var out []tokenRow
	for _, t := range activeTokens(ts) {
		if slices.Contains(purposes, t.Purpose) {
			out = append(out, t)
		}
	}
	return out
}

// activityTokenCreate makes a feed token for the signed-in user and shows
// it once, in the feed URL to paste into a reader. Like the assistants
// page, the page is rendered from the POST, so the token is never in a
// redirect or a cache.
func (s *server) activityTokenCreate(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	ctx := r.Context()
	name := strings.TrimSpace(r.PostForm.Get("name"))
	fail := func(status int, msg string) {
		s.renderActivity(w, r, v, status, activityBody{Error: msg, NewName: name})
	}
	if name == "" {
		fail(http.StatusBadRequest, "Give the token a name, like the feed reader it's for.")
		return
	}
	tokens, err := s.st.ListMCPTokens(ctx, v.UserID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if len(tokensFor(tokens, store.PurposeActivity)) >= maxActivityTokens {
		fail(http.StatusConflict, fmt.Sprintf("You already have %d feed tokens, the most allowed. Revoke one you no longer use first.", maxActivityTokens))
		return
	}
	if !s.tokenLimit.allow(v.UserID, s.now()) {
		fail(http.StatusTooManyRequests, "That's a lot of new tokens at once. Try again in a few minutes.")
		return
	}
	token, _, err := s.st.CreateToken(ctx, fmt.Sprintf("user:%d", v.UserID), v.UserID, name, store.PurposeActivity)
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			fail(http.StatusBadRequest, ve.Error())
			return
		}
		s.fail(w, r, v, err)
		return
	}
	s.renderActivity(w, r, v, http.StatusOK, activityBody{NewToken: token, NewName: name})
}

// activityTokenRevoke revokes one of the signed-in user's feed tokens.
func (s *server) activityTokenRevoke(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if err == nil {
		var tokens []store.MCPToken
		if tokens, err = s.st.ListMCPTokens(r.Context(), v.UserID); err == nil {
			err = store.ErrNotFound
			for _, t := range tokensFor(tokens, store.PurposeActivity) {
				if t.ID == id {
					err = s.st.RevokeMCPToken(r.Context(), fmt.Sprintf("user:%d", v.UserID), v.UserID, id)
				}
			}
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || id == 0 {
			s.renderActivity(w, r, v, http.StatusNotFound, activityBody{Error: "That token doesn't exist or is already revoked."})
			return
		}
		s.fail(w, r, v, err)
		return
	}
	http.Redirect(w, r, "/activity?ok=revoked", http.StatusSeeOther)
}

// ── The Atom feed ──────────────────────────────────────────────────────

// feedFailLimit and feedFailEvery cap bad-token requests per address.
const (
	feedFailLimit = 30
	feedFailEvery = 10 * time.Minute
)

// failLimiter counts recent failures per key (in memory).
type failLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

// blocked reports whether key has failed too often lately.
func (l *failLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	var recent []time.Time
	for _, t := range l.seen[key] {
		if now.Sub(t) < feedFailEvery {
			recent = append(recent, t)
		}
	}
	if l.seen != nil {
		if len(recent) == 0 {
			delete(l.seen, key)
		} else {
			l.seen[key] = recent
		}
	}
	return len(recent) >= feedFailLimit
}

func (l *failLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	if len(l.seen) > 10000 { // a flood of addresses: start over rather than grow
		clear(l.seen)
	}
	l.seen[key] = append(l.seen[key], now)
}

// activityFeed serves the Atom feed to a feed token: from ?token= (feed
// readers) or an Authorization: Bearer header. No session, no CSRF (it's
// a GET that changes nothing but the token's last-used time), and never a
// redirect to sign in. The query, which holds the token, is never logged
// (logSlow logs the path only).
func (s *server) activityFeed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("Vary", "Authorization")
	ip, now := clientIP(r), s.now()
	if s.feedFails.blocked(ip, now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(feedFailEvery.Seconds())))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	token := r.URL.Query().Get("token")
	if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		token = b
	}
	unauthorized := func() {
		s.feedFails.fail(ip, now)
		w.Header().Set("WWW-Authenticate", `Bearer realm="heimdall"`)
		http.Error(w, "invalid or missing token", http.StatusUnauthorized)
	}
	if !secret.LooksLike(token, secret.ActivityPrefix) {
		unauthorized()
		return
	}
	// The lookup is by the token's hash and matches the purpose too: a
	// token is only ever what the database says it is.
	u, _, err := s.st.TokenUser(r.Context(), sha256.Sum256([]byte(token)), store.PurposeActivity, now)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("feed token lookup failed", "err", err)
		}
		unauthorized()
		return
	}
	sc, err := s.st.ScopeFor(r.Context(), u.ID)
	if err != nil {
		unauthorized()
		return
	}
	q := parseActivityQuery(r.URL.Query())
	evs, err := s.st.Activity(r.Context(), q.filter(sc, now.Add(-activityPageDays*24*time.Hour), activityFeedLimit))
	if err != nil {
		s.log.Error("activity feed failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	body, err := activityAtom(strings.TrimRight(s.cfg.BaseURL, "/"), q, evs, now)
	if err != nil {
		s.log.Error("activity feed failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:12]) + `"`
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

// Atom 1.0 (RFC 4287), only what the feed uses.
type atomFeed struct {
	XMLName   xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	ID        string      `xml:"id"`
	Title     string      `xml:"title"`
	Subtitle  string      `xml:"subtitle,omitempty"`
	Updated   string      `xml:"updated"`
	Author    atomPerson  `xml:"author"`
	Generator string      `xml:"generator"`
	Links     []atomLink  `xml:"link"`
	Entries   []atomEntry `xml:"entry"`
}

type atomPerson struct {
	Name string `xml:"name"`
}

type atomLink struct {
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
	Href string `xml:"href,attr"`
}

type atomEntry struct {
	ID        string       `xml:"id"`
	Title     string       `xml:"title"`
	Updated   string       `xml:"updated"`
	Published string       `xml:"published"`
	Links     []atomLink   `xml:"link"`
	Category  atomCategory `xml:"category"`
	Content   atomText     `xml:"content"`
}

type atomCategory struct {
	Term  string `xml:"term,attr"`
	Label string `xml:"label,attr,omitempty"`
}

type atomText struct {
	Type string `xml:"type,attr"`
	Body string `xml:",chardata"`
}

// activityAtom renders events as an Atom feed. Every text is escaped by
// the XML encoder (which also replaces characters XML can't hold), and the
// HTML content is built from escaped parts, so a host's package names
// can't inject markup.
func activityAtom(base string, q activityQuery, evs []store.ActivityEvent, now time.Time) ([]byte, error) {
	u, _ := url.Parse(base)
	authority := "heimdall"
	if u != nil && u.Hostname() != "" {
		authority = u.Hostname()
	}
	title := "Heimdall activity"
	var scope []string
	if q.org != "" {
		scope = append(scope, q.org)
	}
	if q.host != "" {
		scope = append(scope, q.host)
	}
	for _, k := range q.kinds {
		scope = append(scope, strings.ToLower(activityKindLabels[k]))
	}
	if len(scope) > 0 {
		title += " · " + strings.Join(scope, " · ")
	}
	updated := now
	if len(evs) > 0 {
		updated = evs[0].At
	}
	f := atomFeed{
		ID:        "tag:" + authority + ",2026:activity" + q.link(""), // one id per filter
		Title:     title,
		Subtitle:  "Packages upgraded, reboots, collector upgrades, finished proposals, hosts gone quiet and back.",
		Updated:   updated.UTC().Format(time.RFC3339),
		Author:    atomPerson{Name: "Heimdall"},
		Generator: "Heimdall",
		Links:     []atomLink{{Rel: "alternate", Type: "text/html", Href: base + q.link("/activity")}},
	}
	for _, e := range evs {
		link := base + "/activity"
		if e.Host != "" {
			link = base + hostURL(e.Org, e.Host)
			if e.Kind == activity.KindUpdates {
				link += "/changes"
			}
		}
		at := e.At.UTC().Format(time.RFC3339)
		f.Entries = append(f.Entries, atomEntry{
			ID:        fmt.Sprintf("tag:%s,2026:activity/%d", authority, e.ID),
			Title:     e.Title(),
			Updated:   at,
			Published: at,
			Links:     []atomLink{{Rel: "alternate", Type: "text/html", Href: link}},
			Category:  atomCategory{Term: e.Kind, Label: activityKindLabels[e.Kind]},
			Content:   atomText{Type: "html", Body: activityHTML(base, e)},
		})
	}
	b, err := xml.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

// activityHTML is an entry's content, as HTML built from escaped parts.
func activityHTML(base string, e store.ActivityEvent) string {
	esc := html.EscapeString
	var b strings.Builder
	d := e.Data
	host := ""
	if e.Host != "" {
		host = `<a href="` + esc(base+hostURL(e.Org, e.Host)) + `">` + esc(e.Host) + `</a> (` + esc(e.Org) + `)`
	}
	when := func(t *time.Time) string {
		if t == nil {
			return "unknown"
		}
		return esc(t.UTC().Format("Jan 2, 2006 15:04 UTC"))
	}
	switch e.Kind {
	case activity.KindUpdates:
		fmt.Fprintf(&b, "<p>%s on %s.</p>", esc(activity.Event{Kind: e.Kind, Data: d}.Summary()), host)
		if len(d.Packages) > 0 {
			b.WriteString("<ul>")
			for _, p := range d.Packages {
				b.WriteString("<li><code>" + esc(p.Name) + "</code> ")
				switch {
				case p.From == "":
					b.WriteString("added, " + esc(p.To))
				case p.To == "":
					b.WriteString("removed, was " + esc(p.From))
				default:
					b.WriteString(esc(p.From) + " → " + esc(p.To))
				}
				if p.Security {
					b.WriteString(" <strong>security</strong>")
				}
				if p.Down {
					b.WriteString(" <strong>downgrade</strong>")
				}
				b.WriteString("</li>")
			}
			b.WriteString("</ul>")
		}
		if more := d.Upgraded + d.Added + d.Removed + d.Downgraded - len(d.Packages); more > 0 {
			fmt.Fprintf(&b, "<p>… and %d more.</p>", more)
		}
		fmt.Fprintf(&b, `<p><a href="%s">What changed on %s</a></p>`, esc(base+hostURL(e.Org, e.Host)+"/changes"), esc(e.Host))
	case activity.KindReboot:
		fmt.Fprintf(&b, "<p>%s booted at %s", host, when(d.BootedAt))
		if d.UpFor > 0 {
			fmt.Fprintf(&b, ", after %s up", esc(activity.Duration(time.Duration(d.UpFor)*time.Second)))
		}
		b.WriteString(".</p>")
		if d.KernelTo != "" {
			fmt.Fprintf(&b, "<p>Kernel <code>%s</code> → <code>%s</code>.</p>", esc(d.KernelFrom), esc(d.KernelTo))
		}
		if d.RebootCleared {
			b.WriteString("<p>The pending reboot is no longer required.</p>")
		}
	case activity.KindCollector:
		fmt.Fprintf(&b, "<p>%s's collector went from %s to %s.</p>", host, esc(d.From), esc(d.To))
	case activity.KindChange:
		var names []string
		for _, h := range d.Hosts {
			names = append(names, `<a href="`+esc(base+hostURL(e.Org, h))+`">`+esc(h)+`</a>`)
		}
		what := d.Action
		if what == "" {
			what = "A change"
		}
		fmt.Fprintf(&b, "<p><code>%s</code> %s on %s (%s).</p>", esc(what), esc(activity.ChangeStateWords(d.State)),
			strings.Join(names, ", "), esc(e.Org))
		if d.Detail != "" {
			b.WriteString("<p>" + esc(d.Detail) + "</p>")
		}
		if u := webURL(d.URL); u != "" {
			b.WriteString(`<p><a href="` + esc(u) + `">Open the proposal</a></p>`)
		}
	case activity.KindOffline:
		fmt.Fprintf(&b, "<p>%s hasn't reported since %s.</p>", host, when(d.LastSeen))
	case activity.KindBack:
		fmt.Fprintf(&b, "<p>%s is reporting again. It went quiet after %s.</p>", host, when(d.LastSeen))
	}
	return b.String()
}
