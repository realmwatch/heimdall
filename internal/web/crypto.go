// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
)

// cryptoAlgRow is one algorithm on /crypto, in one of the inventory's
// groups: what it is, how it's used and on how many hosts.
type cryptoAlgRow struct {
	cryptoinv.Algorithm
	Areas []string // how it's used, for people
	Hosts int
	Notes []string // "leftover file on 8", "refused on 9", "from defaults on 11"
	URL   string   // its search
	News  *cryptoNews

	leftover, refused, inferred int
}

// cryptoGroup is a part of the inventory: where on a host the
// algorithms are used.
type cryptoGroup struct {
	Title string
	Rows  []cryptoAlgRow
}

// cryptoGroups are the inventory's groups by area, in page order.
var cryptoGroups = []struct {
	title string
	areas []string
}{
	{"SSH keys", []string{cryptoinv.AreaHostKey, cryptoinv.AreaLogin}},
	{"SSH algorithms sshd offers", []string{cryptoinv.AreaKex, cryptoinv.AreaCipher, cryptoinv.AreaMAC, cryptoinv.AreaHostKeyAlg, cryptoinv.AreaPubKeyAlg}},
	{"TLS certificates", []string{cryptoinv.AreaTLSKey, cryptoinv.AreaTLSSig}},
	{"TLS as negotiated", []string{cryptoinv.AreaTLSProtocol, cryptoinv.AreaTLSGroup, cryptoinv.AreaTLSCipher}},
	{"nginx's TLS settings", []string{cryptoinv.AreaNginxProto, cryptoinv.AreaNginxCurve, cryptoinv.AreaNginxCiphers}},
	{"VPNs", []string{cryptoinv.AreaVPN}},
	{"Signing keys (apt, apps)", []string{cryptoinv.AreaAptKey, cryptoinv.AreaAppKey}},
}

// cryptoNews is a live threat-news incident that names an algorithm or
// its family.
type cryptoNews struct {
	Title string
	URL   string // the incident on /news
}

// cryptoHit is a host using the searched algorithm or family, and where.
type cryptoHit struct {
	Org, Name, URL string
	Uses           []string
}

// cryptoIssueHost is one host an issue is on.
type cryptoIssueHost struct {
	Org, Name, URL string
	Verdict        cryptoinv.Verdict
	Detail         string
	Warning        string // what to check before proposing the fix
	FixURL         string // proposes the fix on this host
	// NeedsCollector is the collector version that would settle an
	// untested or unknown verdict ("" when the host's has it).
	NeedsCollector string
	NeedsURL       string // the host's collector notes
}

// cryptoTally is how many hosts an issue has a verdict on.
type cryptoTally struct {
	Verdict cryptoinv.Verdict
	N       int
}

// cryptoIssueCard is one issue across the fleet.
type cryptoIssueCard struct {
	cryptoinv.IssueDef
	Verdict cryptoinv.Verdict // the worst host's
	Tally   []cryptoTally
	Hosts   []cryptoIssueHost
	Fix     string // the hosts' own fix lines, or the issue's
	Note    string // what Cloudflare changes about it
	// FixLabel and FixTitle are the change action's button text and what
	// it does; FixLinks propose it for every host that has one, by org
	// (only for an action bulk_actions lists).
	FixLabel, FixTitle string
	FixLinks           []orgLink
	FixHosts           int // hosts with a FixURL
	action             string
	byOrg              map[string][]string
	orgParams          map[string]url.Values // the action's params in each org (its policy)
	names              []string
	fix                []string
}

// cryptoPQ is one part of post-quantum readiness.
type cryptoPQ struct {
	Label string
	State string // ok, warn, unknown, info
	Text  string
	URL   string
}

// cryptoReadiness is how many hosts are in one post-quantum state.
type cryptoReadiness struct {
	State, Label string
	N            int
	URL          string // those hosts
}

// cryptoPolicyRow is an org's post-quantum policy on /crypto.
type cryptoPolicyRow struct {
	Slug, Name, Policy string
	CanEdit            bool // the viewer administers the org
}

type cryptoBody struct {
	Org      string
	Orgs     []store.Org
	ShowOrgs bool

	Families []cryptoinv.Family
	Statuses []cryptoinv.Status
	Family   string // filter and search
	Status   string // filter
	Alg      string // search: an exact algorithm
	NoPQ     string // search: "ssh" or "tls", hosts without post-quantum key exchange
	PQState  string // search: hosts in this post-quantum readiness state (cryptoinv.PQ*)

	// Readiness counts hosts by post-quantum readiness, worst first;
	// Policies are the orgs' post-quantum policies (an admin may change
	// them); CBOMURL downloads the inventory as a CycloneDX CBOM.
	Readiness []cryptoReadiness
	Policies  []cryptoPolicyRow
	CBOMURL   string

	Issues []cryptoIssueCard
	PQ     []cryptoPQ
	Groups []cryptoGroup
	Algs   int  // algorithms in Groups
	Open   bool // the inventory starts open: it's filtered
	Hits   []cryptoHit

	Hosts    int // in scope
	Reported int // with an inventory (collector 0.5.52 on)
	Inferred int // hosts whose SSH lists come from OpenSSH's defaults
	// CollectorGap: hosts whose collector is too old for some of this
	// page (collectorgap.go); nil when none.
	CollectorGap *collectorGap

	// Edge: the Cloudflare zones in scope (cryptoedge.go); Traffic: what
	// the hosts' TLS logs counted.
	Edge    []cryptoEdgeZone
	Traffic cryptoinv.TrafficTotals
}

// cryptoQuery is /crypto's URL for the given filters.
func cryptoQuery(org string, kv ...string) string {
	q := url.Values{}
	if org != "" {
		q.Set("org", org)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	if len(q) == 0 {
		return "/crypto"
	}
	return "/crypto?" + q.Encode()
}

func (s *server) cryptoPage(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	timing := newPhases()
	org, orgs, err := s.orgFilter(r, v)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	rep, err := report.Build(r.Context(), s.st, report.Filter{Org: org, Scope: v.Scope, CountsOnly: true}, s.now())
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	timing.done("report")
	q := r.URL.Query()
	body := cryptoBody{Org: org, Orgs: orgs, ShowOrgs: len(orgs) > 1, Families: cryptoinv.Families, Statuses: cryptoinv.Statuses,
		Alg: strings.TrimSpace(q.Get("alg")), Hosts: len(rep.Hosts)}
	if len(body.Alg) > 100 {
		body.Alg = ""
	}
	if f := q.Get("family"); slices.Contains(cryptoinv.Families, cryptoinv.Family(f)) {
		body.Family = f
	}
	if p := q.Get("nopq"); p == "ssh" || p == "tls" {
		body.NoPQ, body.Alg, body.Family = p, "", ""
	}
	if p := q.Get("pq"); slices.Contains(cryptoinv.PQStates, p) {
		body.PQState, body.NoPQ, body.Alg, body.Family = p, "", "", ""
	}
	body.CBOMURL = "/crypto/cbom.json"
	if org != "" {
		body.CBOMURL += "?org=" + url.QueryEscape(org)
	}
	if st := q.Get("status"); slices.Contains(cryptoinv.Statuses, cryptoinv.Status(st)) {
		body.Status = st
	}

	var live []store.NewsEntry
	if s.cfg.News {
		entries, err := s.st.News(r.Context(), v.Scope)
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		for _, e := range entries {
			if e.Status == "live" {
				live = append(live, e)
			}
		}
	}

	proxied, err := s.proxiedNames(r)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	timing.done("news-dns")

	orgIDs := map[string]int64{}
	for _, o := range orgs {
		orgIDs[o.Slug] = o.ID
	}
	canPropose := func(org string) bool {
		id, ok := orgIDs[org]
		return ok && v.Scope.CanOperate(id) && s.cfg.ChangeLink.ActionURL != ""
	}

	body.CollectorGap = newCollectorGap(s.cfg.ChangeLink, rep.Hosts, orgIDs, cryptoFeature, v.Scope.CanOperate)

	policies, err := s.st.CryptoPolicies(r.Context())
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	for _, o := range orgs {
		if org != "" && o.Slug != org {
			continue
		}
		body.Policies = append(body.Policies, cryptoPolicyRow{Slug: o.Slug, Name: o.Name,
			Policy: cmp.Or(policies[o.ID], store.CryptoPolicyPractical), CanEdit: v.Scope.CanAdmin(o.ID)})
	}

	rows := map[string]*cryptoAlgRow{}
	cards := map[string]*cryptoIssueCard{}
	ready := map[string]int{}
	var sshPQ, sshNo, sshUnknown, tlsHosts, tlsNo, vpnHosts, vpnNo, signing int
	for _, h := range rep.Hosts {
		inv := h.Crypto
		if inv == nil {
			continue
		}
		body.Reported++
		ready[inv.PQReadiness]++
		if len(inv.VPNs) > 0 {
			vpnHosts++
			if slices.ContainsFunc(inv.VPNs, func(x cryptoinv.VPN) bool { return x.PQ != "yes" }) {
				vpnNo++
			}
		}
		signing += len(inv.Signing)
		body.Traffic.Add(inv.Traffic)
		hostLink := hostURL(h.Org, h.Name) + "#crypto"
		switch inv.SSHState() {
		case "pq":
			sshPQ++
		case "no-pq":
			sshNo++
		default:
			sshUnknown++
		}
		if inv.SSHInferred {
			body.Inferred++
		}
		if inv.TLSChecked > 0 {
			tlsHosts++
			if inv.TLSPQ == 0 {
				tlsNo++
			}
		}
		for _, is := range inv.Issues {
			c := cards[is.Key]
			if c == nil {
				c = &cryptoIssueCard{IssueDef: is.Def(), Verdict: is.Verdict}
				cards[is.Key] = c
			}
			if is.Verdict.Rank() < c.Verdict.Rank() {
				c.Verdict = is.Verdict
			}
			ih := cryptoIssueHost{Name: h.Name, URL: hostLink, Verdict: is.Verdict, Detail: is.Detail, Warning: is.Warning, NeedsCollector: is.NeedsCollector,
				NeedsURL: hostURL(h.Org, h.Name) + "#collector-gap"}
			if body.ShowOrgs {
				ih.Org = h.Org
			}
			if canPropose(h.Org) {
				ih.FixURL = s.cfg.ChangeLink.cryptoFixLink(h.Org, h.Name, is)
			}
			if ih.FixURL != "" {
				c.FixHosts++
				if c.action == "" {
					c.action = is.Action
					c.byOrg, c.orgParams = map[string][]string{}, map[string]url.Values{}
				}
				if is.Action == c.action && !slices.Contains(c.byOrg[h.Org], h.Name) {
					c.byOrg[h.Org] = append(c.byOrg[h.Org], h.Name)
					if _, ok := c.orgParams[h.Org]; !ok {
						c.orgParams[h.Org] = issueParams(is)
					}
				}
			}
			c.Hosts = append(c.Hosts, ih)
			for _, n := range is.Names {
				if !slices.Contains(c.names, n) {
					c.names = append(c.names, n)
				}
			}
			for _, f := range is.Fix {
				if !slices.Contains(c.fix, f) {
					c.fix = append(c.fix, f)
				}
			}
		}

		seen := map[string]bool{}
		var hit *cryptoHit
		for _, it := range inv.Items {
			g := cryptoGroupOf(it.Area)
			key := strconv.Itoa(g) + " " + strings.ToLower(it.Name)
			row := rows[key]
			if row == nil {
				row = &cryptoAlgRow{Algorithm: it.Algorithm, URL: cryptoQuery(org, "alg", it.Name)}
				rows[key] = row
			}
			if !slices.Contains(row.Areas, it.Label()) {
				row.Areas = append(row.Areas, it.Label())
			}
			if !seen[key] {
				seen[key] = true
				row.Hosts++
				switch {
				case it.Leftover:
					row.leftover++
				case it.Refused:
					row.refused++
				case it.Inferred:
					row.inferred++
				}
			}
			if (body.Alg != "" && strings.EqualFold(it.Name, body.Alg)) || (body.Alg == "" && body.Family != "" && string(it.Family) == body.Family) {
				if hit == nil {
					hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostLink}
				}
				use := it.Label()
				if it.Where != "sshd" && it.Where != "nginx config" {
					use += " · " + it.Where
				}
				switch {
				case it.Leftover:
					use += " (leftover file, not loaded)"
				case it.Refused:
					use += " (refused)"
				case it.Inferred:
					use += " (OpenSSH default)"
				}
				if body.Alg == "" {
					use = it.Name + " (" + use + ")"
				}
				if !slices.Contains(hit.Uses, use) {
					hit.Uses = append(hit.Uses, use)
				}
			}
		}
		switch {
		case body.PQState != "" && inv.PQReadiness == body.PQState:
			hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostLink}
			if inv.OSRelease != "" {
				use := inv.OSRelease
				if len(inv.UpgradePath) > 0 {
					use += " → " + strings.Join(inv.UpgradePath, " → ")
				}
				hit.Uses = append(hit.Uses, use)
			}
			for _, is := range inv.Issues {
				switch is.Kind {
				case cryptoinv.KindPQOSTooOld, cryptoinv.KindTLSNoPQ, cryptoinv.KindSSHNoPQ, cryptoinv.KindCNSA2Gap:
					hit.Uses = append(hit.Uses, is.Detail)
				}
			}
		case body.NoPQ == "ssh" && inv.SSHState() == "no-pq":
			hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostLink}
			for _, it := range inv.Items {
				if it.Area == cryptoinv.AreaKex && len(hit.Uses) < 3 {
					hit.Uses = append(hit.Uses, it.Name)
				}
			}
		case body.NoPQ == "tls" && inv.TLSChecked > 0 && inv.TLSPQ == 0:
			hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostLink}
			for _, row := range inv.TLS {
				use := row.Name
				if row.Group != nil {
					use += " (" + row.Group.Name + ")"
				}
				hit.Uses = append(hit.Uses, use)
			}
		}
		if hit != nil {
			body.Hits = append(body.Hits, *hit)
		}
	}

	timing.done("hosts")

	// Issues, worst first, then by how many hosts.
	for _, c := range cards {
		c.Tally = nil
		for _, vd := range cryptoinv.Verdicts {
			n := 0
			for _, h := range c.Hosts {
				if h.Verdict == vd {
					n++
				}
			}
			if n > 0 {
				c.Tally = append(c.Tally, cryptoTally{vd, n})
			}
		}
		slices.SortFunc(c.Hosts, func(a, b cryptoIssueHost) int {
			if d := a.Verdict.Rank() - b.Verdict.Rank(); d != 0 {
				return d
			}
			return strings.Compare(a.Org+"/"+a.Name, b.Org+"/"+b.Name)
		})
		c.Fix = c.IssueDef.Fix
		if len(c.fix) > 0 {
			c.Fix = strings.Join(c.fix, "\n")
		}
		c.Note = cloudflareNote(c.Key, c.names, proxied)
		if f, ok := cryptoFixes[c.action]; ok {
			c.FixLabel, c.FixTitle = f.Label, f.Title
			c.FixLinks = s.cfg.ChangeLink.cryptoFixBulkLinks(c.action, c.byOrg, c.orgParams)
		}
		body.Issues = append(body.Issues, *c)
	}
	slices.SortFunc(body.Issues, func(a, b cryptoIssueCard) int {
		if d := a.Verdict.Rank() - b.Verdict.Rank(); d != 0 {
			return d
		}
		if d := len(b.Hosts) - len(a.Hosts); d != 0 {
			return d
		}
		return strings.Compare(a.Key, b.Key)
	})

	// Post-quantum readiness, once.
	if body.Reported > 0 {
		ssh := cryptoPQ{Label: "SSH key exchange", URL: cryptoQuery(org, "nopq", "ssh")}
		switch {
		case sshNo > 0:
			ssh.State = "warn"
		case sshPQ == 0:
			ssh.State = "unknown"
		case sshUnknown > 0:
			ssh.State = "unknown"
		default:
			ssh.State = "ok"
		}
		ssh.Text = fmt.Sprintf("%d of %d hosts offer a post-quantum hybrid", sshPQ, body.Reported)
		if sshNo > 0 {
			ssh.Text += fmt.Sprintf("; %d don't", sshNo)
		}
		if sshUnknown > 0 {
			ssh.Text += fmt.Sprintf("; %d unknown", sshUnknown)
		}
		switch {
		case body.Inferred == 0:
		case body.Inferred == sshPQ+sshNo:
			ssh.Text += " (from OpenSSH's defaults for its version)"
		default:
			ssh.Text += fmt.Sprintf(" (%d from OpenSSH's defaults for its version)", body.Inferred)
		}
		tls := cryptoPQ{Label: "TLS key exchange", URL: cryptoQuery(org, "nopq", "tls"), State: "ok"}
		switch {
		case tlsHosts == 0:
			tls.State, tls.Text = "unknown", "No TLS handshakes reported"
		default:
			if tlsNo > 0 {
				tls.State = "warn"
			}
			tls.Text = fmt.Sprintf("%d of %d hosts negotiate one (X25519MLKEM768 needs OpenSSL 3.5 or later)", tlsHosts-tlsNo, tlsHosts)
			if c := cards[cryptoinv.IssueTLSNoPQ]; c != nil && c.Note != "" {
				tls.Text += ". " + c.Note
			}
		}
		body.PQ = []cryptoPQ{ssh, tls}
		if vpnHosts > 0 {
			vpn := cryptoPQ{Label: "VPN key exchange", State: "ok", URL: "#issue-" + cryptoinv.IssueVPNNoPQ,
				Text: fmt.Sprintf("%d of %d hosts with a VPN have post-quantum key exchange", vpnHosts-vpnNo, vpnHosts)}
			if vpnNo > 0 {
				vpn.State, vpn.Text = "warn", vpn.Text+fmt.Sprintf("; %d don't, or can't be told (WireGuard's preshared keys are root's)", vpnNo)
			}
			body.PQ = append(body.PQ, vpn)
		}
		sig := "RSA, ECDSA and Ed25519, like everyone's: quantum-vulnerable, but browsers, OpenSSH, apt and app frameworks have no post-quantum signatures yet. Nothing to do now."
		if signing > 0 {
			sig = "Certificates, host keys and " + plural(signing, "apt or app signing key", "apt or app signing keys") + ": " + sig
		}
		body.PQ = append(body.PQ, cryptoPQ{Label: "Certificates and signing keys", State: "info", Text: sig})
		for _, st := range cryptoinv.PQStates {
			if ready[st] > 0 {
				body.Readiness = append(body.Readiness, cryptoReadiness{State: st, Label: cryptoinv.PQLabels[st], N: ready[st], URL: cryptoQuery(org, "pq", st)})
			}
		}
	}
	timing.done("issues")
	if body.Edge, err = s.cryptoEdge(r.Context(), v, orgIDs[org]); err != nil {
		s.fail(w, r, v, err)
		return
	}
	timing.done("edge")
	if p, ok := cryptoTrafficPQ(body.Traffic); ok {
		body.PQ = append(body.PQ, p)
	}
	if p, ok := cryptoEdgePQ(body.Edge); ok {
		body.PQ = append(body.PQ, p)
	}

	// The inventory, by where each algorithm is used.
	body.Groups = make([]cryptoGroup, len(cryptoGroups))
	for i, g := range cryptoGroups {
		body.Groups[i].Title = g.title
	}
	texts := make([]cryptoinv.PreparedText, len(live)) // once per incident, not per algorithm
	for i, e := range live {
		texts[i] = cryptoinv.NewsText(e.Title + " " + e.Summary + " " + e.Product + " " + strings.Join(e.Tags, " "))
	}
	for key, row := range rows {
		if body.Family != "" && string(row.Family) != body.Family || body.Status != "" && string(row.Status) != body.Status {
			continue
		}
		for i, e := range live {
			if row.MentionedIn(texts[i]) {
				row.News = &cryptoNews{Title: e.Title, URL: "/news?q=" + url.QueryEscape(e.Title)}
				break
			}
		}
		for _, n := range []struct {
			n    int
			what string
		}{{row.leftover, "leftover file, not loaded"}, {row.refused, "listed, OpenSSL refuses it"}, {row.inferred, "OpenSSH default"}} {
			switch {
			case n.n == 0:
			case n.n == row.Hosts:
				row.Notes = append(row.Notes, n.what)
			default:
				row.Notes = append(row.Notes, fmt.Sprintf("%s on %d", n.what, n.n))
			}
		}
		g, _ := strconv.Atoi(strings.SplitN(key, " ", 2)[0])
		body.Groups[g].Rows = append(body.Groups[g].Rows, *row)
		body.Algs++
	}
	rank := map[cryptoinv.Status]int{cryptoinv.StatusWeak: 0, cryptoinv.StatusLegacy: 1, cryptoinv.StatusOK: 2}
	for _, g := range body.Groups {
		slices.SortFunc(g.Rows, func(a, b cryptoAlgRow) int {
			switch {
			case rank[a.Status] != rank[b.Status]:
				return rank[a.Status] - rank[b.Status]
			case a.Hosts != b.Hosts:
				return b.Hosts - a.Hosts
			}
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
	}
	body.Open = body.Family != "" || body.Status != ""
	slices.SortFunc(body.Hits, func(a, b cryptoHit) int {
		if c := strings.Compare(a.Org, b.Org); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	timing.done("inventory")
	timing.set(w)
	s.render(w, r, http.StatusOK, "crypto", v, "Crypto", "crypto", body)
}

// cryptoGroupOf is the index in cryptoGroups of an area's group.
func cryptoGroupOf(area string) int {
	for i, g := range cryptoGroups {
		if slices.Contains(g.areas, area) {
			return i
		}
	}
	return len(cryptoGroups) - 1
}

// proxiedNames are the DNS names Cloudflare proxies (orange cloud), from
// the Cloudflare sync; empty without it.
func (s *server) proxiedNames(r *http.Request) (map[string]bool, error) {
	recs, err := s.st.CloudflareRecords(r.Context())
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, rec := range recs {
		if rec.Proxied {
			out[strings.ToLower(rec.Name)] = true
		}
	}
	return out, nil
}

// cloudflareNote is what Cloudflare's proxy changes about an issue on
// these site names, or "".
func cloudflareNote(key string, names []string, proxied map[string]bool) string {
	n := 0
	for _, name := range names {
		if proxied[name] {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	of := fmt.Sprintf("%d of these %d site names are", n, len(names))
	switch {
	case n == len(names) && n == 1:
		of = "This site name is"
	case n == len(names):
		of = "Every one of these site names is"
	case n == 1:
		of = fmt.Sprintf("1 of these %d site names is", len(names))
	}
	switch key {
	case cryptoinv.IssueTLSNoPQ:
		return of + " proxied by Cloudflare, whose edge already gives visitors post-quantum TLS: what's left is the hop from Cloudflare to the server"
	case cryptoinv.IssueRSA2048:
		return of + " proxied by Cloudflare: visitors see Cloudflare's certificate, and this one only secures the hop from Cloudflare to the server"
	case cryptoinv.IssueTLSWeak:
		return of + " proxied by Cloudflare: visitors connect to Cloudflare, and this is the hop from Cloudflare to the server"
	}
	return ""
}
