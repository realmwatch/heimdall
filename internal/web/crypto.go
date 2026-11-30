// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
)

// cryptoAlgRow is one algorithm on /crypto: what it is, where it's used
// and on how many hosts.
type cryptoAlgRow struct {
	cryptoinv.Algorithm
	Areas []string // where it's used, for people
	Hosts int
	URL   string // its search
	News  *cryptoNews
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

	Rows []cryptoAlgRow
	Hits []cryptoHit // hosts for Alg or Family

	Hosts    int // in scope
	Reported int // with an inventory (collector 0.5.52 on)
	NoSSHPQ  int // reported sshd lists, no post-quantum key exchange
	TLSHosts int // handshook with at least one name
	NoTLSPQ  int // of those, none negotiated a post-quantum group
	RSA2048  int // hosts with an RSA-2048 host key or certificate
	Weak     int // hosts with weak items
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

	rows := map[string]*cryptoAlgRow{}
	for _, h := range rep.Hosts {
		inv := h.Crypto
		if inv == nil {
			continue
		}
		body.Reported++
		if inv.SSHKnown && inv.SSHPQ == "" {
			body.NoSSHPQ++
		}
		if inv.TLSChecked > 0 {
			body.TLSHosts++
			if inv.TLSPQ == 0 {
				body.NoTLSPQ++
			}
		}
		if len(inv.Weak) > 0 {
			body.Weak++
		}
		seen := map[string]bool{}
		rsa := false
		var hit *cryptoHit
		for _, it := range inv.Items {
			if it.Name == "RSA-2048" && (it.Area == cryptoinv.AreaHostKey || it.Area == cryptoinv.AreaTLSKey) {
				rsa = true
			}
			key := strings.ToLower(it.Name)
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
			}
			if (body.Alg != "" && strings.EqualFold(it.Name, body.Alg)) || (body.Alg == "" && body.Family != "" && string(it.Family) == body.Family) {
				if hit == nil {
					hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostURL(h.Org, h.Name) + "#crypto"}
				}
				use := it.Label()
				if it.Where != "sshd" && it.Where != "nginx config" {
					use += " · " + it.Where
				}
				if body.Alg == "" {
					use = it.Name + " (" + use + ")"
				}
				if !slices.Contains(hit.Uses, use) {
					hit.Uses = append(hit.Uses, use)
				}
			}
		}
		if rsa {
			body.RSA2048++
		}
		switch {
		case body.NoPQ == "ssh" && inv.SSHKnown && inv.SSHPQ == "":
			hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostURL(h.Org, h.Name) + "#crypto"}
			for _, it := range inv.Items {
				if it.Area == cryptoinv.AreaKex && len(hit.Uses) < 3 {
					hit.Uses = append(hit.Uses, it.Name)
				}
			}
		case body.NoPQ == "tls" && inv.TLSChecked > 0 && inv.TLSPQ == 0:
			hit = &cryptoHit{Org: h.Org, Name: h.Name, URL: hostURL(h.Org, h.Name) + "#crypto"}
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
	for _, row := range rows {
		if body.Family != "" && string(row.Family) != body.Family || body.Status != "" && string(row.Status) != body.Status {
			continue
		}
		for _, e := range live {
			text := e.Title + " " + e.Summary + " " + e.Product + " " + strings.Join(e.Tags, " ")
			if row.Mentions(text) {
				row.News = &cryptoNews{Title: e.Title, URL: "/news?q=" + url.QueryEscape(e.Title)}
				break
			}
		}
		body.Rows = append(body.Rows, *row)
	}
	rank := map[cryptoinv.Status]int{cryptoinv.StatusWeak: 0, cryptoinv.StatusLegacy: 1, cryptoinv.StatusOK: 2}
	fam := map[cryptoinv.Family]int{}
	for i, f := range cryptoinv.Families {
		fam[f] = i
	}
	slices.SortFunc(body.Rows, func(a, b cryptoAlgRow) int {
		switch {
		case rank[a.Status] != rank[b.Status]:
			return rank[a.Status] - rank[b.Status]
		case a.Family != b.Family:
			return fam[a.Family] - fam[b.Family]
		case a.Hosts != b.Hosts:
			return b.Hosts - a.Hosts
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	slices.SortFunc(body.Hits, func(a, b cryptoHit) int {
		if c := strings.Compare(a.Org, b.Org); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	s.render(w, r, http.StatusOK, "crypto", v, "Crypto", "crypto", body)
}
