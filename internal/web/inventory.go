// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/version"
)

// /inventory: every host's OS, kernel, runtimes and collector, one row
// each, with each version's release tooltip (relver.go). It's built from
// what the hub already has, so it needs no newer collector.

// inventoryCols are the runtime columns, in order: endoflife.date
// products (report.Runtime.Name) and their headings. A column shows only
// when some host has it.
var inventoryCols = []struct{ Name, Label string }{
	{"php", "PHP"},
	{"nodejs", "Node.js"},
	{"python", "Python"},
	{"nginx", "nginx"},
	{"apache-http-server", "Apache"},
}

type inventoryRow struct {
	Org, Env, Name, URL string
	OS                  relVerView
	OSLife              *report.Lifecycle
	osSort              string
	Kernel              string
	Cells               [][]relVerView // per shown column
	Collector           string
	CollectorBehind     bool
	New, Behind         int // versions marked new or behind
	vers                map[string][]string
}

type inventoryCol struct {
	Name, Label, Href string
	Current           bool // the sort
	Chips             []chip
}

type inventoryBody struct {
	Org                                         string
	Orgs                                        []store.Org
	ShowOrgs                                    bool
	Total                                       int
	Rows                                        []inventoryRow
	Cols                                        []inventoryCol
	OSChips                                     []chip
	Onlys                                       []chip
	Sort                                        string
	Filtered                                    bool
	Clear                                       string
	HostSort, OSSort, KernelSort, CollectorSort string
}

// inventoryQuery is the page's filter state; link builds its URLs.
type inventoryQuery struct {
	org, sort, only, os string
	ver                 map[string]string // column → branch ("php" → "8.3")
}

func (q inventoryQuery) link() string {
	v := url.Values{}
	for k, s := range map[string]string{"org": q.org, "sort": q.sort, "only": q.only, "os": q.os} {
		if s != "" {
			v.Set(k, s)
		}
	}
	for k, s := range q.ver {
		if s != "" {
			v.Set(k, s)
		}
	}
	if len(v) == 0 {
		return "/inventory"
	}
	return "/inventory?" + v.Encode()
}

func (q inventoryQuery) with(f func(*inventoryQuery)) inventoryQuery {
	c := q
	c.ver = make(map[string]string, len(q.ver))
	for k, v := range q.ver {
		c.ver[k] = v
	}
	f(&c)
	return c
}

// inBranch: v is branch or one of its releases ("8.3" holds 8.3.14, not
// 8.30.1).
func inBranch(v, branch string) bool { return v == branch || strings.HasPrefix(v, branch+".") }

func (s *server) inventoryPage(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	ph := newPhases()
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
	ph.done("report")
	hosts, err := s.visibleHosts(r, v, org)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	env := map[string]string{}
	for _, h := range hosts {
		env[h.OrgSlug+"/"+h.Name] = h.EnvSlug
	}

	qv := r.URL.Query()
	q := inventoryQuery{org: org, os: qv.Get("os"), ver: map[string]string{}}
	for _, c := range inventoryCols {
		if b := qv.Get(c.Name); b != "" {
			q.ver[c.Name] = b
		}
	}
	if o := qv.Get("only"); o == "new" || o == "behind" {
		q.only = o
	}
	sorts := []string{"os", "kernel", "collector"}
	for _, c := range inventoryCols {
		sorts = append(sorts, c.Name)
	}
	if slices.Contains(sorts, qv.Get("sort")) {
		q.sort = qv.Get("sort")
	}

	// Columns some host has, and each one's branches for its chips.
	has := map[string]map[string]int{}
	osCount := map[string]int{}
	var all []inventoryRow
	for _, h := range rep.Hosts {
		row := inventoryRow{Org: h.Org, Env: env[h.Org+"/"+h.Name], Name: h.Name, URL: hostURL(h.Org, h.Name),
			Kernel: h.Kernel, OSLife: h.OSLife, osSort: h.OS, vers: map[string][]string{}}
		row.OS = relVer(h.OS, h.OSRelease, h.OSLife, "", "", "")
		if h.Collector != nil {
			row.Collector, row.CollectorBehind = h.Collector.Version, h.Collector.Behind
		}
		osCount[h.OS]++
		for _, rt := range h.Runtimes {
			if rt.Version == "" || rt.Version == "unknown" {
				continue
			}
			row.vers[rt.Name] = append(row.vers[rt.Name], rt.Version)
			if has[rt.Name] == nil {
				has[rt.Name] = map[string]int{}
			}
			if rt.Release != nil {
				has[rt.Name][rt.Release.Branch]++
			}
			switch rt.Release.Marker() {
			case "new":
				row.New++
			case "behind":
				row.Behind++
			}
		}
		all = append(all, row)
	}
	ph.done("rows")

	body := inventoryBody{Org: org, Orgs: orgs, ShowOrgs: len(orgs) > 1, Total: len(all), Sort: q.sort}
	var shown []string
	for _, c := range inventoryCols {
		if has[c.Name] == nil {
			continue
		}
		shown = append(shown, c.Name)
		col := inventoryCol{Name: c.Name, Label: c.Label, Href: q.with(func(x *inventoryQuery) { x.sort = c.Name }).link(), Current: q.sort == c.Name}
		branches := make([]string, 0, len(has[c.Name]))
		for b := range has[c.Name] {
			branches = append(branches, b)
		}
		slices.SortFunc(branches, func(a, b string) int { return version.CompareDpkg(b, a) })
		if len(branches) > 1 || q.ver[c.Name] != "" {
			for _, b := range branches {
				cur := q.ver[c.Name] == b
				col.Chips = append(col.Chips, chip{Label: c.Label + " " + b, Value: b, Count: has[c.Name][b], Current: cur,
					Href: q.with(func(x *inventoryQuery) {
						if cur {
							delete(x.ver, c.Name)
						} else {
							x.ver[c.Name] = b
						}
					}).link()})
			}
		}
		body.Cols = append(body.Cols, col)
	}
	if len(osCount) > 1 || q.os != "" {
		names := make([]string, 0, len(osCount))
		for n := range osCount {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			cur := q.os == n
			body.OSChips = append(body.OSChips, chip{Label: n, Value: n, Count: osCount[n], Current: cur,
				Href: q.with(func(x *inventoryQuery) {
					if cur {
						x.os = ""
					} else {
						x.os = n
					}
				}).link()})
		}
	}
	body.HostSort = q.with(func(x *inventoryQuery) { x.sort = "" }).link()
	body.OSSort = q.with(func(x *inventoryQuery) { x.sort = "os" }).link()
	body.KernelSort = q.with(func(x *inventoryQuery) { x.sort = "kernel" }).link()
	body.CollectorSort = q.with(func(x *inventoryQuery) { x.sort = "collector" }).link()

	// Filters: OS, a branch per column, then new/behind.
	var inScope []inventoryRow
	for _, row := range all {
		if q.os != "" && row.osSort != q.os {
			continue
		}
		ok := true
		for col, b := range q.ver {
			if !slices.ContainsFunc(row.vers[col], func(v string) bool { return inBranch(v, b) }) {
				ok = false
			}
		}
		if ok {
			inScope = append(inScope, row)
		}
	}
	nNew, nBehind := 0, 0
	for _, row := range inScope {
		if row.New > 0 {
			nNew++
		}
		if row.Behind > 0 {
			nBehind++
		}
	}
	for _, o := range []struct {
		v, label string
		n        int
	}{{"", "All", len(inScope)}, {"new", "New release", nNew}, {"behind", "Behind", nBehind}} {
		if o.v != "" && o.n == 0 && q.only != o.v {
			continue
		}
		body.Onlys = append(body.Onlys, chip{Label: o.label, Value: o.v, Count: o.n, Current: q.only == o.v,
			Href: q.with(func(x *inventoryQuery) { x.only = o.v }).link()})
	}
	for _, row := range inScope {
		if q.only == "new" && row.New == 0 || q.only == "behind" && row.Behind == 0 {
			continue
		}
		body.Rows = append(body.Rows, row)
	}
	body.Filtered = q.os != "" || len(q.ver) > 0 || q.only != ""
	if body.Filtered {
		body.Clear = inventoryQuery{org: q.org, sort: q.sort}.link()
	}

	// Cells, for the rows shown: each column's versions, newest first.
	byHost := map[string]report.Host{}
	for _, h := range rep.Hosts {
		byHost[h.Org+"/"+h.Name] = h
	}
	for i := range body.Rows {
		row := &body.Rows[i]
		h := byHost[row.Org+"/"+row.Name]
		row.Cells = make([][]relVerView, len(shown))
		for j, name := range shown {
			var rts []report.Runtime
			for _, rt := range h.Runtimes {
				if rt.Name == name && rt.Version != "" && rt.Version != "unknown" {
					rts = append(rts, rt)
				}
			}
			slices.SortStableFunc(rts, func(a, b report.Runtime) int { return version.CompareDpkg(b.Version, a.Version) })
			label := rtLabel(name)
			for _, rt := range rts {
				class := ""
				if rt.Use != nil && rt.Use.CLI {
					class = "relv-cli"
				}
				note := ""
				if rt.Use != nil && rt.Use.CLI {
					note = "The command line's php"
				}
				row.Cells[j] = append(row.Cells[j], relVer(rt.Version, rt.Release, rt.Life, label, note, class))
			}
		}
	}

	key := func(row inventoryRow) string {
		switch q.sort {
		case "os":
			return row.osSort
		case "kernel":
			return row.Kernel
		case "collector":
			return row.Collector
		}
		return ""
	}
	slices.SortStableFunc(body.Rows, func(a, b inventoryRow) int {
		if q.sort != "" {
			av, bv := key(a), key(b)
			if q.sort != "os" && q.sort != "kernel" && q.sort != "collector" {
				av, bv = newestOf(a.vers[q.sort]), newestOf(b.vers[q.sort])
			}
			// Hosts without it last; otherwise oldest first, so what's
			// behind comes to the top.
			if (av == "") != (bv == "") {
				if av == "" {
					return 1
				}
				return -1
			}
			c := version.CompareDpkg(av, bv)
			if q.sort == "os" {
				c = strings.Compare(av, bv)
			}
			if c != 0 {
				return c
			}
		}
		return cmp.Or(strings.Compare(a.Org, b.Org), strings.Compare(a.Name, b.Name))
	})
	ph.done("render-prep")
	ph.set(w)
	s.render(w, r, http.StatusOK, "inventory", v, "Inventory", "inventory", body)
}

// newestOf is the newest of vs, or "".
func newestOf(vs []string) string {
	n := ""
	for _, v := range vs {
		if n == "" || version.CompareDpkg(v, n) > 0 {
			n = v
		}
	}
	return n
}
