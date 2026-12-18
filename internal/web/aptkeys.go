// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/realmwatch/heimdall/internal/apttrust"
	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
)

// /apt-keys: the apt repository key rotations Heimdall knows (built-in
// ones and admins'), the hosts each needs applying on, with the
// apt.repo_key proposal that applies it, and the hosts' other apt trust
// problems (refresh failures no rotation explains, expired keys).
// Rotations are hub-wide, so only hub admins add, edit or remove them;
// every edit bumps the rotation's rev, and a change-management tool acts
// on the current rev only (docs/apt-keys.md).

// aptRepoKeyFix is the apt.repo_key button.
var aptRepoKeyFix = cryptoFix{Label: "Propose the new repository key",
	Title: "Opens your change-management tool to draft installing this repository's new signing key (downloaded over HTTPS, trusted only with its full fingerprint), pointing the repository's sources at it and removing its compromised key, then checking that apt-get update authenticates it. It installs, upgrades and restarts nothing; a person approves it.",
	bulk:  true}

type aptHostRow struct {
	Org, Name, URL string
	Kinds          []string // issue titles
	Detail         string
	FixURL         string
}

type aptRotationView struct {
	store.AptKeyRotation
	Hosts                         []aptHostRow
	Missing, Compromised, Failing int
	BulkLinks                     []orgLink
}

type aptOtherRow struct {
	Org, Name, URL string
	Issue          apttrust.Issue
}

type aptKeysBody struct {
	Admin                bool
	Rotations            []aptRotationView
	Other                []aptOtherRow
	Reported, Unreported int
	Error                string
	Form                 store.AptKeyRotation // a form to fill again after an error
	FormComp, FormAdv    string
}

func (s *server) aptKeysPage(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	s.renderAptKeys(w, r, v, http.StatusOK, aptKeysBody{})
}

func (s *server) renderAptKeys(w http.ResponseWriter, r *http.Request, v *auth.Viewer, status int, body aptKeysBody) {
	ctx := r.Context()
	rots, err := s.st.AptKeyRotations(ctx)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	rep, err := report.Build(ctx, s.st, report.Filter{Scope: v.Scope, CountsOnly: true}, s.now())
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	orgIDs, err := s.orgIDs(r)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	body.Admin = v.Scope.Admin
	c := s.cfg.ChangeLink
	views := map[string]*aptRotationView{}
	for _, rot := range rots {
		views[rot.ID] = &aptRotationView{AptKeyRotation: rot}
	}
	byOrg := map[string]map[string][]string{} // rotation → org → hosts
	for _, h := range rep.Hosts {
		t := h.AptTrust
		if t == nil || t.SeenAt.IsZero() {
			body.Unreported++
		} else {
			body.Reported++
		}
		if t == nil {
			continue
		}
		link := hostURL(h.Org, h.Name) + "#apt-trust"
		rows := map[string]*aptHostRow{}
		var order []string
		for _, is := range t.Issues {
			rv := views[is.RotationID]
			if rv == nil {
				body.Other = append(body.Other, aptOtherRow{Org: h.Org, Name: h.Name, URL: link, Issue: is})
				continue
			}
			row := rows[is.RotationID]
			if row == nil {
				row = &aptHostRow{Org: h.Org, Name: h.Name, URL: link, Detail: is.Detail}
				rows[is.RotationID] = row
				order = append(order, is.RotationID)
				if id, ok := orgIDs[h.Org]; ok && v.Scope.CanOperate(id) && is.Action != "" {
					if row.FixURL = c.actionLink(is.Action, h.Org, h.Name, aptParams(is)); row.FixURL != "" {
						if byOrg[is.RotationID] == nil {
							byOrg[is.RotationID] = map[string][]string{}
						}
						byOrg[is.RotationID][h.Org] = append(byOrg[is.RotationID][h.Org], h.Name)
					}
				}
			}
			if !slices.Contains(row.Kinds, is.Title) {
				row.Kinds = append(row.Kinds, is.Title)
			}
			switch is.Kind {
			case apttrust.KindKeyMissing:
				rv.Missing++
			case apttrust.KindCompromised:
				rv.Compromised++
			case apttrust.KindAuthFailed:
				rv.Failing++
			}
		}
		for _, id := range order {
			views[id].Hosts = append(views[id].Hosts, *rows[id])
		}
	}
	for _, rot := range rots {
		rv := views[rot.ID]
		if c.Bulk(apttrust.ActionRepoKey) {
			params := url.Values{"id": {rot.ID}, "rev": {strconv.Itoa(rot.Rev)}}
			for _, org := range slices.Sorted(maps.Keys(byOrg[rot.ID])) {
				names := slices.Sorted(slices.Values(byOrg[rot.ID][org]))
				for chunk := range slices.Chunk(names, actionHostsMax) {
					p := url.Values{"hosts": {strings.Join(chunk, ",")}}
					maps.Copy(p, params)
					rv.BulkLinks = append(rv.BulkLinks, orgLink{Org: org, Hosts: len(chunk), URL: c.actionLink(apttrust.ActionRepoKey, org, "", p)})
				}
			}
		}
		slices.SortFunc(rv.Hosts, func(a, b aptHostRow) int { return strings.Compare(a.Org+"/"+a.Name, b.Org+"/"+b.Name) })
		body.Rotations = append(body.Rotations, *rv)
	}
	slices.SortStableFunc(body.Other, func(a, b aptOtherRow) int {
		return strings.Compare(a.Issue.Kind+a.Org+"/"+a.Name, b.Issue.Kind+b.Org+"/"+b.Name)
	})
	s.render(w, r, status, "aptkeys", v, "Apt keys", "aptkeys", body)
}

// aptParams are an issue's action params as URL values.
func aptParams(is apttrust.Issue) url.Values {
	p := url.Values{}
	for k, v := range is.Params {
		p.Set(k, v)
	}
	return p
}

// orgIDs maps the viewer's orgs' slugs to their IDs.
func (s *server) orgIDs(r *http.Request) (map[string]int64, error) {
	orgs, err := s.st.ListOrgs(r.Context())
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, o := range orgs {
		out[o.Slug] = o.ID
	}
	return out, nil
}

// lines splits a textarea into its non-empty lines (commas too).
func lines(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// aptKeysSave adds or edits a rotation (hub admins only).
func (s *server) aptKeysSave(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	if !v.Scope.Admin {
		s.forbidden(w, r)
		return
	}
	f := r.PostForm
	rot := store.AptKeyRotation{ID: strings.TrimSpace(f.Get("id")), RepoURIPrefix: f.Get("repo_uri_prefix"), KeyURL: f.Get("key_url"),
		FPR: f.Get("fpr"), CompromisedFPRs: lines(f.Get("compromised_fprs")), KeyringPath: f.Get("keyring_path"),
		AdvisoryURLs: lines(f.Get("advisory_urls")), IncidentDate: f.Get("incident_date")}
	saved, err := s.st.SaveAptKeyRotation(r.Context(), actorOf(v), rot, s.now())
	var verr *store.ValidationError
	if errors.As(err, &verr) {
		s.renderAptKeys(w, r, v, http.StatusBadRequest, aptKeysBody{Error: verr.Error(), Form: rot,
			FormComp: f.Get("compromised_fprs"), FormAdv: f.Get("advisory_urls")})
		return
	}
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	http.Redirect(w, r, "/apt-keys#rot-"+saved.ID, http.StatusSeeOther)
}

// aptKeysRemove removes an admin-added rotation (hub admins only).
func (s *server) aptKeysRemove(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	if !v.Scope.Admin {
		s.forbidden(w, r)
		return
	}
	err := s.st.DeleteAptKeyRotation(r.Context(), actorOf(v), r.PostForm.Get("id"))
	var verr *store.ValidationError
	switch {
	case errors.As(err, &verr):
		s.renderAptKeys(w, r, v, http.StatusBadRequest, aptKeysBody{Error: verr.Error()})
		return
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r, v)
		return
	case err != nil:
		s.fail(w, r, v, err)
		return
	}
	http.Redirect(w, r, "/apt-keys", http.StatusSeeOther)
}

// aptHostLinks are a host's apt trust fix proposals, one per issue in
// t.Issues' order (empty for an issue with no action, or a viewer who may
// not propose changes).
func (c ChangeLink) aptHostLinks(org, host string, t *apttrust.Trust, canOperate bool) []cryptoHostLink {
	if t == nil {
		return nil
	}
	out := make([]cryptoHostLink, len(t.Issues))
	if !canOperate || c.ActionURL == "" {
		return out
	}
	for i, is := range t.Issues {
		if is.Action == apttrust.ActionRepoKey {
			out[i] = cryptoHostLink{URL: c.actionLink(is.Action, org, host, aptParams(is)), Label: aptRepoKeyFix.Label, Title: aptRepoKeyFix.Title}
		}
	}
	return out
}
