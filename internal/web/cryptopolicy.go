// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"cmp"
	"net/http"
	"net/url"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/cbom"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
)

// cryptoPolicySet sets an org's post-quantum policy (an org admin).
func (s *server) cryptoPolicySet(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	org, err := s.orgBySlug(r, r.PostForm.Get("org"))
	if err != nil || !v.Scope.CanAdmin(org.ID) {
		s.forbidden(w, r)
		return
	}
	p := r.PostForm.Get("policy")
	if p != store.CryptoPolicyPractical && p != store.CryptoPolicyCNSA2 {
		http.Error(w, "unknown policy", http.StatusBadRequest)
		return
	}
	if err := s.st.SetCryptoPolicy(r.Context(), actorOf(v), org.ID, p); err != nil {
		s.fail(w, r, v, err)
		return
	}
	http.Redirect(w, r, "/crypto?org="+url.QueryEscape(org.Slug)+"#crypto-policy", http.StatusSeeOther)
}

// cryptoCBOM downloads the cryptographic inventory of the hosts in the
// viewer's scope (or one org's) as a CycloneDX 1.6 CBOM.
func (s *server) cryptoCBOM(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	org, _, err := s.orgFilter(r, v)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	s.writeCBOM(w, r, v, report.Filter{Org: org, Scope: v.Scope, CountsOnly: true}, "heimdall-cbom-"+cmp.Or(org, "fleet")+".json", cmp.Or(org, "fleet"))
}

// hostCBOM downloads one host's cryptographic inventory as a CBOM.
func (s *server) hostCBOM(w http.ResponseWriter, r *http.Request, v *auth.Viewer) {
	host, err := s.st.HostByName(r.Context(), r.PathValue("org"), r.PathValue("host"))
	if err != nil || !v.Scope.CanView(host.OrgID) {
		s.notFound(w, r, v)
		return
	}
	s.writeCBOM(w, r, v, report.Filter{Org: host.OrgSlug, Host: host.Name, Scope: v.Scope, CountsOnly: true},
		"heimdall-cbom-"+host.OrgSlug+"-"+host.Name+".json", host.OrgSlug+"/"+host.Name)
}

func (s *server) writeCBOM(w http.ResponseWriter, r *http.Request, v *auth.Viewer, f report.Filter, file, subject string) {
	rep, err := report.Build(r.Context(), s.st, f, s.now())
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	var hosts []cbom.Host
	for _, h := range rep.Hosts {
		if h.Crypto != nil {
			hosts = append(hosts, cbom.Host{Org: h.Org, Name: h.Name, Inv: h.Crypto})
		}
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	if err := cbom.Write(w, hosts, subject, s.cfg.Version, s.now()); err != nil {
		s.log.Warn("cbom", "err", err)
	}
}
