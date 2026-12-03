// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"context"
	"fmt"

	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/surface"
)

// crypto_fleet: the crypto posture beyond any one host: each Cloudflare
// zone's (cryptoinv.EdgeIssues) and what TLS requests really negotiated
// across the fleet (cryptoinv.Traffic). A host's own is the host tool's
// crypto.

func (s *Server) registerCryptoFleetTools() {
	s.add("crypto_fleet", tool{
		description: "Fleet crypto posture, as data.crypto: " +
			"edge (each Cloudflare zone whose names lead to visible hosts: zone, ssl (off/flexible/full/strict), min_tls, tls13 (on/off/zrt), " +
			"origin_pq (Cloudflare's post-quantum key agreement to the origin: preferred, supported or off), dnssec (active/pending/disabled/pending-disabled/error), " +
			"cert_keys (the edge certificates' key types), and issues: kind cf_ssl_flexible, cf_min_tls_old, cf_tls13_off, cf_origin_no_pq or cf_no_dnssec, " +
			"with verdict, title, detail and fix; empty without Cloudflare), " +
			"traffic (what nginx's TLS requests negotiated over the last day, from the TLS log nginx.tls_log adds: hosts counted, unlogged, unreadable, " +
			"requests, pq, pq_share percent, old_protocol (TLS 1.0/1.1 requests) and old_hosts; per host: org, host, requests, pq_share, old_protocol, old_names), " +
			"plus generated_at. A host's own traffic is the host tool's crypto.traffic; a host without the log has the issue kind tls_traffic_unlogged (action nginx.tls_log).",
		schema: obj(map[string]any{"org": str("Organization slug (optional)")}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			return s.cryptoFleet(ctx, c, arg(a, "org"))
		},
	})
}

func (s *Server) cryptoFleet(ctx context.Context, c caller, org string) (map[string]any, error) {
	now := s.now()
	rep, err := report.Build(ctx, s.st, report.Filter{Org: org, Scope: c.scope, CountsOnly: true}, now)
	if err != nil {
		return nil, err
	}
	var totals cryptoinv.TrafficTotals
	hosts := []map[string]any{}
	for _, h := range rep.Hosts {
		if h.Crypto == nil {
			continue
		}
		t := h.Crypto.Traffic
		totals.Add(t)
		if t.Counted() {
			hosts = append(hosts, map[string]any{"org": h.Org, "host": h.Name, "requests": t.Requests, "pq_share": t.PQShare,
				"old_protocol": t.OldProtocol, "old_names": nonNil(t.OldNames)})
		}
	}
	edge := []map[string]any{}
	if s.cfg.Cloudflare {
		var orgID int64
		if org != "" {
			orgs, err := s.st.ListOrgs(ctx)
			if err != nil {
				return nil, err
			}
			for _, o := range orgs {
				if o.Slug == org && c.scope.CanView(o.ID) {
					orgID = o.ID
				}
			}
			if orgID == 0 {
				return nil, fmt.Errorf("%w: unknown org %q", errUser, org)
			}
		}
		m, err := surface.Load(ctx, s.st, true, now)
		if err != nil {
			return nil, err
		}
		m = m.For(c.scope.Admin && orgID == 0, func(id int64) bool { return c.scope.CanView(id) && (orgID == 0 || id == orgID) })
		for _, z := range m.Zones {
			st := z.Settings
			edge = append(edge, map[string]any{"zone": z.Name, "ssl": st.SSL, "min_tls": st.MinTLS, "tls13": st.TLS13,
				"origin_pq": st.OriginPQ, "dnssec": st.DNSSEC, "cert_keys": nonNil(st.CertKeys), "issues": nonNil(cryptoinv.EdgeIssues(st))})
		}
	}
	return map[string]any{"crypto": map[string]any{"edge": edge, "traffic": map[string]any{"totals": totals, "hosts": hosts}},
		"generated_at": stamp(now)}, nil
}
