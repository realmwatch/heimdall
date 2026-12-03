// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"fmt"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/surface"
)

// /crypto's edge and traffic parts: each Cloudflare zone's crypto
// posture (cryptoinv.EdgeIssues), and what TLS requests really negotiated
// across the fleet (cryptoinv.Traffic).

func init() {
	cryptoFixes[cryptoinv.ActionNginxTLSLog] = cryptoFix{Label: "Propose TLS logging",
		Title: "Opens your change-management tool to draft logging what each TLS request negotiates (protocol, cipher and key exchange group, no addresses) " +
			"to /var/log/heimdall-tls/tls.log in every TLS server, with a daily logrotate, then checking nginx's config and reloading it. " +
			"The collector sends the hub counts from it.",
		bulk: true}
}

// cryptoEdgeZone is a Cloudflare zone on /crypto.
type cryptoEdgeZone struct {
	Name     string
	S        store.SurfaceSettings
	OriginPQ string // for people
	Issues   []cryptoinv.EdgeIssue
	// Unread says what the token couldn't read, "" when it read it all.
	Unread string
}

// cryptoEdge is the zones whose names lead to the viewer's orgs (org's
// alone when it's set), with their crypto issues; nil without Cloudflare.
func (s *server) cryptoEdge(ctx context.Context, v *auth.Viewer, orgID int64) ([]cryptoEdgeZone, error) {
	if !s.cfg.Cloudflare {
		return nil, nil
	}
	m, err := s.surfaceMap(ctx)
	if err != nil {
		return nil, err
	}
	m = m.For(v.Scope.Admin && orgID == 0, func(id int64) bool { return v.Scope.CanView(id) && (orgID == 0 || id == orgID) })
	return edgeZones(m.Zones), nil
}

func edgeZones(zs []surface.Zone) []cryptoEdgeZone {
	var out []cryptoEdgeZone
	for _, z := range zs {
		e := cryptoEdgeZone{Name: z.Name, S: z.Settings, OriginPQ: cryptoinv.OriginPQText(z.Settings.OriginPQ), Issues: cryptoinv.EdgeIssues(z.Settings)}
		switch {
		case z.Settings.State == store.SurfacePermission:
			e.Unread = "the token can't read zone settings (add Zone > Zone Settings > Read)"
		case z.Settings.DNSSECState == store.SurfacePermission:
			e.Unread = "the token can't read DNSSEC (add Zone > DNS > Read)"
		}
		out = append(out, e)
	}
	return out
}

// cryptoEdgePQ is the readiness strip's Cloudflare part: how many zones
// offer post-quantum key agreement to the servers behind them.
func cryptoEdgePQ(zs []cryptoEdgeZone) (cryptoPQ, bool) {
	if len(zs) == 0 {
		return cryptoPQ{}, false
	}
	var pref, sup, off, unknown int
	for _, z := range zs {
		switch z.S.OriginPQ {
		case "preferred":
			pref++
		case "supported":
			sup++
		case "off":
			off++
		default:
			unknown++
		}
	}
	p := cryptoPQ{Label: "Cloudflare to your servers", URL: "#crypto-edge", State: "ok",
		Text: fmt.Sprintf("%d of %d zones prefer post-quantum key agreement with the origin", pref, len(zs))}
	if sup > 0 {
		p.Text += fmt.Sprintf("; %d only when the server asks (supported)", sup)
	}
	switch {
	case off > 0:
		p.State, p.Text = "warn", p.Text+fmt.Sprintf("; %d off", off)
	case unknown == len(zs):
		p.State, p.Text = "unknown", "The Cloudflare token can't read the setting (Zone Settings Read)"
	case unknown > 0:
		p.Text += fmt.Sprintf("; %d unknown", unknown)
	}
	return p, true
}

// cryptoTrafficPQ is the readiness strip's part from the TLS logs.
func cryptoTrafficPQ(t cryptoinv.TrafficTotals) (cryptoPQ, bool) {
	if t.Hosts+t.Unlogged+t.Unreadable == 0 {
		return cryptoPQ{}, false
	}
	p := cryptoPQ{Label: "TLS as visitors get it", URL: "#issue-" + cryptoinv.IssueTLSTrafficUnlogged}
	switch {
	case t.Hosts == 0:
		p.State, p.Text = "unknown", "No host logs what its TLS requests negotiate yet"
	case t.Requests == 0:
		p.State, p.Text = "unknown", plural(t.Hosts, "host logs", "hosts log")+" it, but saw no TLS requests in the last day"
	default:
		share := fmt.Sprintf("%d%%", t.PQShare)
		if t.PQ > 0 && t.PQShare == 0 {
			share = "under 1%"
		}
		p.State, p.Text = "ok", fmt.Sprintf("%s of %s TLS requests in the last day were post-quantum, on %s", share, commas(t.Requests), plural(t.Hosts, "host", "hosts"))
		if t.PQShare < 50 {
			p.State = "warn"
		}
		if t.OldProtocol > 0 {
			p.Text += fmt.Sprintf("; %s used TLS 1.0 or 1.1 (%s)", commas(t.OldProtocol), plural(t.OldHosts, "host", "hosts"))
		}
	}
	if n := t.Unlogged + t.Unreadable; n > 0 && t.Hosts > 0 {
		p.Text += "; " + plural(n, "more host", "more hosts") + " not counted"
	}
	return p, true
}
