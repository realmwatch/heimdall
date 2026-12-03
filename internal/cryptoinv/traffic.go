// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"fmt"
	"strings"

	"github.com/realmwatch/heimdall/internal/store"
)

// What nginx's TLS connections really negotiated over the last day, from
// the log a change-management tool's nginx.tls_log action adds
// (store.CryptoTraffic): the share that was post-quantum, and the clients
// still on TLS 1.0 or 1.1. The handshakes the collector makes itself say
// what the server can do; this says what visitors (or Cloudflare, in
// front of it) actually get.

// Traffic kinds and the action that adds the log.
const (
	KindTLSTrafficUnlogged   = "tls_traffic_unlogged"   // nginx serves TLS, but nothing logs what it negotiates
	KindTLSTrafficUnreadable = "tls_traffic_unreadable" // the log is there, but the collector can't read it
	// ActionNginxTLSLog adds the heimdall_tls log format and an access_log
	// for it to each TLS server, and a logrotate rule. No params; bulk.
	ActionNginxTLSLog = "nginx.tls_log"
)

// Traffic issue keys.
const (
	IssueTLSTrafficUnlogged   = "tls-traffic-unlogged"
	IssueTLSTrafficUnreadable = "tls-traffic-unreadable"
)

// trafficMinNginx is the first nginx with $ssl_curve, which logs the group.
const trafficMinNginx = "1.21.5"

// trafficFewPQ is the post-quantum share, in percent, under which the log
// counts as showing almost none.
const trafficFewPQ = 5

func init() {
	IssueDefs[IssueTLSTrafficUnlogged] = IssueDef{Key: IssueTLSTrafficUnlogged, Kind: KindTLSTrafficUnlogged,
		Title: "What TLS visitors really get isn't logged",
		Why: "The collector's own handshakes show what nginx can do, not what clients negotiate: how much traffic is post-quantum already, " +
			"and who still connects with TLS 1.0 or 1.1 and would break when it's turned off. A one-line log format answers both, counts only.",
		Fix: "# In http {}: what each TLS request negotiated (nginx 1.21.5 or later)\n" +
			"log_format heimdall_tls '$time_iso8601 $server_name $ssl_protocol $ssl_cipher $ssl_curve';\n" +
			"# In each TLS server {} (access_log in http {} doesn't reach servers that set their own)\n" +
			"access_log /var/log/heimdall-tls/tls.log heimdall_tls;\n\n" +
			"sudo install -d -o root -g heimdall -m 0750 /var/log/heimdall-tls\n" +
			"sudo nginx -t && sudo systemctl reload nginx",
		FixNote: "Rotate it daily and keep a week (logrotate, create 0640 root heimdall). The collector reads tls.log and tls.log.1 and sends counts by protocol, cipher and group: no addresses, paths or user agents."}
	IssueDefs[IssueTLSTrafficUnreadable] = IssueDef{Key: IssueTLSTrafficUnreadable, Kind: KindTLSTrafficUnreadable,
		Title: "The TLS log isn't readable by the collector",
		Why:   "nginx logs what each TLS request negotiated, but the collector runs as the heimdall user and can't read the file, so the hub can't count it.",
		Fix: "sudo chgrp heimdall /var/log/heimdall-tls /var/log/heimdall-tls/tls.log*\n" +
			"sudo chmod 0750 /var/log/heimdall-tls && sudo chmod 0640 /var/log/heimdall-tls/tls.log*",
		FixNote: "Have logrotate create new files the same way: create 0640 root heimdall."}
}

// TrafficRow is something the log counted, through the catalog.
type TrafficRow struct {
	Algorithm
	N     int `json:"n"`
	Share int `json:"share"` // percent of the requests counted
}

// Traffic is a host's TLS as negotiated, through the catalog.
type Traffic struct {
	// Log is ok, none (nginx, but no log) or unreadable.
	Log      string `json:"log"`
	Requests int    `json:"requests"` // TLS requests in the last day
	// PQ is how many used a post-quantum group; PQShare that in percent
	// (rounded down: 0 can still mean a few).
	PQ      int `json:"pq"`
	PQShare int `json:"pq_share"`
	// OldProtocol is how many used TLS 1.0 or 1.1, OldNames the site
	// names they asked for.
	OldProtocol int                  `json:"old_protocol"`
	OldNames    []store.TrafficCount `json:"old_names,omitempty"`
	Protocols   []TrafficRow         `json:"protocols,omitempty"`
	Ciphers     []TrafficRow         `json:"ciphers,omitempty"`
	Groups      []TrafficRow         `json:"groups,omitempty"`
}

// Counted: the log was read.
func (t *Traffic) Counted() bool { return t != nil && t.Log == store.TrafficOK }

// FewPQ: the log was read, had requests, and almost none were post-quantum.
func (t *Traffic) FewPQ() bool {
	return t.Counted() && t.Requests > 0 && t.PQShare < trafficFewPQ
}

// PQText is the post-quantum share for people: "62%", "under 1%", "none".
func (t *Traffic) PQText() string {
	switch {
	case t.PQ == 0:
		return "none"
	case t.PQShare == 0:
		return "under 1%"
	}
	return fmt.Sprintf("%d%%", t.PQShare)
}

// analyzeTraffic runs what the log counted through the catalog; nil when
// the host didn't report it.
func analyzeTraffic(c *store.CryptoTraffic) *Traffic {
	if c == nil {
		return nil
	}
	t := &Traffic{Log: c.Log, Requests: c.Requests, OldNames: c.OldNames}
	if t.Log != store.TrafficOK {
		return t
	}
	rows := func(cs []store.TrafficCount) []TrafficRow {
		var out []TrafficRow
		for _, x := range cs {
			r := TrafficRow{Algorithm: Lookup(x.Name), N: x.N}
			if t.Requests > 0 {
				r.Share = x.N * 100 / t.Requests
			}
			out = append(out, r)
		}
		return out
	}
	t.Protocols, t.Ciphers, t.Groups = rows(c.Protocols), rows(c.Ciphers), rows(c.Groups)
	for _, g := range t.Groups {
		if g.PostQuantum {
			t.PQ += g.N
		}
	}
	for _, p := range t.Protocols {
		if l := strings.ToLower(p.Name); l == "tlsv1" || l == "tlsv1.0" || l == "tlsv1.1" {
			t.OldProtocol += p.N
		}
	}
	if t.Requests > 0 {
		t.PQShare = min(t.PQ*100/t.Requests, 100)
	}
	return t
}

// servesTLS: nginx answered a TLS handshake, or its config has TLS
// settings.
func (inv *Inventory) servesTLS() bool {
	if inv.TLSChecked > 0 || len(inv.TLS) > 0 || inv.NginxDefaultProtocols {
		return true
	}
	for _, it := range inv.Items {
		if strings.HasPrefix(it.Area, "nginx-") {
			return true
		}
	}
	return false
}

// trafficIssues adds what the log says to out: the log is missing or
// unreadable; clients still on TLS 1.0/1.1 (on the old-protocols issue,
// which turning them off is); and how much traffic is post-quantum (on
// the no-post-quantum issue, or as one when the collector's own
// handshakes didn't say).
func trafficIssues(inv *Inventory, out []Issue) []Issue {
	t := inv.Traffic
	if t == nil {
		return out
	}
	switch t.Log {
	case store.TrafficNone:
		if inv.servesTLS() && (inv.NginxVersion == "" || !versionBefore(inv.NginxVersion, trafficMinNginx)) {
			out = append(out, Issue{Key: IssueTLSTrafficUnlogged, Verdict: VerdictPlan, Action: ActionNginxTLSLog,
				Detail: "nginx serves TLS, but nothing logs what each request negotiates"})
		}
		return out
	case store.TrafficUnreadable:
		return append(out, Issue{Key: IssueTLSTrafficUnreadable, Verdict: VerdictPlan,
			Detail: "/var/log/heimdall-tls is there, but the heimdall user can't read it"})
	}
	day := fmt.Sprintf("%d TLS request%s in the last day", t.Requests, plural(t.Requests))

	if t.OldProtocol > 0 {
		var names []string
		for _, n := range t.OldNames {
			names = append(names, n.Name)
		}
		old := fmt.Sprintf("%d of %s used TLS 1.0 or 1.1", t.OldProtocol, day)
		if len(names) > 0 {
			old += " (" + shortList(names, 3) + ")"
		}
		i := indexIssue(out, IssueTLSOld)
		if i < 0 {
			out = append(out, Issue{Key: IssueTLSOld, Verdict: VerdictAccepted, Detail: old, Names: names, Action: ActionNginxTLSProfile})
			i = len(out) - 1
		} else {
			out[i].Verdict = VerdictAccepted // clients get it today, whatever the probes said
			out[i].Detail += "; the TLS log: " + old
		}
		w := "Clients still use TLS 1.0 or 1.1 here: they stop connecting once it's off. Check who they are first (the TLS log has the site names)."
		if out[i].Warning != "" {
			w = out[i].Warning + " " + w
		}
		out[i].Warning = w
	}

	pq := fmt.Sprintf("%s of %s were post-quantum", t.PQText(), day)
	switch i := indexIssue(out, IssueTLSNoPQ); {
	case i >= 0:
		out[i].Detail += "; the TLS log agrees: " + pq
	case t.FewPQ() && inv.TLSChecked == 0 && t.Requests >= 100:
		is := Issue{Key: IssueTLSNoPQ, Verdict: VerdictPlan, Detail: "The TLS log: " + pq}
		switch {
		case opensslAtLeast(inv.OpenSSL, 3, 5):
			is.Verdict = VerdictFixNow
			is.Detail += "; OpenSSL " + inv.OpenSSL + " can: set ssl_ecdh_curve"
		case inv.OpenSSL != "":
			is.Detail += "; OpenSSL " + inv.OpenSSL + " has no ML-KEM (needs 3.5 or later)"
		}
		out = append(out, is)
	}
	return out
}

func indexIssue(out []Issue, key string) int {
	for i, is := range out {
		if is.Key == key {
			return i
		}
	}
	return -1
}

// TrafficTotals adds up hosts' TLS logs, for the fleet.
type TrafficTotals struct {
	Hosts      int `json:"hosts"`      // whose log was counted
	Unlogged   int `json:"unlogged"`   // nginx, but no log
	Unreadable int `json:"unreadable"` // a log the collector can't read
	Requests   int `json:"requests"`
	PQ         int `json:"pq"`
	PQShare    int `json:"pq_share"` // percent, rounded down
	// OldProtocol is TLS 1.0/1.1 requests, OldHosts the hosts that had any.
	OldProtocol int `json:"old_protocol"`
	OldHosts    int `json:"old_hosts"`
}

// Add counts one host's traffic (nil: it doesn't report any).
func (s *TrafficTotals) Add(t *Traffic) {
	switch {
	case t == nil:
		return
	case t.Log == store.TrafficNone:
		s.Unlogged++
		return
	case t.Log == store.TrafficUnreadable:
		s.Unreadable++
		return
	}
	s.Hosts++
	s.Requests += t.Requests
	s.PQ += t.PQ
	s.OldProtocol += t.OldProtocol
	if t.OldProtocol > 0 {
		s.OldHosts++
	}
	if s.Requests > 0 {
		s.PQShare = min(s.PQ*100/s.Requests, 100)
	}
}
