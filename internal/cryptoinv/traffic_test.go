// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/store"
)

func tc(name string, n int) store.TrafficCount { return store.TrafficCount{Name: name, N: n} }

// servingTLS is a host whose nginx answered on 443 with x25519 and lists
// TLS 1.0, with traffic t.
func servingTLS(t *store.CryptoTraffic, openssl string) store.HostCrypto {
	return store.HostCrypto{OpenSSL: openssl, Traffic: t,
		TLS:            []store.CryptoTLS{{Name: "example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "x25519"}},
		NginxProtocols: []string{"TLSv1", "TLSv1.2", "TLSv1.3"}, TLSAccept: map[string]bool{"tls1": true}}
}

func issueOf(inv *Inventory, key string) *Issue {
	for i := range inv.Issues {
		if inv.Issues[i].Key == key {
			return &inv.Issues[i]
		}
	}
	return nil
}

func TestTrafficCounted(t *testing.T) {
	inv := AnalyzeHost(servingTLS(&store.CryptoTraffic{Log: store.TrafficOK, Requests: 200,
		Protocols: []store.TrafficCount{tc("TLSv1.3", 150), tc("TLSv1.2", 40), tc("TLSv1", 10)},
		Groups:    []store.TrafficCount{tc("X25519MLKEM768", 120), tc("x25519", 70), tc("prime256v1", 10)},
		Ciphers:   []store.TrafficCount{tc("TLS_AES_128_GCM_SHA256", 150)},
		OldNames:  []store.TrafficCount{tc("old.example.com", 10)}}, "3.0.13"), Packages{Nginx: "1.24.0-2ubuntu7"})
	tr := inv.Traffic
	if tr == nil || !tr.Counted() || tr.PQ != 120 || tr.PQShare != 60 || tr.OldProtocol != 10 || tr.FewPQ() || tr.PQText() != "60%" {
		t.Fatalf("traffic %+v", tr)
	}
	if !tr.Groups[0].PostQuantum || tr.Groups[0].Share != 60 || tr.Protocols[2].Status != StatusWeak {
		t.Errorf("rows %+v %+v", tr.Groups, tr.Protocols)
	}
	// Old clients land on the old-protocols issue, as accepted, with a
	// warning that turning it off breaks them.
	old := issueOf(inv, IssueTLSOld)
	if old == nil || old.Verdict != VerdictAccepted || !strings.Contains(old.Detail, "10 of 200 TLS requests in the last day used TLS 1.0 or 1.1 (old.example.com)") ||
		!strings.Contains(old.Warning, "stop connecting") || old.Kind != KindTLSOldProtocols {
		t.Errorf("old protocols: %+v", old)
	}
	// The collector's handshake wasn't post-quantum: the log adds what
	// visitors got.
	if pq := issueOf(inv, IssueTLSNoPQ); pq == nil || !strings.Contains(pq.Detail, "the TLS log agrees: 60% of 200") {
		t.Errorf("no PQ: %+v", pq)
	}
	if issueOf(inv, IssueTLSTrafficUnlogged) != nil {
		t.Error("logged, yet unlogged")
	}
}

func TestTrafficNoPQFromLog(t *testing.T) {
	// No handshake of its own (nothing on 443 from 127.0.0.1, say), but
	// the log shows hundreds of requests and none post-quantum.
	c := store.HostCrypto{OpenSSL: "3.5.1", NginxCiphers: []string{"ECDHE-RSA-AES128-GCM-SHA256"}, Traffic: &store.CryptoTraffic{Log: store.TrafficOK, Requests: 300,
		Protocols: []store.TrafficCount{tc("TLSv1.3", 300)}, Groups: []store.TrafficCount{tc("x25519", 299), tc("0x11ec", 1)}}}
	inv := AnalyzeHost(c, Packages{})
	pq := issueOf(inv, IssueTLSNoPQ)
	if pq == nil || pq.Verdict != VerdictFixNow || pq.Kind != KindTLSNoPQ || !strings.Contains(pq.Detail, "none of 300") {
		t.Errorf("no PQ from the log: %+v", pq)
	}
	// A few: "under 1%".
	c.Traffic.Groups = []store.TrafficCount{tc("x25519", 299), tc("X25519MLKEM768", 1)}
	if inv := AnalyzeHost(c, Packages{}); inv.Traffic.PQText() != "under 1%" || !inv.Traffic.FewPQ() {
		t.Errorf("a few: %+v", inv.Traffic)
	}
}

func TestTrafficUnlogged(t *testing.T) {
	none := &store.CryptoTraffic{Log: store.TrafficNone}
	inv := AnalyzeHost(servingTLS(none, "3.0.13"), Packages{Nginx: "1.24.0-2ubuntu7"})
	is := issueOf(inv, IssueTLSTrafficUnlogged)
	if is == nil || is.Kind != KindTLSTrafficUnlogged || is.Action != ActionNginxTLSLog || is.Verdict != VerdictPlan {
		t.Errorf("unlogged: %+v", is)
	}
	// nginx before 1.21.5 can't log the group: nothing to propose.
	if inv := AnalyzeHost(servingTLS(none, "1.1.1f"), Packages{Nginx: "1.18.0-0ubuntu1"}); issueOf(inv, IssueTLSTrafficUnlogged) != nil {
		t.Error("old nginx offered the log")
	}
	// No TLS served: nothing to log.
	if inv := AnalyzeHost(store.HostCrypto{Traffic: none}, Packages{Nginx: "1.24.0"}); issueOf(inv, IssueTLSTrafficUnlogged) != nil {
		t.Error("no TLS, yet unlogged")
	}
	un := AnalyzeHost(servingTLS(&store.CryptoTraffic{Log: store.TrafficUnreadable}, "3.0.13"), Packages{})
	if is := issueOf(un, IssueTLSTrafficUnreadable); is == nil || is.Kind != KindTLSTrafficUnreadable || is.Action != "" {
		t.Errorf("unreadable: %+v", is)
	}
	// An older collector: no traffic, no traffic issues.
	if inv := AnalyzeHost(servingTLS(nil, "3.0.13"), Packages{}); inv.Traffic != nil || issueOf(inv, IssueTLSTrafficUnlogged) != nil {
		t.Errorf("old collector: %+v", inv.Traffic)
	}
}

func TestTrafficTotals(t *testing.T) {
	var s TrafficTotals
	s.Add(nil)
	s.Add(&Traffic{Log: store.TrafficNone})
	s.Add(&Traffic{Log: store.TrafficUnreadable})
	s.Add(&Traffic{Log: store.TrafficOK, Requests: 100, PQ: 90, OldProtocol: 2})
	s.Add(&Traffic{Log: store.TrafficOK, Requests: 300, PQ: 10})
	if s != (TrafficTotals{Hosts: 2, Unlogged: 1, Unreadable: 1, Requests: 400, PQ: 100, PQShare: 25, OldProtocol: 2, OldHosts: 1}) {
		t.Errorf("%+v", s)
	}
}

func TestEdgeIssues(t *testing.T) {
	if got := EdgeIssues(store.SurfaceSettings{SSL: "strict", MinTLS: "1.2", EdgeCrypto: store.EdgeCrypto{TLS13: "on", OriginPQ: "preferred", DNSSEC: "active"}}); len(got) != 0 {
		t.Errorf("good zone: %+v", got)
	}
	// Never read: nothing raised.
	if got := EdgeIssues(store.SurfaceSettings{}); len(got) != 0 {
		t.Errorf("unread zone: %+v", got)
	}
	got := EdgeIssues(store.SurfaceSettings{SSL: "flexible", MinTLS: "1.0", EdgeCrypto: store.EdgeCrypto{TLS13: "off", OriginPQ: "off", DNSSEC: "disabled"}})
	var kinds []string
	for _, is := range got {
		kinds = append(kinds, is.Kind)
		if is.Title == "" || is.Fix == "" || is.Why == "" {
			t.Errorf("incomplete: %+v", is)
		}
	}
	if strings.Join(kinds, " ") != "cf_ssl_flexible cf_min_tls_old cf_tls13_off cf_origin_no_pq cf_no_dnssec" {
		t.Errorf("kinds %v", kinds)
	}
	if got := EdgeIssues(store.SurfaceSettings{EdgeCrypto: store.EdgeCrypto{OriginPQ: "supported"}}); len(got) != 0 {
		t.Errorf("supported is no issue: %+v", got)
	}
}
