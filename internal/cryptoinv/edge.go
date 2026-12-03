// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"slices"

	"github.com/realmwatch/heimdall/internal/store"
)

// A Cloudflare zone's crypto posture (/crypto's edge section): what
// visitors get from Cloudflare's edge, and how Cloudflare reaches the
// servers behind it. Read by the Cloudflare sync (store.SurfaceSettings).

// Edge issue kinds: stable names for tools, like Issue.Kind.
const (
	KindCFSSLFlexible = "cf_ssl_flexible" // SSL off or Flexible: Cloudflare reaches the server in plain HTTP
	KindCFMinTLSOld   = "cf_min_tls_old"  // the edge accepts TLS 1.0 or 1.1
	KindCFTLS13Off    = "cf_tls13_off"    // the edge doesn't offer TLS 1.3, so no post-quantum key exchange
	KindCFOriginNoPQ  = "cf_origin_no_pq" // post-quantum key agreement to the origin is off
	KindCFNoDNSSEC    = "cf_no_dnssec"    // the zone isn't signed
)

// EdgeIssue is one thing to change in a zone's settings.
type EdgeIssue struct {
	Kind    string  `json:"kind"`
	Verdict Verdict `json:"verdict"`
	Title   string  `json:"title"`
	Detail  string  `json:"detail"`
	Why     string  `json:"-"`
	Fix     string  `json:"fix"` // where in Cloudflare's dashboard
}

// EdgeIssues are a zone's crypto issues, worst first. A setting never
// read (a token without the permission) raises nothing.
func EdgeIssues(s store.SurfaceSettings) []EdgeIssue {
	var out []EdgeIssue
	switch s.SSL {
	case "off", "flexible":
		out = append(out, EdgeIssue{Kind: KindCFSSLFlexible, Verdict: VerdictAccepted,
			Title:  "Cloudflare reaches the server without TLS",
			Detail: "SSL/TLS mode is " + s.SSL,
			Why:    "Visitors see HTTPS, but the hop from Cloudflare to the server is plain HTTP: anyone on the path reads and changes it, post-quantum or not.",
			Fix:    "SSL/TLS > Overview: Full (strict), once the server has a certificate (a free Cloudflare Origin CA one will do)"})
	}
	if s.MinTLS == "1.0" || s.MinTLS == "1.1" {
		out = append(out, EdgeIssue{Kind: KindCFMinTLSOld, Verdict: VerdictAccepted,
			Title:  "Cloudflare's edge accepts TLS " + s.MinTLS,
			Detail: "Minimum TLS version is " + s.MinTLS,
			Why:    "TLS 1.0 and 1.1 are retired (RFC 8996); no current browser needs them.",
			Fix:    "SSL/TLS > Edge Certificates > Minimum TLS Version: TLS 1.2"})
	}
	if s.TLS13 == "off" {
		out = append(out, EdgeIssue{Kind: KindCFTLS13Off, Verdict: VerdictFixNow,
			Title:  "TLS 1.3 is off at Cloudflare's edge",
			Detail: "TLS 1.3 is off",
			Why:    "Cloudflare's post-quantum key agreement with browsers (X25519MLKEM768) is TLS 1.3 only: with it off, visitors get none.",
			Fix:    "SSL/TLS > Edge Certificates > TLS 1.3: On"})
	}
	if s.OriginPQ == "off" {
		out = append(out, EdgeIssue{Kind: KindCFOriginNoPQ, Verdict: VerdictFixNow,
			Title:  "No post-quantum key agreement from Cloudflare to the server",
			Detail: "Post-quantum to origin is off",
			Why:    harvestNowDecrypt + " Cloudflare offers it to the server when it's on; the server still needs OpenSSL 3.5 or later to accept it.",
			Fix:    "API: PUT /zones/{zone_id}/cache/origin_post_quantum_encryption {\"value\": \"preferred\"} (\"supported\" waits for the server to ask)"})
	}
	if s.DNSSEC == "disabled" || s.DNSSEC == "pending-disabled" {
		out = append(out, EdgeIssue{Kind: KindCFNoDNSSEC, Verdict: VerdictFixNow,
			Title:  "The zone isn't signed (no DNSSEC)",
			Detail: "DNSSEC is " + s.DNSSEC,
			Why:    "Without DNSSEC a resolver can be fed forged answers, sending visitors (and certificate checks) somewhere else.",
			Fix:    "DNS > Settings > DNSSEC: Enable, then add the DS record at the registrar"})
	}
	slices.SortStableFunc(out, func(a, b EdgeIssue) int { return a.Verdict.Rank() - b.Verdict.Rank() })
	return out
}

// OriginPQText says what a zone's origin_post_quantum_encryption value
// means, for people.
func OriginPQText(v string) string {
	switch v {
	case "preferred":
		return "preferred: Cloudflare opens with a post-quantum key share"
	case "supported":
		return "supported: offered, used when the server asks for it"
	case "off":
		return "off"
	}
	return "unknown"
}
