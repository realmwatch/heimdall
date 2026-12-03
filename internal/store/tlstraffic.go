// SPDX-License-Identifier: AGPL-3.0-or-later

package store

// CryptoTraffic is what nginx's TLS connections really negotiated over
// the last day, from the log a change-management tool's nginx.tls_log
// action adds (X-Heimdall-TLS-Traffic, collector 0.5.57 on). Counts only.
type CryptoTraffic struct {
	// Log is ok (counted), none (nginx, but no log) or unreadable (the
	// log is there, but the collector's user can't read it).
	Log      string `json:"log"`
	Requests int    `json:"requests"` // TLS requests counted
	// By protocol, cipher and key exchange group (named: the collector's
	// hex codes are mapped, unknown ones are "other"), the most used
	// first; OldNames are the site names still getting TLS 1.0 or 1.1.
	Protocols []TrafficCount `json:"protocols,omitempty"`
	Ciphers   []TrafficCount `json:"ciphers,omitempty"`
	Groups    []TrafficCount `json:"groups,omitempty"`
	OldNames  []TrafficCount `json:"old_names,omitempty"`
}

// TrafficCount is how many requests used something.
type TrafficCount struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

// Traffic log states (CryptoTraffic.Log).
const (
	TrafficOK         = "ok"
	TrafficNone       = "none"
	TrafficUnreadable = "unreadable"
)
