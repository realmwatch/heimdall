// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/realmwatch/heimdall/internal/cryptoinv"
)

// cryptoFix is how a crypto issue's change action is proposed: its
// button and its fixed {params}.
type cryptoFix struct {
	Label  string // the one-host button
	Title  string // what the tool will do, for both buttons
	params url.Values
	// bulk: the action may name several hosts (if bulk_actions lists it);
	// otherwise it's proposed one host at a time.
	bulk bool
}

// cryptoFixes are the crypto issues' change actions (cryptoinv.Action*).
var cryptoFixes = map[string]cryptoFix{
	cryptoinv.ActionNginxTLSProfile: {Label: "Propose intermediate TLS",
		Title:  "Opens your change-management tool to draft switching nginx to Mozilla's intermediate TLS profile (TLS 1.2 and 1.3, forward-secret AEAD ciphers) wherever old protocols or ciphers are set, then checking that TLS 1.0, 1.1 and 3DES are refused. Very old clients (Android before 4.4, Java 6, Windows XP-era browsers) lose access.",
		params: url.Values{"profile": {"intermediate"}}, bulk: true},
	cryptoinv.ActionSSHHostKeyRemove: {Label: "Propose removing the DSA key files",
		Title:  "Opens your change-management tool to draft moving the DSA host key files to a backup folder, after checking sshd doesn't load them. Nothing that connects uses them.",
		params: url.Values{"type": {"dsa"}}, bulk: true},
	cryptoinv.ActionSSHCryptoDefaults: {Label: "Propose OpenSSH's defaults",
		Title: "Opens your change-management tool to draft dropping the sshd_config lines that turn on algorithms outside OpenSSH's defaults, then checking sshd's config and reloading it (open sessions stay). One host at a time: whoever reviews it should check that no old client (deploy tools, CI runners, old SSH libraries) still needs them."},
}

// cryptoFixLink drafts the action that fixes is on one host, or is ""
// when none does or the action template isn't set.
func (c ChangeLink) cryptoFixLink(org, host string, is cryptoinv.Issue) string {
	f, ok := cryptoFixes[is.Action]
	if !ok {
		return ""
	}
	return c.actionLink(is.Action, org, host, f.params)
}

// cryptoFixBulkLinks drafts action on several hosts, by org: one link
// per org, in chunks of actionHostsMax, orgs and names sorted. None
// unless the action takes several hosts and bulk_actions lists it.
func (c ChangeLink) cryptoFixBulkLinks(action string, byOrg map[string][]string) []orgLink {
	f, ok := cryptoFixes[action]
	if !ok || !f.bulk || !c.Bulk(action) {
		return nil
	}
	var out []orgLink
	for _, org := range slices.Sorted(maps.Keys(byOrg)) {
		names := slices.Clone(byOrg[org])
		slices.Sort(names)
		for chunk := range slices.Chunk(names, actionHostsMax) {
			params := url.Values{"hosts": {strings.Join(chunk, ",")}}
			maps.Copy(params, f.params)
			out = append(out, orgLink{Org: org, Hosts: len(chunk), URL: c.actionLink(action, org, "", params)})
		}
	}
	return out
}

// cryptoHostLink is a crypto fix proposal on a host's page.
type cryptoHostLink struct {
	URL, Label, Title string
}

// cryptoHostLinks are a host's crypto fix proposals, by issue key; nil
// unless the viewer may propose changes.
func (c ChangeLink) cryptoHostLinks(org, host string, inv *cryptoinv.Inventory, canOperate bool) map[string]cryptoHostLink {
	if inv == nil || !canOperate || c.ActionURL == "" {
		return nil
	}
	out := map[string]cryptoHostLink{}
	for _, is := range inv.Issues {
		if u := c.cryptoFixLink(org, host, is); u != "" {
			f := cryptoFixes[is.Action]
			out[is.Key] = cryptoHostLink{URL: u, Label: f.Label, Title: f.Title}
		}
	}
	return out
}
