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
// button. Its {params} are the issue's own (cryptoinv.Issue.Params).
type cryptoFix struct {
	Label string // the one-host button
	Title string // what the tool will do, for both buttons
	// bulk: the action may name several hosts (if bulk_actions lists it);
	// otherwise it's proposed one host at a time.
	bulk bool
}

// cryptoFixes are the crypto issues' change actions (cryptoinv.Action*).
var cryptoFixes = map[string]cryptoFix{
	cryptoinv.ActionNginxTLSProfile: {Label: "Propose intermediate TLS",
		Title: "Opens your change-management tool to draft switching nginx to Mozilla's intermediate TLS profile (TLS 1.2 and 1.3, forward-secret AEAD ciphers) wherever old protocols or ciphers are set, then checking that TLS 1.0, 1.1 and 3DES are refused. Very old clients (Android before 4.4, Java 6, Windows XP-era browsers) lose access.",
		bulk:  true},
	cryptoinv.ActionSSHHostKeyRemove: {Label: "Propose removing the DSA key files",
		Title: "Opens your change-management tool to draft moving the DSA host key files to a backup folder, after checking sshd doesn't load them. Nothing that connects uses them.",
		bulk:  true},
	cryptoinv.ActionSSHCryptoDefaults: {Label: "Propose OpenSSH's defaults",
		Title: "Opens your change-management tool to draft dropping the sshd_config lines that turn on algorithms outside OpenSSH's defaults, then checking sshd's config and reloading it (open sessions stay). One host at a time: whoever reviews it should check that no old client (deploy tools, CI runners, old SSH libraries) still needs them."},
	cryptoinv.ActionNginxTLSPQ: {Label: "Propose post-quantum TLS",
		Title: "Opens your change-management tool to draft turning on post-quantum key exchange in nginx (X25519MLKEM768, or ML-KEM-1024 under CNSA 2.0), checking nginx's config and reloading it. Clients without ML-KEM keep using X25519.",
		bulk:  true},
	cryptoinv.ActionSSHPQKex: {Label: "Propose post-quantum SSH",
		Title: "Opens your change-management tool to draft putting a post-quantum hybrid key exchange first in sshd's KexAlgorithms, keeping the rest of the line, then checking sshd's config and reloading it (open sessions stay). One host at a time."},
	cryptoinv.ActionOSReleaseUpgrade: {Label: "Open the upgrade runbook",
		Title: "Opens your change-management tool's runbook for upgrading this server to the next release (snapshot, upgrade, checks, rollback). A preview to work through by hand, one server at a time: it's never run automatically."},
	cryptoinv.ActionCertbotKeyType: {Label: "Propose an ECDSA certificate",
		Title: "Opens your change-management tool to draft reissuing this certbot certificate with an ECDSA key, then checking nginx's config and reloading it. One certificate at a time (Let's Encrypt's rate limits)."},
}

// issueParams are an issue's action params as URL values.
func issueParams(is cryptoinv.Issue) url.Values {
	v := url.Values{}
	for k, p := range is.Params {
		v.Set(k, p)
	}
	return v
}

// cryptoFixLink drafts the action that fixes is on one host, or is ""
// when none does or the action template isn't set.
func (c ChangeLink) cryptoFixLink(org, host string, is cryptoinv.Issue) string {
	if _, ok := cryptoFixes[is.Action]; !ok {
		return ""
	}
	return c.actionLink(is.Action, org, host, issueParams(is))
}

// cryptoFixBulkLinks drafts action on several hosts, by org, with each
// org's params: one link per org, in chunks of actionHostsMax, orgs and
// names sorted. None unless the action takes several hosts and
// bulk_actions lists it.
func (c ChangeLink) cryptoFixBulkLinks(action string, byOrg map[string][]string, orgParams map[string]url.Values) []orgLink {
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
			maps.Copy(params, orgParams[org])
			out = append(out, orgLink{Org: org, Hosts: len(chunk), URL: c.actionLink(action, org, "", params)})
		}
	}
	return out
}

// cryptoHostLink is a crypto fix proposal on a host's page.
type cryptoHostLink struct {
	URL, Label, Title string
}

// cryptoHostLinks are a host's crypto fix proposals, one per issue in
// inv.Issues' order (an issue with no action, or a viewer who may not
// propose changes, gets an empty one).
func (c ChangeLink) cryptoHostLinks(org, host string, inv *cryptoinv.Inventory, canOperate bool) []cryptoHostLink {
	if inv == nil {
		return nil
	}
	out := make([]cryptoHostLink, len(inv.Issues))
	if !canOperate || c.ActionURL == "" {
		return out
	}
	for i, is := range inv.Issues {
		if u := c.cryptoFixLink(org, host, is); u != "" {
			f := cryptoFixes[is.Action]
			out[i] = cryptoHostLink{URL: u, Label: f.Label, Title: f.Title}
			if is.CertbotCert != "" {
				out[i].Label += " (" + is.CertbotCert + ")"
			}
		}
	}
	return out
}
