// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

const cryptoActionURL = "https://changes.example.com/propose?action={action}&org={org}&host={host}&{params}"

// cryptoExplicit is a host whose sshd_config turns ssh-rsa back on.
var cryptoExplicit = func() store.HostCrypto {
	c := cryptoTypical
	c.SSH = map[string][]string{"pubkeyalgs": {"+ssh-rsa"}}
	return c
}()

func TestCryptoFixProposals(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) { c.ChangeLink.ActionURL = cryptoActionURL })
	h := seedCryptoHost(t, e, "acme", "web-01", cryptoTypical)
	seedCryptoHost(t, e, "acme", "web-02", cryptoExplicit)
	link := func(params string) string {
		return `href="https://changes.example.com/propose?action=` + params + `"`
	}

	// One host at a time without bulk_actions.
	page := e.get("/crypto", signedIn(e)).Body.String()
	for _, want := range []string{
		link(`nginx.tls_profile&amp;org=acme&amp;host=web-01&amp;profile=intermediate`),
		link(`nginx.tls_profile&amp;org=acme&amp;host=web-02&amp;profile=intermediate`),
		link(`ssh.hostkey_remove&amp;org=acme&amp;host=web-01&amp;type=dsa`),
		link(`ssh.crypto_defaults&amp;org=acme&amp;host=web-02&amp;`),
		`>Propose intermediate TLS</a>`, `Very old clients`,
		`an old client (a deploy tool, a CI runner, an old SSH library) probably needs it`,
		`Propose OpenSSH&#39;s defaults: one host at a time`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("/crypto lacks %s", want)
		}
	}
	if strings.Contains(page, "crypto-fix-bulk") || strings.Contains(page, "ssh.crypto_defaults&amp;org=acme&amp;host=web-01") {
		t.Error("bulk links without bulk_actions, or ssh.crypto_defaults for OpenSSH's own defaults")
	}

	// A host page has its own.
	hp := between(e.get("/hosts/acme/web-02", signedIn(e)).Body.String(), `id="crypto"`, "</section>")
	for _, want := range []string{
		link(`nginx.tls_profile&amp;org=acme&amp;host=web-02&amp;profile=intermediate`),
		link(`ssh.crypto_defaults&amp;org=acme&amp;host=web-02&amp;`), `>Propose OpenSSH&#39;s defaults</a>`,
		`<p class="small crypto-warn">sshd_config turns ssh-rsa back on`,
	} {
		if !strings.Contains(hp, want) {
			t.Errorf("host card lacks %s", want)
		}
	}

	// A viewer sees the issues, no proposals.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h.OrgID: store.RoleViewer}}}
	for _, p := range []string{"/crypto", "/hosts/acme/web-02"} {
		if b := e.get(p, signedIn(e)).Body.String(); strings.Contains(b, "action=nginx.") || strings.Contains(b, "action=ssh.") || !strings.Contains(b, "Leftover file") {
			t.Errorf("viewer on %s gets proposals, or no issues", p)
		}
	}
}

func TestCryptoFixBulk(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) {
		c.ChangeLink.ActionURL = cryptoActionURL
		c.ChangeLink.BulkActions = []string{"nginx.tls_profile", "ssh.hostkey_remove"}
	})
	seedCryptoHost(t, e, "acme", "web-01", cryptoTypical)
	seedCryptoHost(t, e, "acme", "web-02", cryptoExplicit)
	page := e.get("/crypto", signedIn(e)).Body.String()
	for _, want := range []string{
		`href="https://changes.example.com/propose?action=nginx.tls_profile&amp;org=acme&amp;host=&amp;hosts=web-01%2Cweb-02&amp;profile=intermediate"`,
		`href="https://changes.example.com/propose?action=ssh.hostkey_remove&amp;org=acme&amp;host=&amp;hosts=web-01%2Cweb-02&amp;type=dsa"`,
		`>Propose fix for 2 hosts</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("/crypto lacks %s", want)
		}
	}
	// ssh.crypto_defaults is never bulk.
	if strings.Contains(page, "action=ssh.crypto_defaults&amp;org=acme&amp;host=&amp;") {
		t.Error("ssh.crypto_defaults in bulk")
	}
}

func TestCryptoFixNeedsActionURL(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	seedCryptoHost(t, e, "acme", "web-01", cryptoTypical)
	for _, p := range []string{"/crypto", "/hosts/acme/web-01"} {
		if b := e.get(p, signedIn(e)).Body.String(); strings.Contains(b, `class="button change-btn crypto-fix`) || strings.Contains(b, `class="crypto-propose`) || strings.Contains(b, `muted crypto-propose`) {
			t.Errorf("%s: proposals without action_url", p)
		}
	}
}
