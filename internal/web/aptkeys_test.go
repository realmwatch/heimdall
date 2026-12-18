// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/store"
)

const (
	redisNew = "7D18B3118601AE8E7164060C1DAFBC586C45B649"
	redisOld = "54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C"
)

// web-01 trusts only Redis's old, compromised key for its Redis source;
// web-02 has the new key.
func seedAptHosts(t *testing.T, e *env) (store.IngestHost, store.IngestHost) {
	t.Helper()
	ctx := t.Context()
	h1 := seedCryptoHost(t, e, "acme", "web-01", cryptoTypical)
	h2 := seedCryptoHost(t, e, "acme", "web-02", cryptoTypical)
	src := []store.AptSource{{File: "sources.list.d/redis.list", URI: "https://packages.redis.io/deb", Suite: "noble", Components: []string{"main"},
		SignedBy: "/usr/share/keyrings/redis-archive-keyring.gpg"}}
	for h, fpr := range map[int64]string{h1.ID: redisOld, h2.ID: redisNew} {
		if err := e.st.SetHostAptTrust(ctx, h, store.HostAptTrust{Sources: src,
			Keyrings: []store.AptKeyring{{Path: "/usr/share/keyrings/redis-archive-keyring.gpg", Keys: []store.AptKey{{FPR: fpr}}}}}, testNow); err != nil {
			t.Fatal(err)
		}
	}
	return h1, h2
}

func TestAptKeysPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, "http://127.0.0.1:8080", nil, func(c *Config) {
		c.ChangeLink.ActionURL = cryptoActionURL
		c.ChangeLink.BulkActions = []string{"apt.repo_key"}
	})
	h1, _ := seedAptHosts(t, e)
	one := `href="https://changes.example.com/propose?action=apt.repo_key&amp;org=acme&amp;host=web-01&amp;id=redis-2026-12&amp;rev=1"`
	bulk := `href="https://changes.example.com/propose?action=apt.repo_key&amp;org=acme&amp;host=&amp;hosts=web-01&amp;id=redis-2026-12&amp;rev=1"`

	page := e.get("/apt-keys", signedIn(e)).Body.String()
	rot := between(page, `id="rot-redis-2026-12"`, "</section>")
	for _, want := range []string{redisNew, redisOld, "https://packages.redis.io/keys/deb", "built-in", "rev 1", "1 missing the key", "1 trusting the compromised key",
		one, bulk, "acme/web-01", "Compromised signing key still trusted; Repository signing key missing"} {
		if !strings.Contains(rot, want) {
			t.Errorf("rotation lacks %s", want)
		}
	}
	if strings.Contains(rot, "acme/web-02") {
		t.Error("the fixed host is listed")
	}
	if !strings.Contains(page, `id="apt-add"`) {
		t.Error("an admin can't add a rotation")
	}

	// The host page's card.
	hp := between(e.get("/hosts/acme/web-01", signedIn(e)).Body.String(), `id="apt-trust"`, "</section>")
	if !strings.Contains(hp, one) || !strings.Contains(hp, "Compromised signing key still trusted") || !strings.Contains(hp, ">Propose the new repository key</a>") {
		t.Errorf("host card: %s", hp)
	}
	if hp := between(e.get("/hosts/acme/web-02", signedIn(e)).Body.String(), `id="apt-trust"`, "</section>"); !strings.Contains(hp, "Every repository's key is trusted") {
		t.Errorf("fixed host card: %s", hp)
	}

	// An admin adds a rotation; a bad one is refused with the reason.
	form := url.Values{"csrf": {auth.CSRFToken(goodToken)}, "id": {"vendor-2027-01"}, "repo_uri_prefix": {"https://apt.example.com/debian"},
		"key_url": {"https://apt.example.com/key.asc"}, "fpr": {strings.Repeat("A", 40)}, "compromised_fprs": {strings.Repeat("b", 40) + "\n"},
		"keyring_path": {"/etc/apt/keyrings/vendor.gpg"}, "advisory_urls": {"https://example.com/advisory"}, "incident_date": {"2027-01-02"}}
	if w := e.post("/apt-keys", form, signedIn(e), origin(e.baseURL)); w.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if r, err := e.st.AptKeyRotationByID(t.Context(), "vendor-2027-01"); err != nil || r.Rev != 1 || r.CompromisedFPRs[0] != strings.Repeat("B", 40) {
		t.Fatalf("added: %+v %v", r, err)
	}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("key_url", "https://evil.example.net/key.asc")
	if w := e.post("/apt-keys", bad, signedIn(e), origin(e.baseURL)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "repository&#39;s own domain") {
		t.Errorf("foreign key URL: %d", w.Code)
	}
	bad.Set("id", "redis-2026-12")
	bad.Set("key_url", "https://apt.example.com/key.asc")
	if w := e.post("/apt-keys", bad, signedIn(e), origin(e.baseURL)); w.Code != http.StatusBadRequest {
		t.Errorf("editing a built-in: %d", w.Code)
	}
	if w := e.post("/apt-keys/remove", url.Values{"csrf": {auth.CSRFToken(goodToken)}, "id": {"vendor-2027-01"}}, signedIn(e), origin(e.baseURL)); w.Code != http.StatusSeeOther {
		t.Errorf("remove: %d", w.Code)
	}

	// An org operator sees the fixes but can't edit rotations.
	e.auth.viewer = &auth.Viewer{UserID: 3, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h1.OrgID: store.RoleOperator}}}
	page = e.get("/apt-keys", signedIn(e)).Body.String()
	if !strings.Contains(page, one) || strings.Contains(page, `id="apt-add"`) {
		t.Error("operator view")
	}
	if w := e.post("/apt-keys", form, signedIn(e), origin(e.baseURL)); w.Code != http.StatusForbidden {
		t.Errorf("operator added a rotation: %d", w.Code)
	}
	// A viewer gets no proposals.
	e.auth.viewer = &auth.Viewer{UserID: 4, SessionToken: goodToken, Scope: store.Scope{Orgs: map[int64]store.Role{h1.OrgID: store.RoleViewer}}}
	if page := e.get("/apt-keys", signedIn(e)).Body.String(); strings.Contains(page, "action=apt.repo_key") || !strings.Contains(page, "acme/web-01") {
		t.Error("viewer view")
	}
}
