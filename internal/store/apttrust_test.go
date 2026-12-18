// SPDX-License-Identifier: AGPL-3.0-or-later

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

func TestAptKeyRotations(t *testing.T) {
	st := storetest.New(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	all, err := st.AptKeyRotations(ctx)
	if err != nil || len(all) != 1 || all[0].ID != "redis-2026-12" || !all[0].Builtin || all[0].RegistrableDomain != "redis.io" || all[0].KeyID() != "1DAFBC586C45B649" {
		t.Fatalf("built-in: %+v %v", all, err)
	}
	r := store.AptKeyRotation{ID: "vendor-2027-01", RepoURIPrefix: "https://apt.example.com/debian/", KeyURL: "https://keys.example.com/apt.asc",
		FPR: "aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa", CompromisedFPRs: []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", ""},
		KeyringPath: "/etc/apt/keyrings/vendor.gpg", AdvisoryURLs: []string{"https://example.com/advisory"}, IncidentDate: "2027-01-02"}
	got, err := st.SaveAptKeyRotation(ctx, "user:1", r, now)
	if err != nil || got.Rev != 1 || got.FPR != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || got.RepoURIPrefix != "https://apt.example.com/debian" ||
		got.RegistrableDomain != "example.com" || len(got.CompromisedFPRs) != 1 || got.CreatedBy != "user:1" {
		t.Fatalf("add: %+v %v", got, err)
	}
	// Saving it unchanged keeps its rev; a change bumps it.
	if got, err = st.SaveAptKeyRotation(ctx, "user:2", r, now.Add(time.Hour)); err != nil || got.Rev != 1 {
		t.Fatalf("unchanged: %+v %v", got, err)
	}
	r.KeyringPath = "/usr/share/keyrings/vendor.gpg"
	if got, err = st.SaveAptKeyRotation(ctx, "user:2", r, now.Add(time.Hour)); err != nil || got.Rev != 2 || got.CreatedBy != "user:1" {
		t.Fatalf("edit: %+v %v", got, err)
	}
	if got, err := st.AptKeyRotationByID(ctx, "vendor-2027-01"); err != nil || got.Rev != 2 || got.KeyringPath != "/usr/share/keyrings/vendor.gpg" {
		t.Fatalf("by id: %+v %v", got, err)
	}
	if n, _ := st.LastAuditAt(ctx, "apt_key_rotation.edit"); n.IsZero() {
		t.Error("edit not audited")
	}
	// What's refused.
	var verr *store.ValidationError
	for name, bad := range map[string]func(*store.AptKeyRotation){
		"built-in":      func(x *store.AptKeyRotation) { x.ID = "redis-2026-12" },
		"http repo":     func(x *store.AptKeyRotation) { x.RepoURIPrefix = "http://apt.example.com/debian" },
		"foreign key":   func(x *store.AptKeyRotation) { x.KeyURL = "https://evil.example.net/key.asc" },
		"lookalike":     func(x *store.AptKeyRotation) { x.KeyURL = "https://notexample.com/key.asc" },
		"key query":     func(x *store.AptKeyRotation) { x.KeyURL = "https://keys.example.com/k?x=1" },
		"short fpr":     func(x *store.AptKeyRotation) { x.FPR = "1DAFBC586C45B649" },
		"keyring dir":   func(x *store.AptKeyRotation) { x.KeyringPath = "/etc/apt/trusted.gpg.d/vendor.gpg" },
		"keyring dots":  func(x *store.AptKeyRotation) { x.KeyringPath = "/usr/share/keyrings/../x.gpg" },
		"keyring shell": func(x *store.AptKeyRotation) { x.KeyringPath = "/usr/share/keyrings/$(id).gpg" },
		"bad id":        func(x *store.AptKeyRotation) { x.ID = "Vendor 1" },
		"same as new":   func(x *store.AptKeyRotation) { x.CompromisedFPRs = []string{x.FPR} },
		"bad date":      func(x *store.AptKeyRotation) { x.IncidentDate = "Jan 2" },
		"no domain": func(x *store.AptKeyRotation) {
			x.RepoURIPrefix = "https://localhost/apt"
			x.KeyURL = "https://localhost/k"
		},
	} {
		x := r
		x.ID = "vendor-x"
		bad(&x)
		if _, err := st.SaveAptKeyRotation(ctx, "user:1", x, now); !errors.As(err, &verr) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := st.DeleteAptKeyRotation(ctx, "user:1", "redis-2026-12"); !errors.As(err, &verr) {
		t.Errorf("delete built-in: %v", err)
	}
	if err := st.DeleteAptKeyRotation(ctx, "user:1", "vendor-2027-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AptKeyRotationByID(ctx, "vendor-2027-01"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
}

func TestHostAptTrustAndAuth(t *testing.T) {
	st := storetest.New(t)
	ctx := t.Context()
	st.CreateOrg(ctx, "test", "acme", "")
	st.CreateEnv(ctx, "test", "acme", "prod", "")
	st.AddHost(ctx, "test", "acme", "prod", "web-01", nil)
	h, _ := st.HostByName(ctx, "acme", "web-01")
	at := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	want := store.HostAptTrust{
		Keyrings: []store.AptKeyring{{Path: "/etc/apt/trusted.gpg", Keys: []store.AptKey{{FPR: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Expires: at}}}},
		Sources:  []store.AptSource{{File: "sources.list", URI: "https://repo.example.com/deb", Suite: "noble", Components: []string{"main"}}},
	}
	if err := st.SetHostAptTrust(ctx, h.ID, want, at); err != nil {
		t.Fatal(err)
	}
	got, err := st.HostAptTrusts(ctx)
	if err != nil || len(got[h.ID].Keyrings) != 1 || !got[h.ID].Keyrings[0].Keys[0].Expires.Equal(at) || got[h.ID].Sources[0].URI != want.Sources[0].URI || !got[h.ID].SeenAt.Equal(at) {
		t.Fatalf("trust: %+v %v", got, err)
	}
	f := []store.AptAuthFailure{{URI: "https://packages.redis.io/deb", Error: "NO_PUBKEY", Key: "1DAFBC586C45B649", At: at}}
	if ok, err := st.SetHostAptAuth(ctx, h.ID, f, at); !ok || err != nil {
		t.Fatalf("auth: %v %v", ok, err)
	}
	// An older report doesn't overwrite a newer one; a newer empty one clears.
	if ok, _ := st.SetHostAptAuth(ctx, h.ID, nil, at.Add(-time.Minute)); ok {
		t.Error("older report recorded")
	}
	if a, _ := st.HostAptAuths(ctx); len(a[h.ID].Failures) != 1 {
		t.Errorf("after older: %+v", a)
	}
	if ok, _ := st.SetHostAptAuth(ctx, h.ID, nil, at.Add(time.Minute)); !ok {
		t.Error("newer report not recorded")
	}
	if a, _ := st.HostAptAuths(ctx); len(a[h.ID].Failures) != 0 || !a[h.ID].At.Equal(at.Add(time.Minute)) {
		t.Errorf("after clear: %+v", a)
	}
}
