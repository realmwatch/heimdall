// SPDX-License-Identifier: AGPL-3.0-or-later

package apttrust

import (
	"slices"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

const (
	newFPR = "7D18B3118601AE8E7164060C1DAFBC586C45B649"
	oldFPR = "54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C"
	other  = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func redis() []store.AptKeyRotation { return store.BuiltinAptKeyRotations }

func kinds(t *Trust) []string {
	var out []string
	for _, i := range t.Issues {
		out = append(out, i.Kind+"/"+i.RotationID)
	}
	return out
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		uri  string
		want bool
	}{
		{"https://packages.redis.io/deb", true},
		{"http://packages.redis.io/deb/", true},
		{"https://PACKAGES.redis.io/deb/sub", true},
		{"https://packages.redis.io/debian", false},
		{"https://packages.redis.io/rpm", false},
		{"https://evil.example.com/packages.redis.io/deb", false},
	} {
		if got := Matches(c.uri, "https://packages.redis.io/deb"); got != c.want {
			t.Errorf("Matches(%q) = %v", c.uri, got)
		}
	}
}

// A source of the repository whose keyring has only the old,
// compromised key: the key is missing and the old one trusted.
func TestOldKeyOnly(t *testing.T) {
	tr := Analyze(&store.HostAptTrust{
		Keyrings: []store.AptKeyring{{Path: "/usr/share/keyrings/redis-archive-keyring.gpg", Keys: []store.AptKey{{FPR: oldFPR}}}},
		Sources:  []store.AptSource{{File: "sources.list.d/redis.list", URI: "https://packages.redis.io/deb", Suite: "noble", SignedBy: "/usr/share/keyrings/redis-archive-keyring.gpg"}},
	}, nil, redis(), now)
	if got := kinds(tr); !slices.Equal(got, []string{"apt_key_compromised/redis-2026-12", "apt_repo_key_missing/redis-2026-12"}) {
		t.Fatalf("issues %v", got)
	}
	is := tr.Issues[1]
	if is.Action != ActionRepoKey || is.Params["id"] != "redis-2026-12" || is.Params["rev"] != "1" || !tr.Blocks() || !slices.Equal(tr.Rotations, []string{"redis-2026-12"}) {
		t.Errorf("fix %+v, rotations %v", is, tr.Rotations)
	}
}

// Fixed: the new key in its keyring, the old one gone.
func TestAlreadyRemediated(t *testing.T) {
	tr := Analyze(&store.HostAptTrust{
		Keyrings: []store.AptKeyring{{Path: "/usr/share/keyrings/redis-archive-keyring.gpg", Keys: []store.AptKey{{FPR: newFPR}}}},
		Sources:  []store.AptSource{{File: "sources.list.d/redis.list", URI: "https://packages.redis.io/deb", Suite: "noble", SignedBy: "/usr/share/keyrings/redis-archive-keyring.gpg"}},
	}, nil, redis(), now)
	if len(tr.Issues) != 0 || tr.Blocks() {
		t.Errorf("remediated host: %v", kinds(tr))
	}
}

// No signed-by: the global keyrings count, and the old key in the shared
// trusted.gpg is compromised; a third-party source without signed-by is
// unscoped.
func TestSharedKeyring(t *testing.T) {
	tr := Analyze(&store.HostAptTrust{
		Keyrings: []store.AptKeyring{{Path: "/etc/apt/trusted.gpg", Keys: []store.AptKey{{FPR: other}, {FPR: oldFPR}}}},
		Sources:  []store.AptSource{{File: "sources.list.d/redis.list", URI: "https://packages.redis.io/deb", Suite: "noble"}},
	}, nil, redis(), now)
	got := kinds(tr)
	for _, want := range []string{"apt_key_compromised/redis-2026-12", "apt_repo_key_missing/redis-2026-12", "apt_source_unscoped/"} {
		if !slices.Contains(got, want) {
			t.Errorf("lacks %s: %v", want, got)
		}
	}
}

// An unreadable keyring (no gpg): not called missing, since it can't be
// told; a refresh failure the change tool reports still names the
// rotation.
func TestUnreadableAndAuth(t *testing.T) {
	trust := &store.HostAptTrust{
		Keyrings: []store.AptKeyring{{Path: "/usr/share/keyrings/redis-archive-keyring.gpg", Unreadable: true, Keys: []store.AptKey{}}},
		Sources:  []store.AptSource{{File: "sources.list.d/redis.list", URI: "https://packages.redis.io/deb", Suite: "noble", SignedBy: "/usr/share/keyrings/redis-archive-keyring.gpg"}},
	}
	if tr := Analyze(trust, nil, redis(), now); len(tr.Issues) != 0 || !tr.Sources[0].Unknown {
		t.Errorf("unreadable: %v", kinds(tr))
	}
	auth := &store.HostAptAuth{At: now, Failures: []store.AptAuthFailure{
		{URI: "https://packages.redis.io/deb", Suite: "noble", Error: "NO_PUBKEY", Key: "1DAFBC586C45B649", At: now},
		{URI: "https://repo.example.com/apt", Suite: "stable", Error: "EXPKEYSIG", Key: "0123456789ABCDEF", At: now},
	}}
	tr := Analyze(trust, auth, redis(), now)
	if got := kinds(tr); !slices.Equal(got, []string{"apt_repo_auth_failed/redis-2026-12", "apt_repo_auth_failed/"}) || !tr.Blocks() {
		t.Fatalf("auth: %v", got)
	}
	if tr.Issues[0].Action != ActionRepoKey || tr.Issues[1].Action != "" {
		t.Errorf("actions: %+v", tr.Issues)
	}
	// Failures alone, from a host whose collector doesn't report trust.
	if tr := Analyze(nil, auth, redis(), now); tr == nil || len(tr.Issues) != 2 {
		t.Errorf("auth only: %+v", tr)
	}
	if Analyze(nil, &store.HostAptAuth{Failures: []store.AptAuthFailure{}}, redis(), now) != nil {
		t.Error("nothing known: not nil")
	}
}

// Inline deb822 keys and fingerprint signed-by.
func TestInlineAndFingerprint(t *testing.T) {
	tr := Analyze(&store.HostAptTrust{
		Keyrings: []store.AptKeyring{
			{Path: "inline:sources.list.d/redis.sources", Keys: []store.AptKey{{FPR: newFPR}}},
			{Path: "/etc/apt/trusted.gpg.d/vendor.gpg", Keys: []store.AptKey{{FPR: other, Expires: now.Add(-time.Hour)}}},
		},
		Sources: []store.AptSource{
			{File: "sources.list.d/redis.sources", URI: "https://packages.redis.io/deb", Suite: "noble", SignedBy: "inline"},
			{File: "sources.list.d/v.sources", URI: "https://repo.example.com/apt", Suite: "stable", SignedBy: "fpr:" + other},
		},
	}, nil, redis(), now)
	if got := kinds(tr); !slices.Equal(got, []string{"apt_key_expired/"}) || tr.Blocks() {
		t.Errorf("issues %v", got)
	}
}
