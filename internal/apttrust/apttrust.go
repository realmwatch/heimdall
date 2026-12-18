// SPDX-License-Identifier: AGPL-3.0-or-later

// Package apttrust judges which keys apt trusts for which repository on a
// host (the collector's X-Heimdall-Apt-Trust) against the key rotations
// Heimdall knows (store.AptKeyRotation): a repository whose vendor moved
// to a new signing key the host doesn't have (apt-get update fails, so no
// security updates install), a compromised key still trusted, expired
// keys, sources that trust every global key, and the authentication
// failures a change-management tool saw on the host's last refresh.
package apttrust

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
)

// Issue kinds (MCP host data.apt_trust.issues[].kind): a change-management
// tool verifies its apt.repo_key change by KindKeyMissing and
// KindCompromised being gone for that rotation, so never rename them.
const (
	KindKeyMissing  = "apt_repo_key_missing"
	KindCompromised = "apt_key_compromised"
	KindExpired     = "apt_key_expired"
	KindUnscoped    = "apt_source_unscoped"
	KindAuthFailed  = "apt_repo_auth_failed"
)

// ActionRepoKey is the change action that installs a rotation's key, points
// its sources at it and removes its compromised keys: params id and rev.
const ActionRepoKey = "apt.repo_key"

// Verdicts, worst first.
const (
	VerdictCompromised = "compromised" // a compromised key is trusted
	VerdictFailing     = "failing"     // apt-get update fails for the repository
	VerdictExpired     = "expired"
	VerdictInfo        = "info"
)

var verdictRank = map[string]int{VerdictCompromised: 0, VerdictFailing: 1, VerdictExpired: 2, VerdictInfo: 3}

// Issue is one problem with a host's apt trust.
type Issue struct {
	Kind       string            `json:"kind"`
	Verdict    string            `json:"verdict"`
	Title      string            `json:"title"`
	Detail     string            `json:"detail"`
	RotationID string            `json:"rotation_id,omitempty"`
	Sources    []string          `json:"sources,omitempty"`  // repository URIs
	Keyrings   []string          `json:"keyrings,omitempty"` // keyring paths
	Action     string            `json:"action,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
}

// Source is an enabled source with the keys apt would accept for it:
// Unknown when a keyring it uses couldn't be read.
type Source struct {
	store.AptSource
	Keys    []string `json:"keys"`
	Unknown bool     `json:"unknown,omitempty"`
}

// Trust is a host's apt trust, judged.
type Trust struct {
	Keyrings []store.AptKeyring `json:"keyrings"`
	Sources  []Source           `json:"sources"`
	Auth     *store.HostAptAuth `json:"auth,omitempty"`
	Issues   []Issue            `json:"issues"`
	// Rotations are the IDs of the rotations this host needs: a key
	// missing, a compromised key trusted, or a refresh failing on one.
	Rotations []string  `json:"rotations,omitempty"`
	SeenAt    time.Time `json:"seen_at,omitzero"`
}

// Blocks reports whether package updates shouldn't run on the host until
// a rotation is applied: they'd fail, or trust a compromised key.
func (t *Trust) Blocks() bool {
	return t != nil && len(t.Rotations) > 0
}

// Has reports whether the host has an issue of kind for rotation id.
func (t *Trust) Has(kind, id string) bool {
	return t != nil && slices.ContainsFunc(t.Issues, func(i Issue) bool { return i.Kind == kind && i.RotationID == id })
}

// global reports whether a keyring is one apt trusts for every source
// without a signed-by.
func global(path string) bool {
	return path == "/etc/apt/trusted.gpg" || strings.HasPrefix(path, "/etc/apt/trusted.gpg.d/")
}

// Distro reports whether a repository URI is the distribution's own
// (Ubuntu's, Debian's, Canonical's), not a third party's.
func Distro(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if strings.HasPrefix(h, "ppa.") || strings.HasPrefix(h, "esm.") {
		return false
	}
	for _, d := range []string{"ubuntu.com", "debian.org", "canonical.com"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// Matches reports whether a source URI is under a rotation's repository
// prefix: the same host and path (or below it), whatever the scheme.
func Matches(uri, prefix string) bool {
	norm := func(s string) string {
		u, err := url.Parse(strings.TrimSpace(s))
		if err != nil || u.Host == "" {
			return ""
		}
		return strings.ToLower(u.Hostname()) + strings.TrimRight(u.EscapedPath(), "/")
	}
	a, b := norm(uri), norm(prefix)
	return a != "" && b != "" && (a == b || strings.HasPrefix(a, b+"/"))
}

// keyMatches reports whether a key apt named (16-hex ID or 40-hex
// fingerprint) is fpr.
func keyMatches(key, fpr string) bool {
	key = strings.ToUpper(key)
	return key != "" && (key == fpr || len(key) == 16 && strings.HasSuffix(fpr, key))
}

// Analyze judges a host's apt trust (nil when its collector never reported
// it and no authentication failures are known).
func Analyze(t *store.HostAptTrust, auth *store.HostAptAuth, rots []store.AptKeyRotation, now time.Time) *Trust {
	if t == nil && (auth == nil || len(auth.Failures) == 0) {
		return nil
	}
	out := &Trust{Keyrings: []store.AptKeyring{}, Sources: []Source{}, Issues: []Issue{}}
	if auth != nil && len(auth.Failures) > 0 {
		out.Auth = auth
	}
	rings := map[string]store.AptKeyring{}
	if t != nil {
		out.Keyrings, out.SeenAt = t.Keyrings, t.SeenAt
		for _, k := range t.Keyrings {
			rings[k.Path] = k
		}
	}
	var globalKeys []string
	globalUnknown := false
	for _, k := range out.Keyrings {
		if !global(k.Path) {
			continue
		}
		if k.Unreadable {
			globalUnknown = true
		}
		for _, key := range k.Keys {
			globalKeys = append(globalKeys, key.FPR)
		}
	}
	used := map[string]bool{} // keyrings some source uses
	if t != nil {
		for _, s := range t.Sources {
			src := Source{AptSource: s, Keys: []string{}}
			switch {
			case s.SignedBy == "":
				src.Keys, src.Unknown = slices.Clone(globalKeys), globalUnknown
				for _, k := range out.Keyrings {
					if global(k.Path) {
						used[k.Path] = true
					}
				}
			case s.SignedBy == "inline":
				p := "inline:" + s.File
				used[p] = true
				k, ok := rings[p]
				src.Unknown = !ok || k.Unreadable
				for _, key := range k.Keys {
					src.Keys = append(src.Keys, key.FPR)
				}
			case strings.HasPrefix(s.SignedBy, "fpr:"):
				for _, f := range strings.Split(strings.TrimPrefix(s.SignedBy, "fpr:"), ",") {
					if slices.Contains(globalKeys, f) {
						src.Keys = append(src.Keys, f)
					}
				}
				src.Unknown = globalUnknown
				for _, k := range out.Keyrings {
					if global(k.Path) {
						used[k.Path] = true
					}
				}
			default:
				for _, p := range strings.Split(s.SignedBy, ",") {
					used[p] = true
					k, ok := rings[p]
					if !ok || k.Unreadable {
						src.Unknown = true
					}
					for _, key := range k.Keys {
						src.Keys = append(src.Keys, key.FPR)
					}
				}
			}
			out.Sources = append(out.Sources, src)
		}
	}

	need := map[string]bool{}
	for _, r := range rots {
		params := map[string]string{"id": r.ID, "rev": fmt.Sprint(r.Rev)}
		// The rotation's key, missing for a source of its repository.
		var missing []string
		for _, s := range out.Sources {
			if !Matches(s.URI, r.RepoURIPrefix) || s.Unknown || slices.Contains(s.Keys, r.FPR) {
				continue
			}
			if !slices.Contains(missing, s.URI) {
				missing = append(missing, s.URI)
			}
		}
		if len(missing) > 0 {
			need[r.ID] = true
			out.Issues = append(out.Issues, Issue{Kind: KindKeyMissing, Verdict: VerdictFailing, RotationID: r.ID, Sources: missing,
				Title:  "Repository signing key missing",
				Detail: fmt.Sprintf("%s signs with key %s now; apt here doesn't trust it for %s, so apt-get update fails and no updates install", r.RegistrableDomain, r.KeyID(), strings.Join(missing, ", ")),
				Action: ActionRepoKey, Params: params})
		}
		// A compromised key, trusted anywhere.
		var where []string
		for _, k := range out.Keyrings {
			if slices.ContainsFunc(k.Keys, func(key store.AptKey) bool { return slices.Contains(r.CompromisedFPRs, key.FPR) }) {
				where = append(where, k.Path)
			}
		}
		if len(where) > 0 {
			need[r.ID] = true
			out.Issues = append(out.Issues, Issue{Kind: KindCompromised, Verdict: VerdictCompromised, RotationID: r.ID, Keyrings: where,
				Title:  "Compromised signing key still trusted",
				Detail: fmt.Sprintf("%s's old key, compromised%s, is still in %s: packages signed with it would install", r.RegistrableDomain, since(r.IncidentDate), strings.Join(where, ", ")),
				Action: ActionRepoKey, Params: params})
		}
	}

	// What apt couldn't authenticate on the last refresh.
	if out.Auth != nil {
		for _, f := range out.Auth.Failures {
			is := Issue{Kind: KindAuthFailed, Verdict: VerdictFailing, Sources: []string{f.URI}, Title: "Repository fails authentication",
				Detail: fmt.Sprintf("apt couldn't authenticate %s", f.URI)}
			if f.Suite != "" {
				is.Detail += " " + f.Suite
			}
			is.Detail += ": " + f.Error
			if f.Key != "" {
				is.Detail += " " + f.Key
			}
			is.Detail += " (" + f.At.UTC().Format("2006-01-02 15:04 UTC") + ")"
			for _, r := range rots {
				if Matches(f.URI, r.RepoURIPrefix) && (f.Key == "" || keyMatches(f.Key, r.FPR)) {
					is.RotationID, is.Action = r.ID, ActionRepoKey
					is.Params = map[string]string{"id": r.ID, "rev": fmt.Sprint(r.Rev)}
					need[r.ID] = true
					break
				}
			}
			if is.RotationID == "" {
				is.Detail += "; no key rotation Heimdall knows matches: if the vendor moved to a new key, add it on the apt keys page"
			}
			out.Issues = append(out.Issues, is)
		}
	}

	// Expired keys apt still uses.
	var expired, expiredIn []string
	for _, k := range out.Keyrings {
		if !used[k.Path] {
			continue
		}
		for _, key := range k.Keys {
			if !key.Expires.IsZero() && key.Expires.Before(now) {
				expired = append(expired, key.FPR+" (expired "+key.Expires.Format(time.DateOnly)+")")
				if !slices.Contains(expiredIn, k.Path) {
					expiredIn = append(expiredIn, k.Path)
				}
			}
		}
	}
	if len(expired) > 0 {
		out.Issues = append(out.Issues, Issue{Kind: KindExpired, Verdict: VerdictExpired, Keyrings: expiredIn,
			Title:  "Expired signing key in use",
			Detail: "apt rejects what these sign: " + strings.Join(expired, ", ") + "; the vendor's advisory has the new key"})
	}

	// Third-party sources that trust every global key.
	var unscoped []string
	for _, s := range out.Sources {
		if s.SignedBy == "" && !Distro(s.URI) && !slices.Contains(unscoped, s.URI) {
			unscoped = append(unscoped, s.URI)
		}
	}
	if len(unscoped) > 0 {
		out.Issues = append(out.Issues, Issue{Kind: KindUnscoped, Verdict: VerdictInfo, Sources: unscoped,
			Title:  "Third-party source without signed-by",
			Detail: "any key in apt's global keyrings can sign for " + strings.Join(unscoped, ", ") + "; signed-by limits each source to its own key"})
	}

	for id := range need {
		out.Rotations = append(out.Rotations, id)
	}
	slices.Sort(out.Rotations)
	slices.SortStableFunc(out.Issues, func(a, b Issue) int { return verdictRank[a.Verdict] - verdictRank[b.Verdict] })
	return out
}

func since(date string) string {
	if date == "" {
		return ""
	}
	return " on " + date
}
