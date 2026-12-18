// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/netx"
)

// AptKey is one primary key in an apt keyring: its full v4 fingerprint
// (40 uppercase hex) and when it expires (zero: never).
type AptKey struct {
	FPR     string    `json:"fpr"`
	Expires time.Time `json:"expires,omitzero"`
}

// AptKeyring is a keyring file apt trusts or a source names ("inline:<file>"
// for a deb822 source's inline key). Unreadable: the collector couldn't
// read it (permissions, or no gpg), so its keys aren't known.
type AptKeyring struct {
	Path       string   `json:"path"`
	Keys       []AptKey `json:"keys"`
	Unreadable bool     `json:"unreadable,omitempty"`
}

// AptSource is one enabled "deb" source: the file it's in (relative to
// /etc/apt), its URI, suite and components, and its signed-by: keyring
// paths, "inline", "fpr:<FPR>,..." or "" for none (every key in apt's
// global keyrings).
type AptSource struct {
	File       string   `json:"file"`
	URI        string   `json:"uri"`
	Suite      string   `json:"suite"`
	Components []string `json:"components,omitempty"`
	SignedBy   string   `json:"signed_by,omitempty"`
}

// HostAptTrust is what a host's collector said about which keys apt
// trusts for which source (X-Heimdall-Apt-Trust, collector 0.5.59 on).
type HostAptTrust struct {
	Keyrings []AptKeyring `json:"keyrings"`
	Sources  []AptSource  `json:"sources"`
	SeenAt   time.Time    `json:"-"`
}

// Caps on what's stored per host.
const (
	MaxAptKeyrings = 60
	MaxAptKeys     = 25
	MaxAptSources  = 120
	MaxAptAuth     = 50
)

// SetHostAptTrust records a host's apt trust, replacing the last.
func (s *Store) SetHostAptTrust(ctx context.Context, hostID int64, t HostAptTrust, at time.Time) error {
	if t.Keyrings == nil {
		t.Keyrings = []AptKeyring{}
	}
	if t.Sources == nil {
		t.Sources = []AptSource{}
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO host_apt_trust (host_id, state, seen_at) VALUES (?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET state = excluded.state, seen_at = excluded.seen_at`,
		hostID, string(b), at.UTC().Format(timeLayout))
	return err
}

// HostAptTrusts is every host's apt trust, by host ID; hosts whose
// collector never reported it are absent.
func (s *Store) HostAptTrusts(ctx context.Context) (map[int64]HostAptTrust, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT host_id, state, seen_at FROM host_apt_trust`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]HostAptTrust{}
	for rows.Next() {
		var id int64
		var state, at string
		if err := rows.Scan(&id, &state, &at); err != nil {
			return nil, err
		}
		var t HostAptTrust
		if err := json.Unmarshal([]byte(state), &t); err != nil {
			continue
		}
		t.SeenAt = parseTime(at)
		out[id] = t
	}
	return out, rows.Err()
}

// AptAuthErrors are the authentication failures apt reports for a
// repository: a key it doesn't have (gpgv's NO_PUBKEY, sqv's "Missing
// key"), an expired key, a bad signature.
var AptAuthErrors = []string{"NO_PUBKEY", "MISSING_KEY", "EXPKEYSIG", "BADSIG"}

// AptAuthFailure is one repository apt couldn't authenticate on a host's
// last refresh: Key is the key ID (16 hex) or fingerprint (40 hex) apt
// named, "" when it named none.
type AptAuthFailure struct {
	URI   string    `json:"uri"`
	Suite string    `json:"suite,omitempty"`
	Error string    `json:"error"`
	Key   string    `json:"key,omitempty"`
	At    time.Time `json:"at"`
}

// HostAptAuth is a host's last reported apt authentication failures
// (none: its last refresh authenticated every repository).
type HostAptAuth struct {
	Failures []AptAuthFailure `json:"failures"`
	At       time.Time        `json:"at"`
}

// SetHostAptAuth records a host's apt authentication failures as of at,
// unless a newer report is already recorded: the newest wins, and an
// empty list clears them. It reports whether it recorded it.
func (s *Store) SetHostAptAuth(ctx context.Context, hostID int64, failures []AptAuthFailure, at time.Time) (bool, error) {
	if failures == nil {
		failures = []AptAuthFailure{}
	}
	b, err := json.Marshal(failures)
	if err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO host_apt_auth (host_id, failures, at) VALUES (?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET failures = excluded.failures, at = excluded.at
		WHERE excluded.at >= host_apt_auth.at`,
		hostID, string(b), at.UTC().Format(timeLayout))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// HostAptAuths is every host's last reported apt authentication failures,
// by host ID (absent: never reported).
func (s *Store) HostAptAuths(ctx context.Context) (map[int64]HostAptAuth, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT host_id, failures, at FROM host_apt_auth`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]HostAptAuth{}
	for rows.Next() {
		var id int64
		var f, at string
		if err := rows.Scan(&id, &f, &at); err != nil {
			return nil, err
		}
		var a HostAptAuth
		if err := json.Unmarshal([]byte(f), &a.Failures); err != nil {
			continue
		}
		a.At = parseTime(at)
		out[id] = a
	}
	return out, rows.Err()
}

// AptKeyRotation is a repository whose vendor rotated (or lost) its
// signing key: sources under RepoURIPrefix need FPR, fetched from KeyURL
// into KeyringPath, and must stop trusting CompromisedFPRs. A
// change-management tool fetches it by ID (the MCP apt_key_rotation tool)
// and acts on it only at the current Rev. Built-in ones ship with
// Heimdall; admins add the rest.
type AptKeyRotation struct {
	ID                string    `json:"id"`
	Rev               int       `json:"rev"`
	RepoURIPrefix     string    `json:"repo_uri_prefix"`
	KeyURL            string    `json:"key_url"`
	FPR               string    `json:"fpr"`
	CompromisedFPRs   []string  `json:"compromised_fprs"`
	KeyringPath       string    `json:"keyring_path"`
	RegistrableDomain string    `json:"registrable_domain"`
	AdvisoryURLs      []string  `json:"advisory_urls"`
	IncidentDate      string    `json:"incident_date"` // YYYY-MM-DD, "" unknown
	Builtin           bool      `json:"builtin"`
	CreatedBy         string    `json:"created_by"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// KeyID is the rotation's key ID: the fingerprint's last 16 hex digits,
// what gpgv's NO_PUBKEY names.
func (r AptKeyRotation) KeyID() string {
	if len(r.FPR) < 16 {
		return r.FPR
	}
	return r.FPR[len(r.FPR)-16:]
}

// Incident is IncidentDate as a time (zero: unknown).
func (r AptKeyRotation) Incident() time.Time {
	t, _ := time.Parse(time.DateOnly, r.IncidentDate)
	return t
}

// BuiltinAptKeyRotations ship with Heimdall: they're always present and
// can't be edited. Vendor facts only, from each vendor's advisory.
var BuiltinAptKeyRotations = []AptKeyRotation{{
	ID: "redis-2026-12", Rev: 1,
	RepoURIPrefix:   "https://packages.redis.io/deb",
	KeyURL:          "https://packages.redis.io/keys/deb",
	FPR:             "7D18B3118601AE8E7164060C1DAFBC586C45B649",
	CompromisedFPRs: []string{"54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C"},
	KeyringPath:     "/usr/share/keyrings/redis-archive-keyring.gpg",
	AdvisoryURLs: []string{
		"https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/",
		"https://redis.io/blog/security-incident-redis-development-systems-122026/",
	},
	IncidentDate: "2026-12-14",
	Builtin:      true, CreatedBy: "heimdall",
	CreatedAt: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC),
	UpdatedAt: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC),
}}

var (
	rotationIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	fprRe         = regexp.MustCompile(`^[0-9A-F]{40}$`)
	keyringFileRe = regexp.MustCompile(`^[A-Za-z0-9._-]+\.(gpg|asc)$`)
	dateRe        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// MaxAptKeyRotations caps the admin-added rotations.
const MaxAptKeyRotations = 100

func init() {
	for i := range BuiltinAptKeyRotations {
		if err := ValidateAptKeyRotation(&BuiltinAptKeyRotations[i]); err != nil {
			panic("built-in apt key rotation: " + err.Error())
		}
	}
}

// httpsURL parses u as an https URL with a host, no user, query or
// fragment.
func httpsURL(field, u string) (*url.URL, error) {
	p, err := url.Parse(u)
	if len(u) > 512 || err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || p.Port() != "" ||
		strings.ContainsAny(u, " \t\n\"'<>\\`") {
		return nil, &ValidationError{field, "an https URL (no port, query or fragment)"}
	}
	return p, nil
}

// ValidateAptKeyRotation checks a rotation and normalizes it: uppercase
// fingerprints, no trailing slash on the repository, and its registrable
// domain, which the repository's and the key URL's hosts must both be in.
func ValidateAptKeyRotation(r *AptKeyRotation) error {
	if !rotationIDRe.MatchString(r.ID) {
		return &ValidationError{"id", "2-63 lowercase letters, digits and dashes"}
	}
	r.RepoURIPrefix = strings.TrimRight(strings.TrimSpace(r.RepoURIPrefix), "/")
	repo, err := httpsURL("repo_uri_prefix", r.RepoURIPrefix)
	if err != nil {
		return err
	}
	r.KeyURL = strings.TrimSpace(r.KeyURL)
	key, err := httpsURL("key_url", r.KeyURL)
	if err != nil {
		return err
	}
	dom := netx.Registrable(repo.Hostname())
	if dom == "" || !strings.Contains(dom, ".") {
		return &ValidationError{"repo_uri_prefix", "its host has no registrable domain"}
	}
	in := func(h string) bool { h = strings.ToLower(h); return h == dom || strings.HasSuffix(h, "."+dom) }
	if !in(repo.Hostname()) || !in(key.Hostname()) {
		return &ValidationError{"key_url", "must be on the repository's own domain (" + dom + ")"}
	}
	r.RegistrableDomain = dom
	r.FPR = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(r.FPR), " ", ""))
	if !fprRe.MatchString(r.FPR) {
		return &ValidationError{"fpr", "the key's full fingerprint: 40 hex digits"}
	}
	var comp []string
	for _, c := range r.CompromisedFPRs {
		c = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(c), " ", ""))
		if c == "" {
			continue
		}
		if !fprRe.MatchString(c) {
			return &ValidationError{"compromised_fprs", "full fingerprints: 40 hex digits each"}
		}
		if c == r.FPR {
			return &ValidationError{"compromised_fprs", "can't include the new key"}
		}
		if !slices.Contains(comp, c) {
			comp = append(comp, c)
		}
	}
	if len(comp) > 10 {
		return &ValidationError{"compromised_fprs", "at most 10"}
	}
	r.CompromisedFPRs = comp
	if r.CompromisedFPRs == nil {
		r.CompromisedFPRs = []string{}
	}
	r.KeyringPath = strings.TrimSpace(r.KeyringPath)
	base, ok := strings.CutPrefix(r.KeyringPath, "/usr/share/keyrings/")
	if !ok {
		base, ok = strings.CutPrefix(r.KeyringPath, "/etc/apt/keyrings/")
	}
	if !ok || !keyringFileRe.MatchString(base) || strings.Contains(base, "..") {
		return &ValidationError{"keyring_path", "a file in /usr/share/keyrings/ or /etc/apt/keyrings/ ending .gpg or .asc"}
	}
	var adv []string
	for _, a := range r.AdvisoryURLs {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if _, err := url.Parse(a); err != nil || !strings.HasPrefix(a, "https://") || len(a) > 512 || strings.ContainsAny(a, " \t\n\"'<>\\`") {
			return &ValidationError{"advisory_urls", "https URLs"}
		}
		adv = append(adv, a)
	}
	if len(adv) > 5 {
		return &ValidationError{"advisory_urls", "at most 5"}
	}
	if adv == nil {
		adv = []string{}
	}
	r.AdvisoryURLs = adv
	r.IncidentDate = strings.TrimSpace(r.IncidentDate)
	if r.IncidentDate != "" {
		if _, err := time.Parse(time.DateOnly, r.IncidentDate); err != nil || !dateRe.MatchString(r.IncidentDate) {
			return &ValidationError{"incident_date", "a date like 2026-12-14"}
		}
	}
	return nil
}

// AptKeyRotations is every rotation: the built-in ones, then admins', by
// ID.
func (s *Store) AptKeyRotations(ctx context.Context) ([]AptKeyRotation, error) {
	out := slices.Clone(BuiltinAptKeyRotations)
	rows, err := s.rd.QueryContext(ctx, `SELECT id, rev, repo_uri_prefix, key_url, fpr, compromised_fprs, keyring_path, registrable_domain,
		advisory_urls, incident_date, created_by, created_at, updated_at FROM apt_key_rotations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r AptKeyRotation
		var comp, adv, created, updated string
		if err := rows.Scan(&r.ID, &r.Rev, &r.RepoURIPrefix, &r.KeyURL, &r.FPR, &comp, &r.KeyringPath, &r.RegistrableDomain,
			&adv, &r.IncidentDate, &r.CreatedBy, &created, &updated); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(comp), &r.CompromisedFPRs) != nil || json.Unmarshal([]byte(adv), &r.AdvisoryURLs) != nil {
			continue
		}
		r.CreatedAt, r.UpdatedAt = parseTime(created), parseTime(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AptKeyRotationByID is one rotation, or ErrNotFound.
func (s *Store) AptKeyRotationByID(ctx context.Context, id string) (AptKeyRotation, error) {
	all, err := s.AptKeyRotations(ctx)
	if err != nil {
		return AptKeyRotation{}, err
	}
	for _, r := range all {
		if r.ID == id {
			return r, nil
		}
	}
	return AptKeyRotation{}, ErrNotFound
}

// SaveAptKeyRotation adds a rotation (rev 1) or edits one (rev + 1, only
// when something changed), audited with the whole definition. Built-in
// ones can't be added over or edited.
func (s *Store) SaveAptKeyRotation(ctx context.Context, actor string, r AptKeyRotation, now time.Time) (AptKeyRotation, error) {
	if err := ValidateAptKeyRotation(&r); err != nil {
		return r, err
	}
	if slices.ContainsFunc(BuiltinAptKeyRotations, func(b AptKeyRotation) bool { return b.ID == r.ID }) {
		return r, &ValidationError{"id", "a built-in rotation can't be changed"}
	}
	r.Builtin = false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var old AptKeyRotation
		var comp, adv, created string
		err := tx.QueryRowContext(ctx, `SELECT rev, repo_uri_prefix, key_url, fpr, compromised_fprs, keyring_path, advisory_urls, incident_date, created_by, created_at
			FROM apt_key_rotations WHERE id = ?`, r.ID).Scan(&old.Rev, &old.RepoURIPrefix, &old.KeyURL, &old.FPR, &comp, &old.KeyringPath, &adv, &old.IncidentDate, &old.CreatedBy, &created)
		action := "apt_key_rotation.edit"
		switch {
		case errors.Is(err, sql.ErrNoRows):
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM apt_key_rotations`).Scan(&n); err != nil {
				return err
			}
			if n >= MaxAptKeyRotations {
				return &ValidationError{"id", fmt.Sprintf("at most %d rotations", MaxAptKeyRotations)}
			}
			r.Rev, r.CreatedBy, r.CreatedAt, action = 1, actor, now.UTC(), "apt_key_rotation.add"
		case err != nil:
			return err
		default:
			json.Unmarshal([]byte(comp), &old.CompromisedFPRs)
			json.Unmarshal([]byte(adv), &old.AdvisoryURLs)
			r.CreatedBy, r.CreatedAt = old.CreatedBy, parseTime(created)
			if old.RepoURIPrefix == r.RepoURIPrefix && old.KeyURL == r.KeyURL && old.FPR == r.FPR && slices.Equal(old.CompromisedFPRs, r.CompromisedFPRs) &&
				old.KeyringPath == r.KeyringPath && slices.Equal(old.AdvisoryURLs, r.AdvisoryURLs) && old.IncidentDate == r.IncidentDate {
				r.Rev = old.Rev
				return errUnchanged
			}
			r.Rev = old.Rev + 1
		}
		r.UpdatedAt = now.UTC()
		compJ, _ := json.Marshal(r.CompromisedFPRs)
		advJ, _ := json.Marshal(r.AdvisoryURLs)
		if _, err := tx.ExecContext(ctx, `INSERT INTO apt_key_rotations (id, rev, repo_uri_prefix, key_url, fpr, compromised_fprs, keyring_path,
			registrable_domain, advisory_urls, incident_date, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET rev = excluded.rev, repo_uri_prefix = excluded.repo_uri_prefix, key_url = excluded.key_url,
			fpr = excluded.fpr, compromised_fprs = excluded.compromised_fprs, keyring_path = excluded.keyring_path,
			registrable_domain = excluded.registrable_domain, advisory_urls = excluded.advisory_urls, incident_date = excluded.incident_date,
			updated_at = excluded.updated_at`,
			r.ID, r.Rev, r.RepoURIPrefix, r.KeyURL, r.FPR, string(compJ), r.KeyringPath, r.RegistrableDomain, string(advJ), r.IncidentDate,
			r.CreatedBy, r.CreatedAt.Format(timeLayout), r.UpdatedAt.Format(timeLayout)); err != nil {
			return err
		}
		return audit(ctx, tx, AuditEntry{Actor: actor, Action: action, Target: r.ID, Detail: rotationDetail(r)})
	})
	if errors.Is(err, errUnchanged) {
		return s.AptKeyRotationByID(ctx, r.ID)
	}
	return r, err
}

var errUnchanged = errors.New("unchanged")

func rotationDetail(r AptKeyRotation) map[string]any {
	return map[string]any{"rev": r.Rev, "repo_uri_prefix": r.RepoURIPrefix, "key_url": r.KeyURL, "fpr": r.FPR,
		"compromised_fprs": r.CompromisedFPRs, "keyring_path": r.KeyringPath, "advisory_urls": r.AdvisoryURLs, "incident_date": r.IncidentDate}
}

// DeleteAptKeyRotation removes an admin-added rotation, audited.
func (s *Store) DeleteAptKeyRotation(ctx context.Context, actor, id string) error {
	if slices.ContainsFunc(BuiltinAptKeyRotations, func(b AptKeyRotation) bool { return b.ID == id }) {
		return &ValidationError{"id", "a built-in rotation can't be removed"}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM apt_key_rotations WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return audit(ctx, tx, AuditEntry{Actor: actor, Action: "apt_key_rotation.remove", Target: id})
	})
}
