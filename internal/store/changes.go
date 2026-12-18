// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/secret"
)

// Proposal status from a change-management tool (migration 0061,
// docs/integrations.md): per-org change-status tokens, and each
// proposal's newest state with the hosts it covers.

// Change states, as the tool reports them.
const (
	ChangeDrafted          = "drafted"
	ChangeAwaitingApproval = "awaiting_approval"
	ChangeApproved         = "approved"
	ChangeRunning          = "running"
	ChangeVerifying        = "verifying"
	ChangeDone             = "done"
	ChangeMismatch         = "mismatch"
	ChangeUnverified       = "unverified"
	ChangeFailed           = "failed"
	ChangeRolledBack       = "rolled_back"
	ChangeRejected         = "rejected"
	ChangeCancelled        = "cancelled"
	ChangeExpired          = "expired"
)

// ChangeStates are the valid states, in their usual order.
var ChangeStates = []string{ChangeDrafted, ChangeAwaitingApproval, ChangeApproved, ChangeRunning, ChangeVerifying,
	ChangeDone, ChangeMismatch, ChangeUnverified, ChangeFailed, ChangeRolledBack, ChangeRejected, ChangeCancelled, ChangeExpired}

// inFlightStates are a proposal that's still under way: drafted through
// verifying.
var inFlightStates = []string{ChangeDrafted, ChangeAwaitingApproval, ChangeApproved, ChangeRunning, ChangeVerifying}

// ChangeInFlight reports whether state is a proposal still under way.
func ChangeInFlight(state string) bool { return slices.Contains(inFlightStates, state) }

// ChangeToken is a change-status token (never the secret).
type ChangeToken struct {
	ID         int64
	OrgID      int64
	OrgSlug    string
	Name       string
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt time.Time
	RevokedAt  time.Time
}

// CreateChangeToken issues a change-status token for an org; the
// plaintext is returned once.
func (s *Store) CreateChangeToken(ctx context.Context, actor string, orgID int64, name string) (string, int64, error) {
	name, err := normalizeName("name", firstNonEmpty(name, "change-status"))
	if err != nil {
		return "", 0, err
	}
	token, hash := secret.NewToken(secret.ChangesPrefix)
	var id int64
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO change_tokens (org_id, name, token_hash, created_by) VALUES (?, ?, ?, ?) RETURNING id`,
			orgID, name, hash[:], actor).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, AuditEntry{Actor: actor, Action: "change_token.create", OrgID: orgID, Target: fmt.Sprint(id),
			Detail: map[string]any{"name": name}})
	})
	return token, id, err
}

// RevokeChangeToken revokes an org's change-status token.
func (s *Store) RevokeChangeToken(ctx context.Context, actor string, orgID, id int64, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE change_tokens SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL`,
			at.UTC().Format(timeLayout), id, orgID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return audit(ctx, tx, AuditEntry{Actor: actor, Action: "change_token.revoke", OrgID: orgID, Target: fmt.Sprint(id)})
	})
}

// ListChangeTokens lists every change-status token, newest first.
func (s *Store) ListChangeTokens(ctx context.Context) ([]ChangeToken, error) {
	rows, err := s.rd.QueryContext(ctx, `
		SELECT t.id, t.org_id, o.slug, t.name, t.created_by, t.created_at, t.last_used_at, t.revoked_at
		FROM change_tokens t JOIN organizations o ON o.id = t.org_id ORDER BY t.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChangeToken
	for rows.Next() {
		var t ChangeToken
		var created string
		var used, revoked sql.NullString
		if err := rows.Scan(&t.ID, &t.OrgID, &t.OrgSlug, &t.Name, &t.CreatedBy, &created, &used, &revoked); err != nil {
			return nil, err
		}
		t.CreatedAt, t.LastUsedAt, t.RevokedAt = parseTime(created), parseNullTime(used), parseNullTime(revoked)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ChangeTokenOrg resolves a live change-status token to its org (id and
// slug) and marks it used.
func (s *Store) ChangeTokenOrg(ctx context.Context, hash [32]byte, now time.Time) (int64, string, error) {
	var id, orgID int64
	var slug string
	var used sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT t.id, t.org_id, o.slug, t.last_used_at FROM change_tokens t JOIN organizations o ON o.id = t.org_id
		WHERE t.token_hash = ? AND t.revoked_at IS NULL`, hash[:]).Scan(&id, &orgID, &slug, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrNotFound
	}
	if err != nil {
		return 0, "", err
	}
	if now.Sub(parseNullTime(used)) > time.Minute {
		if _, err := s.db.ExecContext(ctx, `UPDATE change_tokens SET last_used_at = ? WHERE id = ?`, now.UTC().Format(timeLayout), id); err != nil {
			return 0, "", err
		}
	}
	return orgID, slug, nil
}

// ChangeReport is one state report from the tool, validated by the caller.
type ChangeReport struct {
	OrgID      int64
	ExtID      string
	Ref        string // "" when Heimdall didn't draft it
	Action     string // "" when Heimdall didn't originate it
	Operations []string
	Params     map[string]string
	ParamsKey  string
	HostIDs    []int64 // the hosts Heimdall knows, at least one
	State      string
	Auto       bool
	URL        string
	Detail     string
	At         time.Time
	// Source is where the state comes from: ChangeSourceTool ("" too) or
	// ChangeSourceAmp. A proposal's source never changes.
	Source string
	PRURL  string // an Amp thread's pull request, once known
}

// Proposal sources.
const (
	ChangeSourceTool = "tool"
	ChangeSourceAmp  = "amp"
)

// RecordChange stores a state report. A report older than the newest one
// stored for the proposal goes into its history only: the state never goes
// back. applied says whether it became the newest.
func (s *Store) RecordChange(ctx context.Context, r ChangeReport, now time.Time) (applied bool, err error) {
	if !slices.Contains(ChangeStates, r.State) || r.ExtID == "" || len(r.HostIDs) == 0 {
		return false, &ValidationError{"change", "invalid report"}
	}
	if r.Source == "" {
		r.Source = ChangeSourceTool
	}
	params, _ := json.Marshal(nonNilMap(r.Params))
	ops := []byte("[]")
	if len(r.Operations) > 0 {
		ops, _ = json.Marshal(r.Operations)
	}
	at := r.At.UTC().Format(timeLayout)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var id int64
		var cur, first, source string
		err := tx.QueryRowContext(ctx, `SELECT id, at, first_at, source FROM changes WHERE org_id = ? AND ext_id = ?`, r.OrgID, r.ExtID).Scan(&id, &cur, &first, &source)
		if err == nil && source != r.Source {
			return &ValidationError{"change", "that id is another source's proposal"}
		}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO changes (org_id, ext_id, ref, action, params_key, params, operations, state, auto, url, detail, at, first_at, received_at, source, pr_url)
				VALUES (?, ?, nullif(?, ''), nullif(?, ''), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, nullif(?, '')) RETURNING id`,
				r.OrgID, r.ExtID, r.Ref, r.Action, r.ParamsKey, string(params), string(ops), r.State, r.Auto, r.URL, r.Detail,
				at, at, now.UTC().Format(timeLayout), r.Source, r.PRURL).Scan(&id); err != nil {
				return err
			}
			applied = true
		case err != nil:
			return err
		default:
			if at < first {
				if _, err := tx.ExecContext(ctx, `UPDATE changes SET first_at = ? WHERE id = ?`, at, id); err != nil {
					return err
				}
			}
			if at >= cur {
				if _, err := tx.ExecContext(ctx, `
					UPDATE changes SET ref = coalesce(nullif(?, ''), ref), action = coalesce(nullif(?, ''), action),
					       params_key = ?, params = ?, operations = ?, state = ?, auto = ?, url = ?, detail = ?, at = ?, received_at = ?,
					       pr_url = coalesce(nullif(?, ''), pr_url)
					WHERE id = ?`, r.Ref, r.Action, r.ParamsKey, string(params), string(ops), r.State, r.Auto, r.URL, r.Detail, at,
					now.UTC().Format(timeLayout), r.PRURL, id); err != nil {
					return err
				}
				applied = true
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO change_events (change_id, state, at, detail) VALUES (?, ?, ?, ?)`,
			id, r.State, at, r.Detail); err != nil {
			return err
		}
		if !applied {
			return nil
		}
		// A final state is a change event on the activity feed (activity.go).
		var action string
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(action, '') FROM changes WHERE id = ?`, id).Scan(&action); err != nil {
			return err
		}
		if err := recordChangeActivity(ctx, tx, id, r, action); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM change_hosts WHERE change_id = ?`, id); err != nil {
			return err
		}
		for _, h := range r.HostIDs {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO change_hosts (change_id, host_id) VALUES (?, ?)`, id, h); err != nil {
				return err
			}
		}
		return nil
	})
	return applied, err
}

// ChangeHost is a host a proposal covers.
type ChangeHost struct {
	ID   int64
	Name string
}

// ChangeEvent is one state a proposal reported.
type ChangeEvent struct {
	State  string
	At     time.Time
	Detail string
}

// Change is a proposal's newest state.
type Change struct {
	ID         int64
	OrgID      int64
	OrgSlug    string
	ExtID      string
	Ref        string
	Action     string
	ParamsKey  string
	Params     map[string]string
	Operations []string
	State      string
	Auto       bool
	URL        string
	Detail     string
	At         time.Time
	FirstAt    time.Time
	ReceivedAt time.Time
	Hosts      []ChangeHost
	Events     []ChangeEvent // oldest first; only from ChangesForHost
	Source     string        // ChangeSourceTool or ChangeSourceAmp
	PRURL      string        // an Amp thread's pull request, once known
}

// IsAmp reports whether the proposal is a hand-off's Amp thread.
func (c Change) IsAmp() bool { return c.Source == ChangeSourceAmp }

// InFlight reports whether the proposal is still under way.
func (c Change) InFlight() bool { return ChangeInFlight(c.State) }

// HasHost reports whether the proposal covers the host.
func (c Change) HasHost(id int64) bool {
	return slices.ContainsFunc(c.Hosts, func(h ChangeHost) bool { return h.ID == id })
}

// Changes lists proposals whose state is newer than since, or that are
// still under way, newest first, at most limit.
func (s *Store) Changes(ctx context.Context, since time.Time, limit int) ([]Change, error) {
	q := `WHERE c.at >= ? OR c.state IN (` + placeholders(len(inFlightStates)) + `)`
	args := []any{since.UTC().Format(timeLayout)}
	for _, st := range inFlightStates {
		args = append(args, st)
	}
	return s.changes(ctx, q, limit, args...)
}

// ChangesForHost lists the host's proposals, newest first, at most limit,
// each with its history.
func (s *Store) ChangesForHost(ctx context.Context, hostID int64, limit int) ([]Change, error) {
	cs, err := s.changes(ctx, `WHERE c.id IN (SELECT change_id FROM change_hosts WHERE host_id = ?)`, limit, hostID)
	if err != nil || len(cs) == 0 {
		return cs, err
	}
	idx := map[int64]int{}
	ids := make([]any, len(cs))
	for i, c := range cs {
		idx[c.ID], ids[i] = i, c.ID
	}
	rows, err := s.rd.QueryContext(ctx, `SELECT change_id, state, at, detail FROM change_events WHERE change_id IN (`+
		placeholders(len(ids))+`) ORDER BY at, rowid`, ids...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var e ChangeEvent
		var at string
		if err := rows.Scan(&id, &e.State, &at, &e.Detail); err != nil {
			return nil, err
		}
		e.At = parseTime(at)
		cs[idx[id]].Events = append(cs[idx[id]].Events, e)
	}
	return cs, rows.Err()
}

func (s *Store) changes(ctx context.Context, where string, limit int, args ...any) ([]Change, error) {
	rows, err := s.rd.QueryContext(ctx, `
		SELECT c.id, c.org_id, o.slug, c.ext_id, coalesce(c.ref, ''), coalesce(c.action, ''), c.params_key, c.params, c.operations,
		       c.state, c.auto, c.url, c.detail, c.at, c.first_at, c.received_at, c.source, coalesce(c.pr_url, ''),
		       (SELECT json_group_array(json_array(h.id, h.name)) FROM change_hosts ch JOIN hosts h ON h.id = ch.host_id WHERE ch.change_id = c.id)
		FROM changes c JOIN organizations o ON o.id = c.org_id `+where+` ORDER BY c.at DESC, c.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var params, ops, at, first, recv, hosts string
		if err := rows.Scan(&c.ID, &c.OrgID, &c.OrgSlug, &c.ExtID, &c.Ref, &c.Action, &c.ParamsKey, &params, &ops,
			&c.State, &c.Auto, &c.URL, &c.Detail, &at, &first, &recv, &c.Source, &c.PRURL, &hosts); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(params), &c.Params)
		json.Unmarshal([]byte(ops), &c.Operations)
		c.At, c.FirstAt, c.ReceivedAt = parseTime(at), parseTime(first), parseTime(recv)
		var hs [][2]any
		json.Unmarshal([]byte(hosts), &hs)
		for _, h := range hs {
			id, _ := h[0].(float64)
			name, _ := h[1].(string)
			c.Hosts = append(c.Hosts, ChangeHost{ID: int64(id), Name: name})
		}
		slices.SortFunc(c.Hosts, func(a, b ChangeHost) int { return strings.Compare(a.Name, b.Name) })
		out = append(out, c)
	}
	return out, rows.Err()
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// ChangeParamsKey is a proposal's params in canonical form, for matching
// a reported proposal to the link that drafted it: sorted, URL-encoded,
// without ref (the link's own id) and hosts (matched one by one).
func ChangeParamsKey(params map[string]string) string {
	v := url.Values{}
	for k, val := range params {
		if k != "ref" && k != "hosts" {
			v.Set(k, val)
		}
	}
	return v.Encode()
}
