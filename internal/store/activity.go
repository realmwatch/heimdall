// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/snapshot"
)

// Activity (migration 0068, docs/activity.md): what happened on hosts.
// Ingest records updates, reboot and collector events as it stores each
// report (SaveReport), RecordChange a proposal reaching a final state,
// and the silence check offline and back (RecordActivity).

// ActivityRetention is how long events are kept (PruneActivity).
const ActivityRetention = 90 * 24 * time.Hour

// ActivityEvent is one stored event.
type ActivityEvent struct {
	ID        int64
	OrgID     int64
	Org       string
	HostID    int64  // 0 for a change event, which names its hosts in Data
	Host      string // "" for a change event
	Kind      string
	At        time.Time // when it happened, as far as the hub knows
	CreatedAt time.Time // when the hub recorded it
	Data      activity.Data
}

// Event is the stored event as an activity.Event.
func (e ActivityEvent) Event() activity.Event { return activity.Event{Kind: e.Kind, Data: e.Data} }

// Title is the event's one-line title.
func (e ActivityEvent) Title() string { return e.Event().Title(e.Host) }

// NewActivity is an event to record.
type NewActivity struct {
	OrgID  int64
	HostID int64 // 0 for a change event
	Kind   string
	At     time.Time
	Data   activity.Data
	// Dedupe, when set, keeps the event to one row however often it's
	// recorded (a retried check, a repeated report).
	Dedupe string
}

// RecordActivity stores events. One whose Dedupe is already stored is
// skipped.
func (s *Store) RecordActivity(ctx context.Context, events ...NewActivity) error {
	if len(events) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, e := range events {
			if err := addActivity(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// addActivity stores one event. ON CONFLICT, not INSERT OR IGNORE: the
// latter would also skip a CHECK failure (an unknown kind) silently.
func addActivity(ctx context.Context, tx *sql.Tx, e NewActivity) error {
	if !slices.Contains(activity.Kinds, e.Kind) {
		return &ValidationError{"kind", fmt.Sprintf("unknown activity kind %q", e.Kind)}
	}
	data, err := json.Marshal(e.Data)
	if err != nil {
		return err
	}
	var host, dedupe any
	if e.HostID != 0 {
		host = e.HostID
	}
	if e.Dedupe != "" {
		dedupe = e.Dedupe
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO activity_events (org_id, host_id, kind, at, data, dedupe) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (dedupe) DO NOTHING`,
		e.OrgID, host, e.Kind, e.At.UTC().Format(timeLayout), string(data), dedupe)
	if err != nil {
		return fmt.Errorf("activity %s: %w", e.Kind, err)
	}
	return nil
}

// ActivityFilter selects events.
type ActivityFilter struct {
	Scope Scope    // only orgs it can view
	Org   string   // one org's slug ("" for all)
	Host  string   // one host's name ("" for all); a change event matches any host it covers
	Kinds []string // these kinds only (none: every kind)
	Since time.Time
	// Cursor: the events recorded after AfterID, oldest first (the
	// activity notification's). Otherwise newest first.
	Cursor  bool
	AfterID int64
	Limit   int // 0: 100
}

// Activity lists events.
func (s *Store) Activity(ctx context.Context, f ActivityFilter) ([]ActivityEvent, error) {
	var where []string
	var args []any
	if !f.Scope.Admin {
		var ids []any
		for id := range f.Scope.Orgs {
			if f.Scope.CanView(id) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			return nil, nil
		}
		where = append(where, "a.org_id IN ("+placeholders(len(ids))+")")
		args = append(args, ids...)
	}
	if f.Org != "" {
		where = append(where, "o.slug = ?")
		args = append(args, f.Org)
	}
	if f.Host != "" {
		where = append(where, `(h.name = ? OR (a.kind = 'change' AND EXISTS (
			SELECT 1 FROM json_each(a.data, '$.host_ids') j JOIN hosts ch ON ch.id = j.value
			WHERE ch.name = ? AND ch.org_id = a.org_id)))`)
		args = append(args, f.Host, f.Host)
	}
	if len(f.Kinds) > 0 {
		where = append(where, "a.kind IN ("+placeholders(len(f.Kinds))+")")
		for _, k := range f.Kinds {
			args = append(args, k)
		}
	}
	if !f.Since.IsZero() {
		where = append(where, "a.at >= ?")
		args = append(args, f.Since.UTC().Format(timeLayout))
	}
	order := "a.at DESC, a.id DESC"
	if f.Cursor {
		where = append(where, "a.id > ?")
		args = append(args, f.AfterID)
		order = "a.id"
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT a.id, a.org_id, o.slug, coalesce(a.host_id, 0), coalesce(h.name, ''), a.kind, a.at, a.created_at, a.data
		FROM activity_events a JOIN organizations o ON o.id = a.org_id LEFT JOIN hosts h ON h.id = a.host_id`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY " + order + " LIMIT ?"
	args = append(args, limit)
	rows, err := s.rd.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActivityEvent
	for rows.Next() {
		var e ActivityEvent
		var at, created, data string
		if err := rows.Scan(&e.ID, &e.OrgID, &e.Org, &e.HostID, &e.Host, &e.Kind, &at, &created, &data); err != nil {
			return nil, err
		}
		e.At, e.CreatedAt = parseTime(at), parseTime(created)
		if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
			return nil, fmt.Errorf("activity %d: %w", e.ID, err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MaxActivityID is the newest event's ID (0 if none).
func (s *Store) MaxActivityID(ctx context.Context) (int64, error) {
	var id int64
	err := s.rd.QueryRowContext(ctx, `SELECT coalesce(max(id), 0) FROM activity_events`).Scan(&id)
	return id, err
}

// PruneActivity deletes events that happened before before.
func (s *Store) PruneActivity(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM activity_events WHERE at < ?`, before.UTC().Format(timeLayout))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// reportState is what a report says about its host, for activity.
func reportState(snap *snapshot.Snapshot) activity.State {
	return activity.State{
		CollectedAt:    snap.CollectedAt,
		Uptime:         snap.UptimeSeconds,
		UptimeKnown:    !slices.Contains(snap.Unavailable, "uptime"),
		Kernel:         snap.Kernel.Release,
		Collector:      snap.Collector.Version,
		RebootRequired: snap.RebootRequired,
	}
}

// previousReport is the host's newest report before this one: its latest
// snapshot, with the collected time and uptime of a newer heartbeat of
// it if there is one. pm is the snapshot's package manager.
func previousReport(ctx context.Context, tx *sql.Tx, snapshotID int64) (st activity.State, pm string, err error) {
	var collected string
	var uptime, reboot sql.NullInt64
	var kernel, collector, manager sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT collected_at, uptime_seconds, kernel, collector_version, reboot_required, package_manager
		FROM snapshots WHERE id = ?`, snapshotID).Scan(&collected, &uptime, &kernel, &collector, &reboot, &manager)
	if err != nil {
		return st, "", err
	}
	st = activity.State{CollectedAt: parseTime(collected), Uptime: uptime.Int64, UptimeKnown: uptime.Valid,
		Kernel: kernel.String, Collector: collector.String}
	if reboot.Valid {
		b := reboot.Int64 == 1
		st.RebootRequired = &b
	}
	var hbCollected string
	var hbUptime sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT collected_at, uptime_seconds FROM heartbeats WHERE snapshot_id = ? ORDER BY id DESC LIMIT 1`,
		snapshotID).Scan(&hbCollected, &hbUptime)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		err = nil
	case err != nil:
		return st, "", err
	default:
		if t := parseTime(hbCollected); t.After(st.CollectedAt) {
			st.CollectedAt, st.Uptime, st.UptimeKnown = t, hbUptime.Int64, hbUptime.Valid
		}
	}
	return st, manager.String, nil
}

// snapshotActivityPackages loads a snapshot's packages for activity.Derive.
func snapshotActivityPackages(ctx context.Context, tx *sql.Tx, snapshotID int64) ([]activity.Package, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, arch, version, pending_security FROM packages WHERE snapshot_id = ?`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activity.Package
	for rows.Next() {
		var p activity.Package
		var sec int64
		if err := rows.Scan(&p.Name, &p.Arch, &p.Version, &sec); err != nil {
			return nil, err
		}
		p.PendingSecurity = sec == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

// recordReportActivity stores what changed since the host's previous
// report (prevID, its latest snapshot; 0 for a first report, which has
// nothing to compare). changed: the report is a new snapshot.
func recordReportActivity(ctx context.Context, tx *sql.Tx, n NewSnapshot, prevID int64, prev activity.State, pm string, changed bool) error {
	if prevID == 0 {
		return nil
	}
	var prevPkgs, nextPkgs []activity.Package
	if changed {
		var err error
		if prevPkgs, err = snapshotActivityPackages(ctx, tx, prevID); err != nil {
			return err
		}
		nextPkgs = make([]activity.Package, len(n.Snapshot.Packages))
		for i, p := range n.Snapshot.Packages {
			nextPkgs[i] = activity.Package{Name: p.Name, Arch: p.Arch, Version: p.Version}
		}
	}
	for _, e := range activity.Derive(activity.Scheme(pm), prev, reportState(n.Snapshot), prevPkgs, nextPkgs, changed) {
		if err := addActivity(ctx, tx, NewActivity{OrgID: n.Host.OrgID, HostID: n.Host.ID, Kind: e.Kind,
			At: n.ReceivedAt, Data: e.Data}); err != nil {
			return err
		}
	}
	return nil
}

// recordChangeActivity stores a change event when a proposal reaches a
// final state, once per proposal and state.
func recordChangeActivity(ctx context.Context, tx *sql.Tx, changeID int64, r ChangeReport, action string) error {
	if !slices.Contains(activity.FinalChangeStates, r.State) {
		return nil
	}
	ids := slices.Clone(r.HostIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM hosts WHERE id IN (`+placeholders(len(ids))+`) ORDER BY name`, args...)
	if err != nil {
		return err
	}
	var names []string
	var known []int64
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		names, known = append(names, name), append(known, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	detail := r.Detail
	if r := []rune(detail); len(r) > 500 {
		detail = string(r[:500]) + "…"
	}
	return addActivity(ctx, tx, NewActivity{OrgID: r.OrgID, Kind: activity.KindChange, At: r.At,
		Dedupe: fmt.Sprintf("change:%d:%s", changeID, r.State),
		Data: activity.Data{ExtID: r.ExtID, Action: action, State: r.State, URL: r.URL, Detail: detail,
			Source: r.Source, Hosts: names, HostIDs: known}})
}
