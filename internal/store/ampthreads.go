// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/realmwatch/heimdall/internal/handoff"
)

// Hand-offs' Amp threads (migration 0062, internal/amptrack): each thread
// is followed until its agent is done, and shows as a proposal (source
// "amp", id "amp:<thread ID>") with the pull request it opened.

// AmpThreadUntracked is a thread the hub stopped following before it was
// done: the key that started it is gone, or Amp refused it.
const AmpThreadUntracked = "untracked"

// AmpThread is a hand-off's Amp thread.
type AmpThread struct {
	ID         int64
	ThreadID   string // T-…
	URL        string // its page on Amp
	OrgID      int64
	HostID     int64   // the site's host
	HostIDs    []int64 // every site's host on the hand-off, HostID first
	SiteRoot   string
	Repo       string
	Kind       string // security or php
	RequestID  string
	Agent      string
	StartedBy  string
	UserID     int64 // whose own key started it, 0 for the service account
	Personal   bool
	StartedAt  time.Time
	NextPollAt time.Time
	Polls      int
	State      string // Amp's agent state, "" before it reports one, or AmpThreadUntracked
	PRURL      string
	FinishedAt time.Time
}

// AmpChangeID is the proposal id an Amp thread shows as.
func AmpChangeID(threadID string) string { return "amp:" + threadID }

// AmpChangeAction is the action an Amp hand-off shows as:
// handoff.security or handoff.php.
func AmpChangeAction(kind string) string { return "handoff." + kind }

// AddAmpThread records a thread a hand-off just started, and shows it as
// a running proposal.
func (s *Store) AddAmpThread(ctx context.Context, t AmpThread) (int64, error) {
	if t.ThreadID == "" || t.OrgID == 0 || t.HostID == 0 {
		return 0, &ValidationError{"thread", "invalid thread"}
	}
	if len(t.HostIDs) == 0 {
		t.HostIDs = []int64{t.HostID}
	}
	if t.URL == "" {
		t.URL = handoff.ThreadURL(t.ThreadID)
	}
	hosts, _ := json.Marshal(t.HostIDs)
	var user any
	if t.UserID > 0 {
		user = t.UserID
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO amp_threads (thread_id, org_id, host_id, host_ids, site_root, repo, kind, request_id, agent, started_by,
		                         user_id, personal, started_at, next_poll_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		t.ThreadID, t.OrgID, t.HostID, string(hosts), t.SiteRoot, t.Repo, t.Kind, t.RequestID, t.Agent, t.StartedBy,
		user, t.Personal, t.StartedAt.UTC().Format(timeLayout), t.NextPollAt.UTC().Format(timeLayout)).Scan(&id)
	if err != nil {
		return 0, err
	}
	_, err = s.RecordChange(ctx, ChangeReport{OrgID: t.OrgID, ExtID: AmpChangeID(t.ThreadID), Action: AmpChangeAction(t.Kind),
		HostIDs: t.HostIDs, State: ChangeRunning, URL: t.URL, Detail: "Amp thread started", At: t.StartedAt,
		Source: ChangeSourceAmp, Params: map[string]string{}}, t.StartedAt)
	return id, err
}

const ampThreadCols = `id, thread_id, org_id, coalesce(host_id, 0), host_ids, site_root, repo, kind, request_id, agent, started_by,
	coalesce(user_id, 0), personal, started_at, next_poll_at, polls, state, coalesce(pr_url, ''), finished_at`

func scanAmpThread(row interface{ Scan(...any) error }) (AmpThread, error) {
	var t AmpThread
	var hosts, started, next string
	var finished sql.NullString
	err := row.Scan(&t.ID, &t.ThreadID, &t.OrgID, &t.HostID, &hosts, &t.SiteRoot, &t.Repo, &t.Kind, &t.RequestID, &t.Agent,
		&t.StartedBy, &t.UserID, &t.Personal, &started, &next, &t.Polls, &t.State, &t.PRURL, &finished)
	if err != nil {
		return t, err
	}
	json.Unmarshal([]byte(hosts), &t.HostIDs)
	t.URL = handoff.ThreadURL(t.ThreadID)
	t.StartedAt, t.NextPollAt, t.FinishedAt = parseTime(started), parseTime(next), parseNullTime(finished)
	return t, nil
}

// DueAmpThreads lists threads still being followed whose next poll is
// due, oldest poll first, at most limit.
func (s *Store) DueAmpThreads(ctx context.Context, now time.Time, limit int) ([]AmpThread, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT `+ampThreadCols+` FROM amp_threads
		WHERE finished_at IS NULL AND next_poll_at <= ? ORDER BY next_poll_at, id LIMIT ?`, now.UTC().Format(timeLayout), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AmpThread
	for rows.Next() {
		t, err := scanAmpThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AmpThreadsForSite lists a site's threads, newest first, at most limit.
func (s *Store) AmpThreadsForSite(ctx context.Context, hostID int64, root string, limit int) ([]AmpThread, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT `+ampThreadCols+` FROM amp_threads
		WHERE host_id = ? AND site_root = ? ORDER BY started_at DESC, id DESC LIMIT ?`, hostID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AmpThread
	for rows.Next() {
		t, err := scanAmpThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AmpThreadByID is one thread by its Amp ID.
func (s *Store) AmpThreadByID(ctx context.Context, threadID string) (AmpThread, error) {
	t, err := scanAmpThread(s.rd.QueryRowContext(ctx, `SELECT `+ampThreadCols+` FROM amp_threads WHERE thread_id = ?`, threadID))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// AmpThreadUpdate is what one poll found.
type AmpThreadUpdate struct {
	State    string // Amp's agent state, or AmpThreadUntracked
	PRURL    string
	NextPoll time.Time
	Finished bool
	// Change is the proposal state it shows as, and Detail its note; ""
	// leaves the proposal as it is.
	Change, Detail string
}

// UpdateAmpThread records a poll, and the proposal's state when it
// changed.
func (s *Store) UpdateAmpThread(ctx context.Context, t AmpThread, u AmpThreadUpdate, now time.Time) error {
	var finished any
	if u.Finished {
		finished = now.UTC().Format(timeLayout)
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE amp_threads SET state = ?, pr_url = coalesce(nullif(?, ''), pr_url), next_poll_at = ?, polls = polls + 1,
		       finished_at = coalesce(finished_at, ?)
		WHERE id = ?`, u.State, u.PRURL, u.NextPoll.UTC().Format(timeLayout), finished, t.ID); err != nil {
		return err
	}
	if u.Change == "" {
		return nil
	}
	hosts, err := s.existingHosts(ctx, append([]int64{t.HostID}, t.HostIDs...))
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return nil // every host is gone
	}
	_, err = s.RecordChange(ctx, ChangeReport{OrgID: t.OrgID, ExtID: AmpChangeID(t.ThreadID), Action: AmpChangeAction(t.Kind),
		HostIDs: hosts, State: u.Change, URL: t.URL, Detail: u.Detail, At: now, Source: ChangeSourceAmp, PRURL: u.PRURL,
		Params: map[string]string{}}, now)
	return err
}

// existingHosts are the ids that are still hosts, each once.
func (s *Store) existingHosts(ctx context.Context, ids []int64) ([]int64, error) {
	var out []int64
	for _, id := range ids {
		if id <= 0 || slices.Contains(out, id) {
			continue
		}
		var n int
		if err := s.rd.QueryRowContext(ctx, `SELECT count(*) FROM hosts WHERE id = ?`, id).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, id)
		}
	}
	return out, nil
}
