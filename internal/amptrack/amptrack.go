// SPDX-License-Identifier: AGPL-3.0-or-later

// Package amptrack follows hand-offs' Amp threads: it polls each thread's
// agent state through Amp's thread API until the agent is done, reads its
// messages for the pull request it opened, and records both as the
// hand-off's proposal state (store.AmpThread, source "amp"), so host
// pages, Proposals and the site page show how the hand-off is doing.
//
// A thread is polled with the key that started it: the agent's service
// account, or the user's own Amp key while it's still saved (it's never
// kept anywhere else). Without it, following stops ("untracked").
package amptrack

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/store"
)

// Polling: every pollEvery while a thread is young, then every
// pollSlow, then every pollSlowest; a thread is given up after giveUpAfter.
const (
	pollEvery    = 90 * time.Second
	pollSlow     = 5 * time.Minute
	pollSlowest  = 15 * time.Minute
	slowAfter    = 30 * time.Minute
	slowestAfter = 3 * time.Hour
	giveUpAfter  = 7 * 24 * time.Hour
	// tick is how often the loop looks for due threads, and batch how
	// many it polls at once.
	tick  = 30 * time.Second
	batch = 20
	// pollTimeout bounds one thread's poll.
	pollTimeout = 30 * time.Second
	// maxMessages is how many of the newest messages are scanned for the
	// pull request.
	maxMessages = 20
)

// Trackers resolves the key a thread is polled with.
type Trackers interface {
	// Service is the agent's service-account tracker; ok is false when the
	// agent is gone or doesn't use the API.
	Service(agent string) (handoff.Tracker, bool)
	// Personal is the user's own key's tracker; ok is false when they no
	// longer have a key saved (or the agent is gone).
	Personal(ctx context.Context, agent string, userID int64) (handoff.Tracker, bool, error)
}

// Tracker follows threads.
type Tracker struct {
	Store    *store.Store
	Trackers Trackers
	Log      *slog.Logger
	Now      func() time.Time
}

// Run polls due threads until ctx is done.
func (t *Tracker) Run(ctx context.Context) {
	tk := time.NewTicker(tick)
	defer tk.Stop()
	for {
		t.PollDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// PollDue polls every thread whose poll is due.
func (t *Tracker) PollDue(ctx context.Context) {
	due, err := t.Store.DueAmpThreads(ctx, t.Now(), batch)
	if err != nil {
		t.Log.Warn("amp threads: listing due threads failed", "err", err)
		return
	}
	for _, th := range due {
		if ctx.Err() != nil {
			return
		}
		if err := t.Poll(ctx, th); err != nil {
			t.Log.Warn("amp thread poll failed", "thread", th.ThreadID, "err", err)
		}
	}
}

// Poll polls one thread and records what it found.
func (t *Tracker) Poll(ctx context.Context, th store.AmpThread) error {
	now := t.Now()
	if now.Sub(th.StartedAt) > giveUpAfter {
		return t.Store.UpdateAmpThread(ctx, th, store.AmpThreadUpdate{State: store.AmpThreadUntracked, NextPoll: now, Finished: true,
			Change: store.ChangeUnverified, Detail: "Stopped following the Amp thread after 7 days"}, now)
	}
	tr, ok, err := t.tracker(ctx, th)
	if err != nil {
		return t.retry(ctx, th, now, err)
	}
	if !ok {
		why := "the agent no longer uses Amp's API"
		if th.Personal {
			why = "the key that started it was removed"
		}
		return t.Store.UpdateAmpThread(ctx, th, store.AmpThreadUpdate{State: store.AmpThreadUntracked, NextPoll: now, Finished: true,
			Change: store.ChangeUnverified, Detail: "Not followed any more: " + why}, now)
	}
	pctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	st, err := tr.ThreadState(pctx, th.ThreadID)
	switch {
	case errors.Is(err, handoff.ErrThreadGone), errors.Is(err, handoff.ErrThreadDenied):
		return t.Store.UpdateAmpThread(ctx, th, store.AmpThreadUpdate{State: store.AmpThreadUntracked, NextPoll: now, Finished: true,
			Change: store.ChangeUnverified, Detail: "Not followed any more: " + err.Error()}, now)
	case err != nil:
		return t.retry(ctx, th, now, err)
	}
	u := store.AmpThreadUpdate{State: st.State, NextPoll: now.Add(interval(now.Sub(th.StartedAt)))}
	switch st.State {
	case "", handoff.AgentWorking:
		u.Change, u.Detail = store.ChangeRunning, "Amp's agent is working"
	case handoff.AgentAwaitingApproval:
		u.Change, u.Detail = store.ChangeAwaitingApproval, "Amp's agent is waiting for someone to approve a step in the thread"
	case handoff.AgentError:
		u.Change, u.Detail, u.Finished = store.ChangeFailed, "Amp's agent stopped with an error", true
	case handoff.AgentIdle:
		msgs, err := tr.ThreadMessages(pctx, th.ThreadID, maxMessages)
		if err != nil {
			return t.retry(ctx, th, now, err)
		}
		u.Finished = true
		if pr := handoff.FindPullRequest(th.Repo, msgs); pr != "" {
			u.PRURL, u.Change, u.Detail = pr, store.ChangeDone, "PR: "+pr
		} else {
			u.Change, u.Detail = store.ChangeUnverified, "Amp's agent finished without giving a pull request link on the repository"
		}
	default:
		u.Change, u.Detail = store.ChangeRunning, "Amp's agent is "+st.State
	}
	if u.Change == stateOf(th) && !u.Finished {
		u.Change = "" // nothing new for the proposal
	}
	return t.Store.UpdateAmpThread(ctx, th, u, now)
}

// stateOf is the proposal state the thread's last poll recorded.
func stateOf(th store.AmpThread) string {
	switch th.State {
	case "", handoff.AgentWorking: // "" before the first poll: AddAmpThread's running
		return store.ChangeRunning
	case handoff.AgentAwaitingApproval:
		return store.ChangeAwaitingApproval
	}
	return ""
}

// retry keeps the thread and tries again later after a passing failure.
func (t *Tracker) retry(ctx context.Context, th store.AmpThread, now time.Time, cause error) error {
	if err := t.Store.UpdateAmpThread(ctx, th, store.AmpThreadUpdate{State: th.State, NextPoll: now.Add(pollSlow)}, now); err != nil {
		return err
	}
	return cause
}

func (t *Tracker) tracker(ctx context.Context, th store.AmpThread) (handoff.Tracker, bool, error) {
	if th.Personal {
		if th.UserID <= 0 {
			return nil, false, nil
		}
		return t.Trackers.Personal(ctx, th.Agent, th.UserID)
	}
	tr, ok := t.Trackers.Service(th.Agent)
	return tr, ok, nil
}

// interval is how long to wait before the next poll of a thread this old.
func interval(age time.Duration) time.Duration {
	switch {
	case age < slowAfter:
		return pollEvery
	case age < slowestAfter:
		return pollSlow
	}
	return pollSlowest
}
