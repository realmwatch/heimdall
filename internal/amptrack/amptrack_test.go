// SPDX-License-Identifier: AGPL-3.0-or-later

package amptrack

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

const thread = "T-12345678-aaaa-bbbb-cccc-000000000001"

// fakeTracker answers with state and msgs, or err.
type fakeTracker struct {
	state    handoff.ThreadState
	err      error
	msgs     [][]byte
	msgCalls int
}

func (f *fakeTracker) ThreadState(context.Context, string) (handoff.ThreadState, error) {
	return f.state, f.err
}
func (f *fakeTracker) ThreadMessages(context.Context, string, int) ([][]byte, error) {
	f.msgCalls++
	return f.msgs, nil
}

// fakeTrackers has the service account's tracker, and a user's while
// personal is set.
type fakeTrackers struct {
	tr       *fakeTracker
	personal bool
}

func (f *fakeTrackers) Service(agent string) (handoff.Tracker, bool) { return f.tr, agent == "amp" }
func (f *fakeTrackers) Personal(_ context.Context, agent string, user int64) (handoff.Tracker, bool, error) {
	return f.tr, f.personal && agent == "amp" && user > 0, nil
}

func setup(t *testing.T, personal bool) (*Tracker, *fakeTrackers, store.AmpThread, *time.Time) {
	t.Helper()
	ctx := t.Context()
	st := storetest.New(t)
	st.CreateOrg(ctx, "test", "acme", "Acme")
	st.CreateEnv(ctx, "test", "acme", "prod", "")
	st.AddHost(ctx, "test", "acme", "prod", "web-01", nil)
	h, err := st.HostByName(ctx, "acme", "web-01")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	th := store.AmpThread{ThreadID: thread, OrgID: h.OrgID, HostID: h.ID, SiteRoot: "/srv/app", Repo: "https://github.com/acme/app",
		Kind: handoff.KindSecurity, RequestID: "0123456789abcdef", Agent: "amp", StartedBy: "jane", Personal: personal,
		StartedAt: now, NextPollAt: now.Add(time.Minute)}
	if _, err := st.AddAmpThread(ctx, th); err != nil {
		t.Fatal(err)
	}
	ft := &fakeTrackers{tr: &fakeTracker{}, personal: personal}
	clock := now
	return &Tracker{Store: st, Trackers: ft, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }}, ft, th, &clock
}

func (tr *Tracker) change(t *testing.T) store.Change {
	t.Helper()
	th, err := tr.Store.AmpThreadByID(t.Context(), thread)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := tr.Store.ChangesForHost(t.Context(), th.HostID, 10)
	if err != nil || len(cs) != 1 {
		t.Fatalf("changes %+v %v", cs, err)
	}
	return cs[0]
}

func (tr *Tracker) thread(t *testing.T) store.AmpThread {
	t.Helper()
	th, err := tr.Store.AmpThreadByID(t.Context(), thread)
	if err != nil {
		t.Fatal(err)
	}
	return th
}

func TestPollStates(t *testing.T) {
	tr, ft, _, clock := setup(t, false)
	ctx := t.Context()
	// Started: a running Amp proposal, not due yet.
	if c := tr.change(t); c.State != store.ChangeRunning || !c.IsAmp() || c.Action != "handoff.security" || c.ExtID != "amp:"+thread ||
		c.URL != "https://ampcode.com/threads/"+thread {
		t.Errorf("started %+v", c)
	}
	tr.PollDue(ctx)
	if tr.thread(t).Polls != 0 {
		t.Error("polled before it was due")
	}

	*clock = clock.Add(2 * time.Minute)
	ft.tr.state = handoff.ThreadState{State: handoff.AgentAwaitingApproval}
	tr.PollDue(ctx)
	if c, th := tr.change(t), tr.thread(t); c.State != store.ChangeAwaitingApproval || th.Polls != 1 || !th.FinishedAt.IsZero() ||
		th.NextPollAt != clock.Add(pollEvery) {
		t.Errorf("awaiting approval %+v %+v", c, th)
	}

	// Idle with a pull request on the repository: done, with its link.
	*clock = clock.Add(2 * time.Minute)
	ft.tr.state = handoff.ThreadState{State: handoff.AgentIdle}
	ft.tr.msgs = [][]byte{[]byte(`{"text":"Opened https://github.com/acme/app/pull/12"}`)}
	tr.PollDue(ctx)
	c, th := tr.change(t), tr.thread(t)
	if c.State != store.ChangeDone || c.PRURL != "https://github.com/acme/app/pull/12" || c.Detail != "PR: https://github.com/acme/app/pull/12" ||
		th.PRURL != c.PRURL || th.FinishedAt.IsZero() {
		t.Errorf("done %+v %+v", c, th)
	}
	// Finished: never polled again.
	*clock = clock.Add(time.Hour)
	tr.PollDue(ctx)
	if tr.thread(t).Polls != 2 {
		t.Errorf("polled after it finished: %d", tr.thread(t).Polls)
	}
}

func TestPollEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		state    handoff.ThreadState
		err      error
		personal bool
		after    time.Duration
		want     string
		detail   string
	}{
		"idle without a pull request": {state: handoff.ThreadState{State: handoff.AgentIdle}, want: store.ChangeUnverified, detail: "without giving a pull request"},
		"error":                       {state: handoff.ThreadState{State: handoff.AgentError}, want: store.ChangeFailed, detail: "error"},
		"gone":                        {err: handoff.ErrThreadGone, want: store.ChangeUnverified, detail: "Not followed any more"},
		"refused":                     {err: handoff.ErrThreadDenied, want: store.ChangeUnverified, detail: "Not followed any more"},
		"personal key removed":        {personal: true, want: store.ChangeUnverified, detail: "the key that started it was removed"},
		"a week old":                  {state: handoff.ThreadState{State: handoff.AgentWorking}, after: 8 * 24 * time.Hour, want: store.ChangeUnverified, detail: "after 7 days"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, ft, _, clock := setup(t, tc.personal)
			ft.tr.state, ft.tr.err = tc.state, tc.err
			ft.tr.msgs = [][]byte{[]byte(`{"text":"https://github.com/acme/other/pull/3"}`)} // another repository's
			ft.personal = false
			*clock = clock.Add(2*time.Minute + tc.after)
			tr.PollDue(t.Context())
			c, th := tr.change(t), tr.thread(t)
			if c.State != tc.want || !contains(c.Detail, tc.detail) || th.FinishedAt.IsZero() || c.PRURL != "" {
				t.Errorf("%+v %+v", c, th)
			}
			if (tc.err != nil || tc.personal || tc.after > 0) && th.State != store.AmpThreadUntracked {
				t.Errorf("state %q", th.State)
			}
		})
	}
}

// A passing failure keeps the thread, and tries again later.
func TestPollRetries(t *testing.T) {
	tr, ft, _, clock := setup(t, false)
	ft.tr.err = errors.New("HTTP 502")
	*clock = clock.Add(2 * time.Minute)
	if err := tr.Poll(t.Context(), tr.thread(t)); err == nil {
		t.Error("no error")
	}
	if c, th := tr.change(t), tr.thread(t); c.State != store.ChangeRunning || !th.FinishedAt.IsZero() || th.NextPollAt != clock.Add(pollSlow) {
		t.Errorf("%+v %+v", c, th)
	}
}

func TestInterval(t *testing.T) {
	if interval(time.Minute) != pollEvery || interval(time.Hour) != pollSlow || interval(5*time.Hour) != pollSlowest {
		t.Error("interval")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
