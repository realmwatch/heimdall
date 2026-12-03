// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/realmwatch/heimdall/internal/amptrack"
	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/secret"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/web"
)

// ampTracker follows hand-offs' Amp threads (internal/amptrack); set by
// newUIServer when an Amp agent is configured, run by serve.
var ampTracker *amptrack.Tracker

func newAmpTracker(s *store.Store, agents []handoff.Agent, personal *personalAmp, sealer *secret.Sealer, log *slog.Logger) *amptrack.Tracker {
	return &amptrack.Tracker{Store: s, Log: log, Now: time.Now,
		Trackers: ampTrackers{agents: agents, personal: personal, sealer: sealer, st: s}}
}

// ampTrackers finds the key a thread is polled with: the agent's, or the
// user's own while it's still saved (opened only for the poll).
type ampTrackers struct {
	agents   []handoff.Agent
	personal *personalAmp
	sealer   *secret.Sealer
	st       *store.Store
}

func (a ampTrackers) agent(name string) (handoff.Agent, bool) {
	for _, ag := range a.agents {
		if ag.Name == name && ag.IsAmp() {
			return ag, true
		}
	}
	return handoff.Agent{}, false
}

func (a ampTrackers) Service(name string) (handoff.Tracker, bool) {
	ag, ok := a.agent(name)
	if !ok {
		return nil, false
	}
	tr, ok := ag.Starter.(handoff.Tracker)
	return tr, ok
}

func (a ampTrackers) Personal(ctx context.Context, name string, userID int64) (handoff.Tracker, bool, error) {
	ag, ok := a.agent(name)
	if !ok || a.personal == nil || a.sealer == nil {
		return nil, false, nil
	}
	k, ok, err := a.st.AmpKeyOf(ctx, userID)
	if err != nil || !ok {
		return nil, false, err
	}
	key, err := a.sealer.Open(web.AmpKeyPurpose, userID, k.Sealed)
	if err != nil {
		return nil, false, nil // unreadable (another secrets key): as good as gone
	}
	tr, ok := a.personal.Starter(ag, userID, string(key)).(handoff.Tracker)
	return tr, ok, nil
}
