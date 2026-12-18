// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/anomaly"
	"github.com/realmwatch/heimdall/internal/config"
	"github.com/realmwatch/heimdall/internal/notify"
	"github.com/realmwatch/heimdall/internal/store"
)

// The activity notification ([notify] alert_activity, docs/activity.md):
// what happened on hosts, batched so a fleet-wide upgrade is one message,
// not one per host. Host names and counts only, like the other alerts.

// activityTick is how often new activity is looked for.
var activityTick = time.Minute

// activityQuiet is how long the activity must have been quiet before it's
// sent, and activityMaxWait how long the oldest unsent event waits at most
// while more keeps coming.
var (
	activityQuiet   = 5 * time.Minute
	activityMaxWait = 30 * time.Minute
)

// maxActivityBatch caps how many events one check reads; the rest go in
// the next message.
const maxActivityBatch = 1000

type activityAlerts struct {
	cfg   config.Config
	s     *store.Store
	log   *slog.Logger
	now   func() time.Time
	last  int64 // newest event handled
	fails int   // consecutive checks where every destination failed
}

// start skips what happened before the hub started: it's on the page.
func (w *activityAlerts) start(ctx context.Context) error {
	id, err := w.s.MaxActivityID(ctx)
	w.last = id
	return err
}

func (w *activityAlerts) check(ctx context.Context) error {
	evs, err := w.s.Activity(ctx, store.ActivityFilter{Scope: store.AllScope, Kinds: w.cfg.Notify.AlertActivity,
		Cursor: true, AfterID: w.last, Limit: maxActivityBatch})
	if err != nil || len(evs) == 0 {
		return err
	}
	now := w.now()
	if len(evs) < maxActivityBatch && now.Sub(evs[len(evs)-1].CreatedAt) < activityQuiet &&
		now.Sub(evs[0].CreatedAt) < activityMaxWait {
		return nil // still coming in: wait for the burst to end
	}
	newest := evs[len(evs)-1].ID
	a := activityAlert(w.cfg.UI.BaseURL, evs, now)
	dests, cerr := senders(w.cfg)
	if len(dests) == 0 {
		w.last = newest // nothing to send to: the page is the record
		return cerr
	}
	ok, err := sendAlert(ctx, w.s, dests, a)
	if ok || w.fails >= maxAlertRetries {
		w.last, w.fails = newest, 0
	} else {
		w.fails++
	}
	return errors.Join(cerr, err)
}

// activityAlert is one notice for a batch of events, oldest first: a line
// per host, its events' counts-only labels joined.
func activityAlert(baseURL string, evs []store.ActivityEvent, now time.Time) notify.Alert {
	a := notify.Alert{Kind: notify.KindActivity, GeneratedAt: now.UTC(),
		URL: strings.TrimSuffix(baseURL, "/") + "/activity"}
	at := map[string]int{} // line per host
	for _, e := range evs {
		host := e.Org + "/" + e.Host
		if e.Kind == activity.KindChange {
			host = e.Org + "/" + strings.Join(e.Data.Hosts, ",")
			if len(e.Data.Hosts) > 3 {
				host = fmt.Sprintf("%s/%s and %d more", e.Org, strings.Join(e.Data.Hosts[:3], ","), len(e.Data.Hosts)-3)
			}
		}
		label := e.Event().Summary()
		if i, ok := at[host]; ok {
			a.Activity[i].Label += "; " + label
			continue
		}
		at[host] = len(a.Activity)
		a.Activity = append(a.Activity, notify.AlertActivity{Host: host, Kind: e.Kind, Label: label})
		a.Hosts = append(a.Hosts, host)
	}
	a.Count = len(a.Hosts)
	return a
}

// recordSilenceActivity adds offline and back events for the silence
// check's hosts, once per silence however often the check is retried.
func recordSilenceActivity(ctx context.Context, s *store.Store, found anomaly.SilenceAlerts, now time.Time) error {
	var evs []store.NewActivity
	for _, h := range found.Silent {
		seen := h.LastSeenAt.UTC()
		evs = append(evs, store.NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: activity.KindOffline, At: now,
			Data: activity.Data{LastSeen: &seen}, Dedupe: fmt.Sprintf("offline:%d:%s", h.ID, store.SilenceKey(h.LastSeenAt))})
	}
	for _, h := range found.Back {
		since := h.AlertedFor
		if since.IsZero() {
			since = h.LastSeenAt
		}
		seen := since.UTC()
		evs = append(evs, store.NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: activity.KindBack, At: now,
			Data: activity.Data{LastSeen: &seen}, Dedupe: fmt.Sprintf("back:%d:%s", h.ID, store.SilenceKey(since))})
	}
	return s.RecordActivity(ctx, evs...)
}
