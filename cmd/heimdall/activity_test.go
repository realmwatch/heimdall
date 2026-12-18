// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/anomaly"
	"github.com/realmwatch/heimdall/internal/config"
	"github.com/realmwatch/heimdall/internal/notify"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

func activityHosts(t *testing.T, st *store.Store, names ...string) []store.IngestHost {
	t.Helper()
	ctx := t.Context()
	st.CreateOrg(ctx, "test", "acme", "")
	st.CreateEnv(ctx, "test", "acme", "prod", "")
	var out []store.IngestHost
	for _, n := range names {
		if _, _, err := st.AddHost(ctx, "test", "acme", "prod", n, nil); err != nil {
			t.Fatal(err)
		}
		h, _ := st.HostByName(ctx, "acme", n)
		out = append(out, h)
	}
	return out
}

// One notice per burst, a line per host with its events' labels, and no
// package names.
func TestActivityAlert(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	evs := []store.ActivityEvent{
		{Org: "acme", Host: "web-01", Kind: activity.KindUpdates, Data: activity.Data{Upgraded: 14, Security: 2,
			Packages: []activity.PackageChange{{Name: "openssl", From: "3.0.2-0ubuntu1.18", To: "3.0.2-0ubuntu1.19"}}}},
		{Org: "acme", Host: "web-02", Kind: activity.KindUpdates, Data: activity.Data{Upgraded: 3}},
		{Org: "acme", Host: "web-01", Kind: activity.KindReboot, Data: activity.Data{UpFor: 3 * 86400}},
		{Org: "acme", Kind: activity.KindChange, Data: activity.Data{Action: "apt.repo_key", State: "done", Hosts: []string{"web-01", "web-02"}}},
	}
	a := activityAlert("https://hub.example.com/", evs, now)
	if a.Kind != notify.KindActivity || a.Count != 3 || len(a.Activity) != 3 || a.URL != "https://hub.example.com/activity" {
		t.Fatalf("alert = %+v", a)
	}
	if got := a.Activity[0]; got.Host != "acme/web-01" || got.Label != "14 packages upgraded (2 security); rebooted after 3 days up" {
		t.Errorf("web-01 line = %+v", got)
	}
	if got := a.Activity[2]; got.Host != "acme/web-01,web-02" || got.Label != "apt.repo_key applied" {
		t.Errorf("change line = %+v", got)
	}
	text := a.Subject() + "\n" + a.Text()
	if strings.Contains(text, "openssl") || strings.Contains(text, "3.0.2") {
		t.Errorf("the notice names packages:\n%s", text)
	}
	if !strings.HasPrefix(a.Subject(), "Heimdall: activity on 3 hosts") {
		t.Errorf("subject = %q", a.Subject())
	}
}

// The check waits while events keep coming, and sends once they've been
// quiet for activityQuiet (here, with no destination, it just moves on).
func TestActivityAlertsBatch(t *testing.T) {
	st := storetest.New(t)
	ctx := t.Context()
	hosts := activityHosts(t, st, "web-01", "web-02")
	clock := time.Now()
	w := &activityAlerts{cfg: config.Config{Notify: config.Notify{AlertActivity: []string{activity.KindUpdates}}},
		s: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	if err := w.start(ctx); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if err := st.RecordActivity(ctx, store.NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: activity.KindUpdates, At: clock}); err != nil {
			t.Fatal(err)
		}
	}
	// A kind it wasn't asked for doesn't count.
	if err := st.RecordActivity(ctx, store.NewActivity{OrgID: hosts[0].OrgID, HostID: hosts[0].ID, Kind: activity.KindReboot, At: clock}); err != nil {
		t.Fatal(err)
	}
	if err := w.check(ctx); err != nil || w.last != 0 {
		t.Fatalf("sent during the burst: last %d, %v", w.last, err)
	}
	clock = clock.Add(activityQuiet + time.Second)
	if err := w.check(ctx); err != nil || w.last == 0 {
		t.Fatalf("not sent after the burst: last %d, %v", w.last, err)
	}
	last := w.last
	if err := w.check(ctx); err != nil || w.last != last {
		t.Errorf("sent again: last %d → %d, %v", last, w.last, err)
	}
}

// A silence and its end are one offline and one back event, however
// often the check runs.
func TestRecordSilenceActivity(t *testing.T) {
	st := storetest.New(t)
	ctx := t.Context()
	h := activityHosts(t, st, "web-01")[0]
	seen := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	silent := anomaly.SilenceAlerts{Silent: []store.SilentHost{{IngestHost: h, LastSeenAt: seen}}}
	back := anomaly.SilenceAlerts{Back: []store.SilentHost{{IngestHost: h, LastSeenAt: seen.Add(5 * time.Hour), AlertedFor: seen}}}
	for range 2 {
		for _, f := range []anomaly.SilenceAlerts{silent, back} {
			if err := recordSilenceActivity(ctx, st, f, seen.Add(6*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	evs, err := st.Activity(ctx, store.ActivityFilter{Scope: store.AllScope})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("%d events, want offline and back once each", len(evs))
	}
	for _, e := range evs {
		if e.Data.LastSeen == nil || !e.Data.LastSeen.Equal(seen) {
			t.Errorf("%s: last_seen %v", e.Kind, e.Data.LastSeen)
		}
	}
}
