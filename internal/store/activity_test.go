package store

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/snapshot"
)

var activityT0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func activityHost(t *testing.T, s *Store, org, name string) IngestHost {
	t.Helper()
	ctx := t.Context()
	s.CreateOrg(ctx, "test", org, "") // or they exist already
	s.CreateEnv(ctx, "test", org, "prod", "")
	if _, _, err := s.AddHost(ctx, "test", org, "prod", name, nil); err != nil {
		t.Fatal(err)
	}
	h, err := s.HostByName(ctx, org, name)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// report stores a report collected at `at` with this uptime, collector
// and packages (name → version).
func report(t *testing.T, s *Store, h IngestHost, at time.Time, uptime time.Duration, collector string, pkgs map[string]string) Saved {
	t.Helper()
	snap := &snapshot.Snapshot{CollectedAt: at, UptimeSeconds: int64(uptime.Seconds()), PackageManager: "dpkg",
		Collector: snapshot.Collector{Version: collector}, Kernel: snapshot.Kernel{Release: "6.8.0-45-generic", Arch: "x86_64"},
		OS: snapshot.OS{ID: "ubuntu", VersionID: "24.04"}}
	for n, v := range pkgs {
		snap.Packages = append(snap.Packages, snapshot.Package{Name: n, Version: v, Arch: "amd64"})
	}
	raw, _ := json.Marshal(struct {
		S *snapshot.Snapshot
		A time.Time
	}{snap, at})
	saved, err := s.SaveReport(t.Context(), NewSnapshot{Host: h, Source: "push", ReceivedAt: at.Add(time.Second),
		PayloadSHA256: sha256.Sum256(raw), Snapshot: snap}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

func activityKinds(evs []ActivityEvent) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Kind)
	}
	return out
}

func TestReportActivity(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	h := activityHost(t, s, "acme", "web-01")
	pk := map[string]string{"openssl": "3.0.2-0ubuntu1.18", "curl": "7.81.0-1ubuntu1.20"}

	// A first report has nothing to compare.
	report(t, s, h, activityT0, 40*24*time.Hour, "0.5.60", pk)
	if evs, _ := s.Activity(ctx, ActivityFilter{Scope: AllScope}); len(evs) != 0 {
		t.Fatalf("first report: %v", activityKinds(evs))
	}

	// Unchanged, still up: a heartbeat, no events.
	if saved := report(t, s, h, activityT0.Add(time.Hour), 40*24*time.Hour+time.Hour, "0.5.60", pk); !saved.Unchanged {
		t.Fatal("expected a heartbeat")
	}
	// Unchanged, but rebooted: a reboot event from a heartbeat.
	report(t, s, h, activityT0.Add(2*time.Hour), 5*time.Minute, "0.5.60", pk)
	// Packages upgraded and a new collector.
	report(t, s, h, activityT0.Add(3*time.Hour), time.Hour, "0.5.61",
		map[string]string{"openssl": "3.0.2-0ubuntu1.19", "curl": "7.81.0-1ubuntu1.20", "jq": "1.6"})

	evs, err := s.Activity(ctx, ActivityFilter{Scope: AllScope})
	if err != nil {
		t.Fatal(err)
	}
	// Newest first; the last report's two events share a time.
	got := activityKinds(evs)
	slices.Sort(got[:2])
	if !slices.Equal(got, []string{activity.KindCollector, activity.KindUpdates, activity.KindReboot}) {
		t.Fatalf("kinds = %v", activityKinds(evs))
	}
	for _, e := range evs {
		if e.Host != "web-01" || e.Org != "acme" {
			t.Errorf("event %d on %s/%s", e.ID, e.Org, e.Host)
		}
		switch e.Kind {
		case activity.KindUpdates:
			if e.Data.Upgraded != 1 || e.Data.Added != 1 || e.Data.Packages[0].Name != "openssl" {
				t.Errorf("updates = %+v", e.Data)
			}
		case activity.KindReboot:
			if e.Data.UpFor != int64((40*24*time.Hour + time.Hour).Seconds()) {
				t.Errorf("reboot = %+v", e.Data)
			}
		}
	}
}

// Every kind satisfies the table's CHECK (an INSERT OR IGNORE would hide
// a failure; this must not), and dedupe keeps a repeated event to one row.
func TestRecordActivityEveryKind(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	h := activityHost(t, s, "acme", "web-01")
	for _, k := range activity.Kinds {
		e := NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: k, At: activityT0, Dedupe: "test:" + k}
		if k == activity.KindChange {
			e.HostID = 0
			e.Data.HostIDs = []int64{h.ID}
		}
		if err := s.RecordActivity(ctx, e, e); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	evs, err := s.Activity(ctx, ActivityFilter{Scope: AllScope})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != len(activity.Kinds) {
		t.Errorf("%d events for %d kinds", len(evs), len(activity.Kinds))
	}
	if err := s.RecordActivity(ctx, NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: "bogus", At: activityT0}); err == nil {
		t.Error("an unknown kind was stored")
	}
	if err := s.RecordActivity(ctx, NewActivity{OrgID: h.OrgID, Kind: activity.KindReboot, At: activityT0}); err == nil {
		t.Error("a host event without a host was stored")
	}
}

func TestActivityFilters(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	a1 := activityHost(t, s, "acme", "web-01")
	a2 := activityHost(t, s, "acme", "web-02")
	b1 := activityHost(t, s, "other", "web-01")
	rec := func(h IngestHost, kind string, at time.Time) {
		t.Helper()
		if err := s.RecordActivity(ctx, NewActivity{OrgID: h.OrgID, HostID: h.ID, Kind: kind, At: at}); err != nil {
			t.Fatal(err)
		}
	}
	rec(a1, activity.KindReboot, activityT0)
	rec(a2, activity.KindUpdates, activityT0.Add(time.Minute))
	rec(b1, activity.KindReboot, activityT0.Add(2*time.Minute))
	rec(a1, activity.KindOffline, activityT0.Add(-40*24*time.Hour))
	if err := s.RecordActivity(ctx, NewActivity{OrgID: a2.OrgID, Kind: activity.KindChange, At: activityT0.Add(3 * time.Minute),
		Data: activity.Data{State: "done", Hosts: []string{"web-02"}, HostIDs: []int64{a2.ID}}}); err != nil {
		t.Fatal(err)
	}

	count := func(f ActivityFilter) int {
		t.Helper()
		evs, err := s.Activity(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return len(evs)
	}
	acme := Scope{Orgs: map[int64]Role{a1.OrgID: RoleViewer}}
	for name, c := range map[string]struct {
		f    ActivityFilter
		want int
	}{
		"all":                {ActivityFilter{Scope: AllScope}, 5},
		"scoped to acme":     {ActivityFilter{Scope: acme}, 4},
		"no orgs":            {ActivityFilter{Scope: Scope{Orgs: map[int64]Role{}}}, 0},
		"org":                {ActivityFilter{Scope: AllScope, Org: "other"}, 1},
		"host in every org":  {ActivityFilter{Scope: AllScope, Host: "web-01"}, 3},
		"host, scoped":       {ActivityFilter{Scope: acme, Host: "web-01"}, 2},
		"a change's host":    {ActivityFilter{Scope: AllScope, Host: "web-02"}, 2},
		"kinds":              {ActivityFilter{Scope: AllScope, Kinds: []string{activity.KindReboot, activity.KindChange}}, 3},
		"since":              {ActivityFilter{Scope: AllScope, Since: activityT0.Add(-24 * time.Hour)}, 4},
		"limit":              {ActivityFilter{Scope: AllScope, Limit: 2}, 2},
		"after the third id": {ActivityFilter{Scope: AllScope, Cursor: true, AfterID: 3}, 2},
		"cursor at 0":        {ActivityFilter{Scope: AllScope, Cursor: true}, 5},
	} {
		if got := count(c.f); got != c.want {
			t.Errorf("%s: %d events, want %d", name, got, c.want)
		}
	}

	if n, err := s.PruneActivity(ctx, activityT0.Add(-24*time.Hour)); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

// A proposal reaching a final state is one change event, however often
// the tool repeats it; states under way aren't events.
func TestChangeActivity(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	h1 := activityHost(t, s, "acme", "web-01")
	h2 := activityHost(t, s, "acme", "web-02")
	r := ChangeReport{OrgID: h1.OrgID, ExtID: "p-1", Action: "apt.repo_key", HostIDs: []int64{h2.ID, h1.ID},
		State: ChangeRunning, URL: "https://changes.example.com/p/1", At: activityT0}
	if _, err := s.RecordChange(ctx, r, activityT0); err != nil {
		t.Fatal(err)
	}
	r.State, r.At = ChangeDone, activityT0.Add(time.Minute)
	for range 2 {
		if _, err := s.RecordChange(ctx, r, activityT0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := s.Activity(ctx, ActivityFilter{Scope: AllScope})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Kind != activity.KindChange {
		t.Fatalf("events = %v", activityKinds(evs))
	}
	d := evs[0].Data
	if d.State != ChangeDone || d.Action != "apt.repo_key" || !slices.Equal(d.Hosts, []string{"web-01", "web-02"}) || len(d.HostIDs) != 2 {
		t.Errorf("data = %+v", d)
	}
	if got := evs[0].Title(); got != "web-01 and web-02: apt.repo_key applied" {
		t.Errorf("title = %q", got)
	}
}

// The token table takes the activity purpose (migration 0068's CHECK).
func TestActivityTokenPurpose(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	uid, err := s.CreateLocalUser(ctx, "test", "a@example.com", "A", false, "h", []byte("s"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range TokenPurposes {
		token, _, err := s.CreateToken(ctx, "test", uid, "t-"+p, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		u, _, err := s.TokenUser(ctx, sha256.Sum256([]byte(token)), p, activityT0)
		if err != nil || u.ID != uid {
			t.Errorf("%s: %v", p, err)
		}
		for _, other := range TokenPurposes {
			if other != p {
				if _, _, err := s.TokenUser(ctx, sha256.Sum256([]byte(token)), other, activityT0); err == nil {
					t.Errorf("a %s token works as %s", p, other)
				}
			}
		}
	}
}
