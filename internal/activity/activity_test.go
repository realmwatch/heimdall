package activity_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/config"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/version"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func state(at time.Time, uptime time.Duration) activity.State {
	return activity.State{CollectedAt: at, Uptime: int64(uptime.Seconds()), UptimeKnown: true, Kernel: "6.8.0-45-generic", Collector: "0.5.60"}
}

func kinds(evs []activity.Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Kind)
	}
	return out
}

func TestDeriveUpdates(t *testing.T) {
	prev := []activity.Package{
		{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.18", PendingSecurity: true},
		{Name: "curl", Arch: "amd64", Version: "7.81.0-1ubuntu1.20"},
		{Name: "zlib1g", Arch: "amd64", Version: "1:1.2.11.dfsg-2ubuntu9.2"},
		{Name: "old-tool", Arch: "all", Version: "1.0"},
		{Name: "vim", Arch: "amd64", Version: "2:8.2.3995-1ubuntu2.20"},
		{Name: "unchanged", Arch: "amd64", Version: "1.0"},
	}
	next := []activity.Package{
		{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.19"},
		{Name: "curl", Arch: "amd64", Version: "7.81.0-1ubuntu1.21"},
		{Name: "zlib1g", Arch: "amd64", Version: "1:1.2.11.dfsg-2ubuntu9.3"},
		{Name: "new-tool", Arch: "all", Version: "2.0"},
		{Name: "vim", Arch: "amd64", Version: "2:8.2.3995-1ubuntu2.19"}, // downgraded
		{Name: "unchanged", Arch: "amd64", Version: "1.0"},
	}
	evs := activity.Derive(version.Dpkg, state(t0, time.Hour), state(t0.Add(time.Hour), 2*time.Hour), prev, next, true)
	if got := kinds(evs); !slices.Equal(got, []string{activity.KindUpdates}) {
		t.Fatalf("kinds = %v", got)
	}
	d := evs[0].Data
	if d.Upgraded != 3 || d.Added != 1 || d.Removed != 1 || d.Downgraded != 1 || d.Security != 1 {
		t.Errorf("counts = %+v", d)
	}
	if len(d.Packages) != 6 || d.Packages[0].Name != "openssl" || !d.Packages[0].Security {
		t.Errorf("notable security update should come first: %+v", d.Packages)
	}
	for _, p := range d.Packages {
		if p.Name == "vim" && !p.Down {
			t.Errorf("vim should be a downgrade: %+v", p)
		}
		if p.Name == "unchanged" {
			t.Error("an unchanged package is listed")
		}
	}
	title := evs[0].Title("web-01")
	if title != "web-01: 3 packages upgraded (1 security), 1 added, 1 removed, 1 downgraded" {
		t.Errorf("title = %q", title)
	}
	// The notification's label carries counts only.
	if s := evs[0].Summary(); strings.Contains(s, "openssl") || strings.Contains(s, "3.0.2") {
		t.Errorf("summary names packages: %q", s)
	}
}

func TestDeriveUnchangedReportComparesNoPackages(t *testing.T) {
	pk := []activity.Package{{Name: "a", Version: "1"}}
	if evs := activity.Derive(version.Dpkg, state(t0, time.Hour), state(t0.Add(time.Hour), 2*time.Hour), pk, nil, false); len(evs) != 0 {
		t.Errorf("events = %v", kinds(evs))
	}
}

func TestDeriveCapsPackages(t *testing.T) {
	var prev, next []activity.Package
	for i := range activity.MaxPackages + 50 {
		name := "pkg" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + time.Duration(i).String()
		prev = append(prev, activity.Package{Name: name, Version: "1"})
		next = append(next, activity.Package{Name: name, Version: "2"})
	}
	evs := activity.Derive(version.Dpkg, state(t0, time.Hour), state(t0.Add(time.Hour), 2*time.Hour), prev, next, true)
	if d := evs[0].Data; d.Upgraded != activity.MaxPackages+50 || len(d.Packages) != activity.MaxPackages {
		t.Errorf("upgraded %d, listed %d", d.Upgraded, len(d.Packages))
	}
}

func TestDeriveReboot(t *testing.T) {
	yes, no := true, false
	prev := state(t0, 43*24*time.Hour)
	prev.RebootRequired = &yes
	next := state(t0.Add(time.Hour), 10*time.Minute)
	next.Kernel, next.RebootRequired = "6.8.0-49-generic", &no
	evs := activity.Derive(version.Dpkg, prev, next, nil, nil, true)
	if got := kinds(evs); !slices.Equal(got, []string{activity.KindReboot}) {
		t.Fatalf("kinds = %v", got)
	}
	d := evs[0].Data
	if d.UpFor != int64((43*24*time.Hour).Seconds()) || d.KernelFrom != "6.8.0-45-generic" || d.KernelTo != "6.8.0-49-generic" || !d.RebootCleared {
		t.Errorf("data = %+v", d)
	}
	if want := t0.Add(50 * time.Minute); d.BootedAt == nil || !d.BootedAt.Equal(want) {
		t.Errorf("booted_at = %v, want %v", d.BootedAt, want)
	}
	if s := evs[0].Summary(); s != "rebooted after 43 days up, new kernel" {
		t.Errorf("summary = %q", s)
	}
}

func TestDeriveRebootAcrossALongGap(t *testing.T) {
	// Reported 10 minutes after boot, then nothing for two days: uptime
	// went up, but the boot time moved, so it rebooted in between.
	prev := state(t0, 10*time.Minute)
	next := state(t0.Add(48*time.Hour), 5*time.Hour)
	if got := kinds(activity.Derive(version.Dpkg, prev, next, nil, nil, false)); !slices.Equal(got, []string{activity.KindReboot}) {
		t.Errorf("kinds = %v", got)
	}
}

func TestDeriveNoReboot(t *testing.T) {
	for name, next := range map[string]activity.State{
		"same boot":            state(t0.Add(time.Hour), 2*time.Hour),
		"clock moved a little": state(t0.Add(time.Hour), 2*time.Hour-3*time.Minute),
		"uptime unknown":       {CollectedAt: t0.Add(time.Hour), Kernel: "6.8.0-45-generic", Collector: "0.5.60"},
	} {
		if evs := activity.Derive(version.Dpkg, state(t0, time.Hour), next, nil, nil, false); len(evs) != 0 {
			t.Errorf("%s: events = %v", name, kinds(evs))
		}
	}
	// An import of an older snapshot says nothing.
	if evs := activity.Derive(version.Dpkg, state(t0, 40*24*time.Hour), state(t0.Add(-time.Hour), time.Minute), nil, nil, false); len(evs) != 0 {
		t.Errorf("older report: events = %v", kinds(evs))
	}
}

func TestDeriveCollector(t *testing.T) {
	next := state(t0.Add(time.Hour), 2*time.Hour)
	next.Collector = "0.5.61"
	evs := activity.Derive(version.Dpkg, state(t0, time.Hour), next, nil, nil, true)
	if got := kinds(evs); !slices.Equal(got, []string{activity.KindCollector}) {
		t.Fatalf("kinds = %v", got)
	}
	if d := evs[0].Data; d.From != "0.5.60" || d.To != "0.5.61" {
		t.Errorf("data = %+v", d)
	}
}

// The config's list of kinds is this package's, and every final change
// state is a state the store knows.
func TestKindsMatch(t *testing.T) {
	if !slices.Equal(config.ActivityKinds, activity.Kinds) {
		t.Errorf("config.ActivityKinds = %v, activity.Kinds = %v", config.ActivityKinds, activity.Kinds)
	}
	for _, s := range activity.FinalChangeStates {
		if !slices.Contains(store.ChangeStates, s) || store.ChangeInFlight(s) {
			t.Errorf("%q isn't a final change state", s)
		}
	}
}

func TestChangeTitle(t *testing.T) {
	e := activity.Event{Kind: activity.KindChange, Data: activity.Data{Action: "apt.repo_key", State: "done",
		Hosts: []string{"web-01", "web-02", "web-03"}}}
	if got := e.Title(""); got != "web-01 and 2 more: apt.repo_key applied" {
		t.Errorf("title = %q", got)
	}
}
