// SPDX-License-Identifier: AGPL-3.0-or-later

// Package activity derives what happened on a host from two consecutive
// reports: packages upgraded, added or removed, a reboot, a new collector.
// The hub stores the events (internal/store/activity.go) for the activity
// page, its Atom feed and the activity notification (docs/activity.md).
// Change, offline and back events come from elsewhere (a
// change-management tool's states and the silence check); this package
// only names and describes them.
package activity

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/version"
)

// Event kinds.
const (
	KindUpdates   = "updates"   // packages upgraded, added, removed or downgraded
	KindReboot    = "reboot"    // the host booted since its last report
	KindCollector = "collector" // the collector's version changed
	KindChange    = "change"    // a change-management proposal finished
	KindOffline   = "offline"   // the host stopped reporting (hosts.alert_after)
	KindBack      = "back"      // the host reports again after going offline
)

// Kinds are every kind, in the order pages list them.
var Kinds = []string{KindUpdates, KindReboot, KindCollector, KindChange, KindOffline, KindBack}

// MaxPackages caps how many package changes an updates event keeps; the
// counts are always complete.
const MaxPackages = 200

// bootSlack is how far a report's boot time (collected_at - uptime) may
// move without counting as a reboot: clock corrections and rounding.
const bootSlack = 5 * time.Minute

// State is what one report says about a host.
type State struct {
	CollectedAt    time.Time
	Uptime         int64 // seconds; valid when UptimeKnown
	UptimeKnown    bool
	Kernel         string
	Collector      string
	RebootRequired *bool
}

// Booted is when the host booted, by its own clock.
func (s State) Booted() time.Time {
	return s.CollectedAt.Add(-time.Duration(s.Uptime) * time.Second)
}

// Package is one installed package.
type Package struct {
	Name, Arch, Version string
	// PendingSecurity: a security update was pending for it.
	PendingSecurity bool
}

// PackageChange is one package that changed. From is empty when it was
// added, To when it was removed.
type PackageChange struct {
	Name     string `json:"name"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Down     bool   `json:"down,omitempty"`     // a downgrade
	Security bool   `json:"security,omitempty"` // a pending security update was installed
}

// Data is an event's details; which fields are set depends on its kind.
type Data struct {
	// updates
	Upgraded   int             `json:"upgraded,omitempty"`
	Added      int             `json:"added,omitempty"`
	Removed    int             `json:"removed,omitempty"`
	Downgraded int             `json:"downgraded,omitempty"`
	Security   int             `json:"security,omitempty"` // upgrades that installed a pending security update
	Packages   []PackageChange `json:"packages,omitempty"` // notable first, at most MaxPackages

	// reboot
	UpFor         int64      `json:"up_for,omitempty"` // seconds the host had been up at its previous report
	BootedAt      *time.Time `json:"booted_at,omitempty"`
	KernelFrom    string     `json:"kernel_from,omitempty"`
	KernelTo      string     `json:"kernel_to,omitempty"`
	RebootCleared bool       `json:"reboot_cleared,omitempty"` // a pending reboot is no longer required

	// collector
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`

	// change
	ExtID   string   `json:"ext_id,omitempty"`
	Action  string   `json:"action,omitempty"`
	State   string   `json:"state,omitempty"`
	URL     string   `json:"url,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	Source  string   `json:"source,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	HostIDs []int64  `json:"host_ids,omitempty"`

	// offline and back
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// Event is one thing that happened.
type Event struct {
	Kind string
	Data Data
}

// Scheme is the version scheme of a package manager ("" if unknown,
// where any version change counts as an upgrade).
func Scheme(packageManager string) version.Scheme {
	switch packageManager {
	case "dpkg":
		return version.Dpkg
	case "rpm":
		return version.RPM
	case "apk":
		return version.APK
	}
	return ""
}

// Derive is what happened between a host's previous report and its next.
// changed says the next report's inventory differs (a new snapshot);
// otherwise the package lists aren't compared. A report collected no
// later than the previous one (an import of an old snapshot) yields
// nothing.
func Derive(scheme version.Scheme, prev, next State, prevPkgs, nextPkgs []Package, changed bool) []Event {
	if !next.CollectedAt.After(prev.CollectedAt) {
		return nil
	}
	var out []Event
	if changed {
		if d, ok := diff(scheme, prevPkgs, nextPkgs); ok {
			out = append(out, Event{Kind: KindUpdates, Data: d})
		}
	}
	if prev.UptimeKnown && next.UptimeKnown && next.Booted().Sub(prev.Booted()) > bootSlack {
		booted := next.Booted().UTC()
		d := Data{UpFor: prev.Uptime, BootedAt: &booted}
		if prev.Kernel != "" && next.Kernel != "" && prev.Kernel != next.Kernel {
			d.KernelFrom, d.KernelTo = prev.Kernel, next.Kernel
		}
		d.RebootCleared = prev.RebootRequired != nil && *prev.RebootRequired &&
			next.RebootRequired != nil && !*next.RebootRequired
		out = append(out, Event{Kind: KindReboot, Data: d})
	}
	if prev.Collector != "" && next.Collector != "" && prev.Collector != next.Collector {
		out = append(out, Event{Kind: KindCollector, Data: Data{From: prev.Collector, To: next.Collector}})
	}
	return out
}

// diff compares two package lists. Multi-version packages (kernels)
// compare the newest of each.
func diff(scheme version.Scheme, from, to []Package) (Data, bool) {
	type key struct{ name, arch string }
	type entry struct {
		versions []string
		security bool
	}
	index := func(ps []Package) map[key]*entry {
		m := make(map[key]*entry, len(ps))
		for _, p := range ps {
			k := key{p.Name, p.Arch}
			e := m[k]
			if e == nil {
				e = &entry{}
				m[k] = e
			}
			e.versions = append(e.versions, p.Version)
			e.security = e.security || p.PendingSecurity
		}
		return m
	}
	a, b := index(from), index(to)
	var d Data
	var all []PackageChange
	for k, old := range a {
		cur, ok := b[k]
		if !ok {
			d.Removed++
			all = append(all, PackageChange{Name: k.name, From: newest(scheme, old.versions)})
			continue
		}
		oldV, newV := newest(scheme, old.versions), newest(scheme, cur.versions)
		if oldV == newV {
			continue
		}
		c := PackageChange{Name: k.name, From: oldV, To: newV}
		if compare(scheme, newV, oldV) < 0 {
			c.Down = true
			d.Downgraded++
		} else {
			d.Upgraded++
			if old.security {
				c.Security = true
				d.Security++
			}
		}
		all = append(all, c)
	}
	for k, cur := range b {
		if _, ok := a[k]; !ok {
			d.Added++
			all = append(all, PackageChange{Name: k.name, To: newest(scheme, cur.versions)})
		}
	}
	if len(all) == 0 {
		return Data{}, false
	}
	// Notable packages first, then security updates, then by name; one
	// name can appear for several architectures.
	slices.SortFunc(all, func(x, y PackageChange) int {
		return cmp.Or(-cmpBool(Notable(x.Name), Notable(y.Name)), -cmpBool(x.Security, y.Security),
			strings.Compare(x.Name, y.Name), strings.Compare(x.From, y.From), strings.Compare(x.To, y.To))
	})
	d.Packages = slices.CompactFunc(all, func(x, y PackageChange) bool { return x == y })
	if len(d.Packages) > MaxPackages {
		d.Packages = d.Packages[:MaxPackages]
	}
	return d, true
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func newest(s version.Scheme, vs []string) string {
	best := vs[0]
	for _, v := range vs[1:] {
		if compare(s, v, best) > 0 {
			best = v
		}
	}
	return best
}

func compare(s version.Scheme, a, b string) int {
	if c, err := version.Compare(s, a, b); err == nil {
		return c
	}
	return strings.Compare(a, b)
}

// notablePrefixes name the packages worth seeing first: the kernel, TLS,
// SSH, language runtimes, web servers and databases.
var notablePrefixes = []string{"linux-image", "linux-generic", "kernel", "openssl", "libssl", "openssh", "php", "nginx",
	"apache2", "httpd", "nodejs", "python3", "redis", "mysql", "mariadb", "postgresql", "docker", "containerd", "sudo"}

// Notable reports whether a package is one people look for in a list of
// changes.
func Notable(name string) bool {
	n := strings.ToLower(name)
	for _, p := range notablePrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// Final change states: a proposal reaching one of these is a change event.
var FinalChangeStates = []string{"done", "mismatch", "unverified", "failed", "rolled_back"}

// changeWords say what a final state means.
var changeWords = map[string]string{
	"done":        "applied",
	"mismatch":    "applied, but the host doesn't match",
	"unverified":  "applied, not verified",
	"failed":      "failed",
	"rolled_back": "rolled back",
}

// ChangeStateWords is what a change state means, in words.
func ChangeStateWords(state string) string {
	if w, ok := changeWords[state]; ok {
		return w
	}
	return strings.ReplaceAll(state, "_", " ")
}

// Title is an event's one-line title for host (a change event names its
// own hosts).
func (e Event) Title(host string) string {
	d := e.Data
	switch e.Kind {
	case KindUpdates:
		return host + ": " + d.counts()
	case KindReboot:
		t := host + " rebooted"
		if d.KernelTo != "" {
			t += " into kernel " + d.KernelTo
		}
		return t
	case KindCollector:
		return host + ": collector " + d.From + " → " + d.To
	case KindChange:
		what := d.Action
		if what == "" {
			what = "change"
		}
		return hostList(d.Hosts) + ": " + what + " " + ChangeStateWords(d.State)
	case KindOffline:
		return host + " stopped reporting"
	case KindBack:
		return host + " is reporting again"
	}
	return host + ": " + e.Kind
}

// Summary is a counts-only label for the event, without package names
// or versions: what the activity notification says about it.
func (e Event) Summary() string {
	d := e.Data
	switch e.Kind {
	case KindUpdates:
		return d.counts()
	case KindReboot:
		s := "rebooted"
		if d.UpFor > 0 {
			s += " after " + Duration(time.Duration(d.UpFor)*time.Second) + " up"
		}
		if d.KernelTo != "" {
			s += ", new kernel"
		}
		return s
	case KindCollector:
		return "collector upgraded"
	case KindChange:
		what := d.Action
		if what == "" {
			what = "change"
		}
		return what + " " + ChangeStateWords(d.State)
	case KindOffline:
		return "stopped reporting"
	case KindBack:
		return "reporting again"
	}
	return e.Kind
}

// counts is an updates event's counts in words: "14 packages upgraded
// (2 security), 1 added".
func (d Data) counts() string {
	var parts []string
	add := func(n int, verb string) {
		if n == 0 {
			return
		}
		s := fmt.Sprintf("%d %s", n, verb)
		if len(parts) == 0 { // the first count names what: "3 packages added"
			s = fmt.Sprintf("%d %s %s", n, plural(n, "package", "packages"), verb)
		}
		parts = append(parts, s)
	}
	add(d.Upgraded, "upgraded")
	if d.Security > 0 && len(parts) == 1 {
		parts[0] += fmt.Sprintf(" (%d security)", d.Security)
	}
	add(d.Added, "added")
	add(d.Removed, "removed")
	add(d.Downgraded, "downgraded")
	if len(parts) == 0 {
		return "packages changed"
	}
	return strings.Join(parts, ", ")
}

func hostList(hosts []string) string {
	switch len(hosts) {
	case 0:
		return "Proposal"
	case 1:
		return hosts[0]
	case 2:
		return hosts[0] + " and " + hosts[1]
	}
	return fmt.Sprintf("%s and %d more", hosts[0], len(hosts)-1)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Duration says how long in the largest sensible unit: "43 days", "5h",
// "12m".
func Duration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}
