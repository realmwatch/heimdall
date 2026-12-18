// SPDX-License-Identifier: AGPL-3.0-or-later

// Package report assembles what the CLI (and later the UI) shows: per-host
// findings, OS and runtime lifecycle, and counts.
package report

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/apttrust"
	"github.com/realmwatch/heimdall/internal/clientonly"
	"github.com/realmwatch/heimdall/internal/composer"
	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/feeds/eol"
	"github.com/realmwatch/heimdall/internal/findings"
	"github.com/realmwatch/heimdall/internal/kernel"
	"github.com/realmwatch/heimdall/internal/leftovers"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/version"
)

type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	Hosts       []Host    `json:"hosts"`
}

type Host struct {
	Org       string     `json:"org"`
	Name      string     `json:"host"`
	OS        string     `json:"os"`
	LastSeen  time.Time  `json:"last_seen"`
	Ecosystem string     `json:"ecosystem"` // "" if vulnerability matching isn't supported for this OS
	OSLife    *Lifecycle `json:"os_lifecycle,omitempty"`
	// OSRelease is when the OS release came out and its newest point
	// release (release.go); nil when endoflife.date doesn't know it.
	OSRelease  *Release    `json:"os_release_dates,omitempty"`
	Runtimes   []Runtime   `json:"runtimes"`
	Counts     Counts      `json:"counts"` // all findings, OS and sites
	Findings   []Finding   `json:"findings"`
	Sites      []Site      `json:"sites"`
	Containers []Container `json:"containers"`
	Lockfiles  []string    `json:"lockfiles"`        // allowlisted npm/PyPI manifests (findings carry the path as site)
	Kernel     string      `json:"kernel,omitempty"` // the running kernel release (uname -r)
	// OldKernels are installed Debian/Ubuntu kernel packages for releases
	// older than the running one: on disk, not in use (see kernel.Older).
	OldKernels []string `json:"old_kernels,omitempty"`
	// OldKernelReleases are the kernels OldKernels belong to, as uname -r
	// prints them ("6.8.0-45-generic"): what a kernel removal names.
	OldKernelReleases []string `json:"old_kernel_releases,omitempty"`
	// KernelState is kernel.State.Name: current, reboot_pending,
	// old_kernels or reboot_pending_and_old_kernels ("" if unknown).
	KernelState string `json:"kernel_state,omitempty"`
	// NewerKernel is the newer kernel that's installed but not running
	// yet, when a reboot is pending.
	NewerKernel string `json:"newer_kernel,omitempty"`
	// PHPKnown: the collector reported what uses PHP, so the PHP
	// runtimes' Use is set (php.go).
	PHPKnown bool `json:"php_known,omitempty"`
	// PHPUnsure says why no PHP version is called unused although nothing
	// Heimdall sees runs one (PHPUse.Unknown): "" when it can tell.
	PHPUnsure string `json:"php_unsure,omitempty"`
	// AptRefreshed is when apt's package lists were last refreshed
	// successfully (nil: unknown, an older collector or no stamp), and
	// AptStale whether that's more than AptStaleAfter ago: pending updates
	// come from those lists, so updates released since don't show.
	AptRefreshed *time.Time `json:"apt_refreshed,omitempty"`
	AptStale     bool       `json:"apt_stale,omitempty"`
	// Livepatch is the host's live patch state (nil: unknown, or a kernel
	// that can't take one). RebootCanWait: a patch is applied, only kernel
	// packages ask for the pending reboot, and every finding on the running
	// kernel is one the patch fixes, so the reboot can wait for a quiet
	// window.
	Livepatch     *store.HostLivepatch `json:"livepatch,omitempty"`
	RebootCanWait bool                 `json:"reboot_can_wait,omitempty"`
	// ReleaseLeftovers is what an in-place release upgrade left behind
	// (stale apt sources, obsolete packages, old-release builds) and what
	// still loads it; nil when there's nothing (see internal/leftovers).
	ReleaseLeftovers *leftovers.Finding `json:"release_leftovers,omitempty"`
	// Crypto is the host's cryptographic inventory (SSH and served TLS)
	// through internal/cryptoinv's catalog; nil before its collector
	// reports it (0.5.52). Weak items there are a medium finding.
	Crypto *cryptoinv.Inventory `json:"crypto,omitempty"`
	// AptTrust is which keys apt trusts for which repository, judged
	// against the key rotations Heimdall knows (internal/apttrust): nil
	// before its collector reports it (0.5.59) and with no refresh
	// failures reported.
	AptTrust *apttrust.Trust `json:"apt_trust,omitempty"`
	// Collector is the host's collector: its version, whether upgrading it
	// would change it, and what the hub can't see until it's upgraded.
	Collector *CollectorState `json:"collector,omitempty"`
	// ThirdParty are the installed packages from apt sources other than
	// the distro's, by source (thirdparty.go): distro advisories don't
	// judge them. Nil when there are none or the collector doesn't say.
	ThirdParty []ThirdPartySource `json:"third_party,omitempty"`
	// NginxSuryBuild is the installed version of nginx when it's Ondřej
	// Surý's build, from the ondrej/nginx PPA Launchpad removed: no fix
	// will come from it, so the server needs nginx.org's packages instead.
	NginxSuryBuild string `json:"nginx_sury_build,omitempty"`
	// PHPFromPPA are the installed packages apt gets from Ondřej Surý's
	// ondrej/php PPA, which he deprecated and froze: it gets no more PHP
	// updates and apt-get update fails on it, so the server needs moving to
	// packages.sury.org, its replacement. Nil when none do.
	PHPFromPPA []string `json:"php_from_ppa,omitempty"`
	// Nginx is what the collector read from nginx's configuration: what
	// speaks HTTP/2 and HTTP/3, the parts some advisories are about, and
	// whether nginx needs a restart. Nil without nginx or from an older
	// collector.
	Nginx *store.NginxState `json:"nginx,omitempty"`
}

// AptStaleAfter is how old a host's apt lists may be before its pending
// updates are flagged as likely incomplete: apt refreshes them twice a
// day, at random within 12 hours, so a day and a bit means refreshes are
// failing (a repository it can't read) or not scheduled.
const AptStaleAfter = 30 * time.Hour

type Container struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	Tag    string `json:"tag"`
	Digest string `json:"digest,omitempty"`
	State  string `json:"state"`
}

// Site is a web app on the host, with its lifecycle and findings summary.
type Site struct {
	Root             string     `json:"root"`
	DocumentRoot     string     `json:"document_root"`
	ServerNames      []string   `json:"server_names"`
	WebServer        string     `json:"web_server"`
	Readable         bool       `json:"readable"`
	PHPFPM           string     `json:"php_fpm_version"`
	PHPLife          *Lifecycle `json:"php_lifecycle,omitempty"`
	PHPRequirement   string     `json:"php_requirement"`
	PHPSatisfied     *bool      `json:"php_requirement_met,omitempty"` // nil when unknown
	Framework        string     `json:"framework"`
	FrameworkVersion string     `json:"framework_version"`
	FrameworkLife    *Lifecycle `json:"framework_lifecycle,omitempty"`
	DeployedAt       *time.Time `json:"deployed_at,omitempty"`
	Packages         int        `json:"composer_packages"`
	NpmPackages      int        `json:"npm_packages"` // from package-lock.json (collector snapshot v4)
	NpmDev           int        `json:"npm_dev_packages"`
	Counts           Counts     `json:"counts"` // Composer and npm findings
	// Node.js (node.go), from a collector 0.5.51 on: NodeBin is the binary
	// a running process of the site uses ("" when none was seen: most PHP
	// sites only build with Node), NodeVersion its version,
	// NodeRequirement the Node its .nvmrc, .node-version or package.json
	// engines.node asks for, NodeSatisfied whether an installed Node
	// meets it (nil when unknown), and NodeWant the one major it names,
	// if it names one.
	NodeBin         string `json:"node_bin,omitempty"`
	NodeVersion     string `json:"node_version,omitempty"`
	NodeRequirement string `json:"node_requirement,omitempty"`
	NodeSatisfied   *bool  `json:"node_requirement_met,omitempty"`
	NodeWant        string `json:"node_want,omitempty"`
	// HTTP2: nginx serves the site's document root over HTTP/2 (nil when
	// unknown: an older collector, or not nginx).
	HTTP2 *bool `json:"http2,omitempty"`
}

type Lifecycle struct {
	Product  string     `json:"product"`
	Cycle    string     `json:"cycle"`
	Known    bool       `json:"known"` // false until endoflife.date data is synced
	EOL      bool       `json:"eol"`
	EOLDate  *time.Time `json:"eol_date,omitempty"`
	DaysLeft int        `json:"days_left,omitempty"`
}

type Runtime struct {
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Package string     `json:"package"`
	Life    *Lifecycle `json:"lifecycle,omitempty"`
	// Use is what uses a PHP version, when the host's collector reports
	// it (see php.go).
	Use *PHPUse `json:"use,omitempty"`
	// Status: "exploited" when an open finding on its package is
	// known-exploited (CISA KEV) or named by a live incident in the news,
	// "outdated" when a newer package is pending or a fix is released for
	// one of its findings, "" otherwise. StatusNote says why.
	Status     string `json:"status,omitempty"`
	StatusNote string `json:"status_note,omitempty"`
	// Node.js (node.go): Kind is where the binary comes from ("apt" for
	// the nodejs package at /usr/bin/node, "opt" for /opt/node/<major>,
	// "nvm", or "other"), Path the binary, Running whether a process runs
	// it, Sites the sites whose running processes use it, and Latest the
	// newest release in its major when that's newer than Version (not for
	// apt, whose updates are pending updates).
	Kind    string   `json:"kind,omitempty"`
	Path    string   `json:"path,omitempty"`
	Running bool     `json:"running,omitempty"`
	Sites   []string `json:"sites,omitempty"`
	Latest  string   `json:"latest,omitempty"`
	// DistroBuild names the distro that builds and patches this runtime
	// on its own schedule ("Ubuntu"), when upstream's end-of-life dates
	// don't apply to it (nginx, and the Python python3 runs).
	DistroBuild string `json:"distro_build,omitempty"`
	// Release is when this version came out, and how many newer ones are
	// out in its branch (release.go); nil when the hub knows nothing.
	Release *Release `json:"release,omitempty"`
}

type Counts struct {
	Total      int `json:"total"`
	KEV        int `json:"kev"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Unknown    int `json:"unknown"`
	Fixable    int `json:"fixable"`               // a fixed version exists
	FixPending int `json:"fix_pending"`           // ...and an already-pending update installs it
	NoFix      int `json:"no_fix"`                // affected, but no fix released yet
	FixUrgent  int `json:"fixable_critical_high"` // fixable, and critical or high
	InNews     int `json:"in_news"`               // named by a live threat-news incident
	// NotRunning are on old kernels that are installed but not running:
	// not live exposure, so they're left out of KEV, FixPending, Fixable,
	// FixUrgent and NoFix (Total = Fixable + NoFix + NotRunning).
	NotRunning int `json:"not_running"`
	// RebootPending are on the running kernel while a newer one is
	// installed: still live, and counted everywhere, until the reboot.
	RebootPending int `json:"reboot_pending"`
	// KernelUserland are only on packages built from a kernel source that
	// aren't a kernel (linux-tools-common, linux-libc-dev…): left out like
	// NotRunning (Total = Fixable + NoFix + NotRunning + KernelUserland).
	KernelUserland int `json:"kernel_userland"`
	// Livepatched are kernel findings the applied live patch fixes: in
	// Total and no other count (Total = Fixable + NoFix + NotRunning +
	// KernelUserland + Dev + Livepatched).
	Livepatched int `json:"livepatched,omitempty"`
	// Watch are the NoFix findings still worth watching: known-exploited,
	// in the news, or with an EPSS score of at least store.WatchEPSS. On a
	// source installed only for its clients (Finding.ClientOnly), only
	// known-exploited ones.
	// Fixable + Watch is what needs attention (Attention).
	Watch int `json:"watch"`
	// Dev are on npm dev dependencies: needed to build or test a site, not
	// to run it. They're in Total and nothing else, not even the severity
	// counts (Total = Fixable + NoFix + NotRunning + KernelUserland + Dev).
	Dev int `json:"dev"`
}

// Attention is how many findings need attention: everything fixable, and
// the ones with no fix yet that are worth watching.
func (c Counts) Attention() int { return c.Fixable + c.Watch }

type Finding struct {
	ID            int64     `json:"id"` // stable while the finding exists (a change-management link's {finding})
	Advisory      string    `json:"advisory"`
	CVEs          []string  `json:"cves"`
	Severity      string    `json:"severity"`
	CVSS          float64   `json:"cvss,omitempty"`
	KEV           bool      `json:"kev"`
	KEVRansomware bool      `json:"kev_ransomware,omitempty"`
	Package       string    `json:"package"`
	Version       string    `json:"installed"`
	Binaries      []string  `json:"binaries"`
	Fixed         string    `json:"fixed,omitempty"`
	FixPending    bool      `json:"fix_pending"`
	Summary       string    `json:"summary"`
	FirstSeen     time.Time `json:"first_seen"`
	Site          string    `json:"site,omitempty"`    // app root for Composer and npm findings
	Ecosystem     string    `json:"ecosystem"`         // OSV's: the distro's, "Packagist", "npm" or "PyPI"
	Dev           bool      `json:"dev,omitempty"`     // on an npm dev dependency (see Counts.Dev)
	EPSS          float64   `json:"epss,omitempty"`    // exploit probability (0-1), when known
	InNews        bool      `json:"in_news,omitempty"` // named by a live threat-news incident
	// Published is when the advisory was published, KEVAdded when CISA
	// listed it as known-exploited, and NewsSince when the earliest live
	// news incident naming it started; zero when unknown or not.
	Published time.Time `json:"published,omitzero"`
	KEVAdded  time.Time `json:"kev_added,omitzero"`
	NewsSince time.Time `json:"news_since,omitzero"`
	// NotRunning: every package is part of an older kernel that's
	// installed but not running, so removing it (not upgrading) clears it.
	NotRunning bool `json:"not_running,omitempty"`
	// KernelStatus is kernel.State.Status: running, not_running,
	// reboot_pending or newer_kernel, or "" when not on a kernel package.
	KernelStatus string `json:"kernel_status,omitempty"`
	// Livepatched: on the running kernel, and the host's applied live
	// patch fixes it (store.HostLivepatch.Mitigates): shown, but not live
	// exposure, and no reason to reboot.
	Livepatched bool `json:"livepatched,omitempty"`
	// ClientOnly names the server package that isn't installed when the
	// finding's source is installed only for its clients and libraries
	// (bind9's dig without named): see internal/clientonly.
	ClientOnly string `json:"client_only,omitempty"`
	// BuiltFor names the older release the package was built for, when
	// it's left from a release upgrade ("Ubuntu 20.04 (focal)"): it was
	// matched against that release's advisories.
	BuiltFor string `json:"built_for,omitempty"`
	// Leftover: every package is left from an older release or no
	// configured source has it, so no update fixes it; the host's
	// release_leftovers says how to clear it.
	Leftover bool `json:"leftover,omitempty"`
	// Feature is the part of nginx an nginx.org advisory is about (http2,
	// http3, mail, resolver, proxy_protocol, mp4), and FeatureOn whether
	// the host's nginx uses it: nil when unknown (an older collector, or a
	// part the collector doesn't look for).
	Feature   string `json:"feature,omitempty"`
	FeatureOn *bool  `json:"feature_on,omitempty"`
}

// Filter narrows a report. Scope is required: hosts outside it are never
// included, whatever Org says.
type Filter struct {
	Org   string // org slug, or "" for every visible org
	Scope store.Scope
	Host  string // one host's name (in Org), or "" for all
	// CountsOnly leaves Findings empty and tallies Counts in SQL instead,
	// for pages that show counts across many hosts.
	CountsOnly bool
}

// Build reports on every visible host that has reported.
func Build(ctx context.Context, st *store.Store, f Filter, now time.Time) (*Report, error) {
	orgSlug := f.Org
	hosts, err := st.HostsWithSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	r := &Report{GeneratedAt: now.UTC(), Hosts: []Host{}}
	var features map[string]string // nginx.org advisory → feature, loaded once
	var tallies map[int64]map[string]store.FindingCounts
	if f.CountsOnly {
		if tallies, err = st.OpenFindingCounts(ctx); err != nil {
			return nil, err
		}
	}
	lps, err := st.HostLivepatches(ctx)
	if err != nil {
		return nil, err
	}
	apts, err := st.HostApts(ctx)
	if err != nil {
		return nil, err
	}
	phps, err := st.HostPHPs(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := st.HostNodes(ctx)
	if err != nil {
		return nil, err
	}
	cryptos, err := st.HostCryptos(ctx)
	if err != nil {
		return nil, err
	}
	policies, err := st.CryptoPolicies(ctx)
	if err != nil {
		return nil, err
	}
	aptTrusts, err := st.HostAptTrusts(ctx)
	if err != nil {
		return nil, err
	}
	aptAuths, err := st.HostAptAuths(ctx)
	if err != nil {
		return nil, err
	}
	rotations, err := st.AptKeyRotations(ctx)
	if err != nil {
		return nil, err
	}
	kept, err := st.KeptPackagesAll(ctx)
	if err != nil {
		return nil, err
	}
	releases, err := st.HostReleases(ctx)
	if err != nil {
		return nil, err
	}
	eolCache := map[string][]eol.Cycle{}
	cycles := func(product string) ([]eol.Cycle, error) {
		if c, ok := eolCache[product]; ok {
			return c, nil
		}
		rows, err := st.EOLCycles(ctx, product)
		if err != nil {
			return nil, err
		}
		out := make([]eol.Cycle, len(rows))
		for i, c := range rows {
			out[i] = eol.Cycle{Product: product, Cycle: c.Cycle, ReleaseDate: c.ReleaseDate,
				SupportUntil: c.SupportUntil, EOL: c.EOL, EOLReached: c.EOLReached, Latest: c.Latest, LatestDate: c.LatestDate}
		}
		eolCache[product] = out
		return out, nil
	}
	dateCache := map[string][]store.ReleaseDate{}
	relInfo := releaseData{cycles: cycles, now: now, dates: func(product string) ([]store.ReleaseDate, error) {
		if d, ok := dateCache[product]; ok {
			return d, nil
		}
		d, err := st.ReleaseDates(ctx, product)
		if err != nil {
			return nil, err
		}
		dateCache[product] = d
		return d, nil
	}}
	lifecycle := func(product, cycle string) (*Lifecycle, error) {
		cs, err := cycles(product)
		if err != nil {
			return nil, err
		}
		s := eol.Evaluate(cs, cycle, now)
		return &Lifecycle{Product: product, Cycle: cycle, Known: s.Known, EOL: s.EOL, EOLDate: s.EOLDate, DaysLeft: s.DaysLeft}, nil
	}

	for _, h := range hosts {
		if !f.Scope.CanView(h.OrgID) || (orgSlug != "" && h.OrgSlug != orgSlug) || (f.Host != "" && h.Name != f.Host) {
			continue
		}
		inv, err := st.Inventory(ctx, h)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sum, err := st.LatestSnapshot(ctx, h.ID)
		if err != nil {
			return nil, err
		}
		host := Host{Org: h.OrgSlug, Name: h.Name, OS: inv.OSPretty, LastSeen: sum.ReceivedAt,
			Runtimes: []Runtime{}, Findings: []Finding{}, Sites: []Site{}, Containers: []Container{}, Lockfiles: []string{}}
		for _, c := range inv.Containers {
			host.Containers = append(host.Containers, Container(c))
		}
		for _, l := range inv.Lockfiles {
			host.Lockfiles = append(host.Lockfiles, l.Path)
		}
		if host.OS == "" {
			host.OS = strings.TrimSpace(inv.OSID + " " + inv.OSVersion)
		}
		host.Kernel = sum.Kernel
		pm := hostPM(inv)
		ks := kernel.HostState(pm, host.Kernel, InstalledKernels(inv))
		host.OldKernels, host.KernelState, host.NewerKernel = ks.Old, ks.Name(), ks.Newer
		host.OldKernelReleases = kernel.UnameReleases(host.OldKernels)

		var rel leftovers.Analysis
		var origins map[string]string
		if info, ok := findings.HostEcosystem(inv); ok {
			host.Ecosystem = info.OSV
			if origins, _, err = st.HostOrigins(ctx, h.ID); err != nil {
				return nil, err
			}
			host.PHPFromPPA = phpFromPPA(origins, inv.Packages)
			host.NginxSuryBuild = nginxSuryBuild(inv.Packages)
			if !f.CountsOnly { // fleet pages don't show it
				rel = findings.ReleaseAnalysis(inv, info, releases[h.ID], kept[h.ID])
				host.ReleaseLeftovers = rel.Finding
				host.ThirdParty = thirdPartySources(origins, inv.Packages)
			}
		}
		if product, cycle, ok := eol.OSCycle(inv.OSID, inv.OSVersion, inv.OSIDLike); ok {
			if host.OSLife, err = lifecycle(product, cycle); err != nil {
				return nil, err
			}
		}
		for _, rt := range findings.HostRuntimes(inv) {
			out := Runtime{Name: rt.Name, Version: rt.Version, Package: rt.Package}
			// The distro patches its own nginx whatever nginx.org's
			// branch dates say, and its own Python (the one python3
			// runs) for the OS release's life: only a third-party build,
			// or another Python, ends with its branch.
			distro := rt.Name == eol.ProductNginx && !thirdPartyNginx(inv.Packages, rt.Package, origins) ||
				rt.Name == eol.ProductPython && systemPython(pm, inv.Packages, rt.Package, origins)
			if distro {
				out.DistroBuild, _, _ = strings.Cut(host.Ecosystem, ":")
			}
			if cycle, ok := eol.RuntimeCycle(rt.Name, rt.Version); ok && !distro {
				if out.Life, err = lifecycle(rt.Name, cycle); err != nil {
					return nil, err
				}
			}
			host.Runtimes = append(host.Runtimes, out)
		}

		var mitigates []string
		if l, ok := lps[h.ID]; ok {
			host.Livepatch = &l
			mitigates = l.Mitigates()
		}
		siteCounts := map[string]Counts{}
		if f.CountsOnly {
			for root, c := range tallies[h.ID] {
				siteCounts[root] = countsFrom(c)
				host.Counts.merge(countsFrom(c))
			}
		} else {
			fs, err := st.OpenFindings(ctx, h.ID)
			if err != nil {
				return nil, err
			}
			co := clientOnly(inv)
			for _, f := range fs {
				status, server := "", ""
				if f.SiteRoot == "" {
					status, server = ks.Status(f.Binaries), co[f.Package]
				}
				host.Findings = append(host.Findings, Finding{
					ID: f.ID, Advisory: f.AdvisoryID, CVEs: nonNil(f.CVEs), Severity: f.Severity, CVSS: f.CVSS,
					KEV: f.KEV, KEVRansomware: f.KEVRansomware, Package: f.Package, Version: f.Version,
					Binaries: nonNil(f.Binaries), Fixed: f.FixedVersion, FixPending: f.FixPending,
					Summary: f.Summary, FirstSeen: f.FirstSeen, Site: f.SiteRoot, Ecosystem: f.Ecosystem, Dev: f.Dev,
					EPSS: f.EPSS, InNews: f.InNews, Published: f.Published, KEVAdded: f.KEVAdded, NewsSince: f.NewsSince,
					NotRunning: status == kernel.StatusNotRunning, KernelStatus: status, ClientOnly: server,
				})
				if f.SiteRoot == "" {
					out := &host.Findings[len(host.Findings)-1]
					if r, ok := leftovers.FromOSV(f.Ecosystem); ok && f.Ecosystem != host.Ecosystem {
						out.BuiltFor = r.String()
					}
					out.Leftover = len(f.Binaries) > 0 && !slices.ContainsFunc(f.Binaries, func(b string) bool { return !rel.Leftover(b) })
				}
				lp := livepatchedBy(mitigates, f, status)
				host.Findings[len(host.Findings)-1].Livepatched = lp
				host.Counts.add(f, status, server != "", lp)
				c := siteCounts[f.SiteRoot]
				c.add(f, status, server != "", lp)
				siteCounts[f.SiteRoot] = c
			}
		}
		for _, s := range inv.Sites {
			site, err := buildSite(s, siteCounts[s.Root], lifecycle)
			if err != nil {
				return nil, err
			}
			host.Sites = append(host.Sites, site)
		}
		// A reboot only for the kernel, whose findings the live patch
		// covers, can wait for a quiet window.
		if l := host.Livepatch; l != nil && l.Applied && l.Reboot == "kernel" && host.Counts.RebootPending == 0 {
			host.RebootCanWait = true
		}
		if at, ok := apts[h.ID]; ok && !at.IsZero() {
			host.AptRefreshed = &at
			host.AptStale = now.Sub(at) > AptStaleAfter
		}
		if err := nodeRuntimes(&host, nodes[h.ID], lifecycle, cycles); err != nil {
			return nil, err
		}
		if product, cycle, ok := eol.OSCycle(inv.OSID, inv.OSVersion, inv.OSIDLike); ok {
			if host.OSRelease, err = relInfo.os(product, cycle, inv.OSPretty); err != nil {
				return nil, err
			}
		}
		pkgVersion := make(map[string]string, len(inv.Packages))
		for _, p := range inv.Packages {
			pkgVersion[p.Name] = p.Version
		}
		for i := range host.Runtimes {
			rt := &host.Runtimes[i]
			distro := releaseDistro(*rt, pkgVersion, origins, host.Ecosystem)
			if rt.Release, err = relInfo.runtime(rt.Name, rt.Version, distro); err != nil {
				return nil, err
			}
		}
		if c, ok := cryptos[h.ID]; ok {
			pk := cryptoinv.Packages{OSID: inv.OSID, OSVersion: inv.OSVersion, Policy: policies[h.OrgID]}
			for _, p := range inv.Packages {
				switch {
				case p.Name == "openssh-server":
					pk.SSH = p.Version
				case p.Name == "nginx" || pk.Nginx == "" && slices.Contains([]string{"nginx-core", "nginx-full", "nginx-light", "nginx-extras", "nginx-common"}, p.Name):
					pk.Nginx = p.Version
				case p.Name == "libssl3" || p.Name == "libssl3t64" || pk.LibSSL == "" && strings.HasPrefix(p.Name, "libssl1"):
					pk.LibSSL = p.Version
				}
			}
			host.Crypto = cryptoinv.AnalyzeHost(c, pk)
		}
		var trust *store.HostAptTrust
		if t, ok := aptTrusts[h.ID]; ok {
			trust = &t
		}
		var auth *store.HostAptAuth
		if a, ok := aptAuths[h.ID]; ok {
			auth = &a
		}
		host.AptTrust = apttrust.Analyze(trust, auth, rotations, now)
		host.Collector = collectorState(sum.CollectorVersion, findings.PackageManager(inv) == "windows")
		markCollectorNeeds(host.Crypto, host.Collector)
		if p, ok := phps[h.ID]; ok && findings.PackageManager(inv) == "dpkg" {
			phpUse(&host, p, inv.Packages)
		}
		if !f.CountsOnly {
			runtimeStatus(&host, inv.Packages)
			if err := nginxExposure(ctx, st, h.ID, &host, &features); err != nil {
				return nil, err
			}
		}
		r.Hosts = append(r.Hosts, host)
	}
	return r, nil
}

// InstalledKernels is the inventory's packages as internal/kernel takes
// them.
func InstalledKernels(inv store.HostInventory) []kernel.Installed {
	out := make([]kernel.Installed, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		out = append(out, kernel.Installed{Name: p.Name, Version: p.Version, Arch: p.Arch})
	}
	return out
}

// hostPM is the host's package manager (dpkg, rpm, apk), or "".
func hostPM(inv store.HostInventory) string {
	if inv.PackageManager != "" {
		return inv.PackageManager
	}
	if info, ok := findings.HostEcosystem(inv); ok {
		switch info.Scheme {
		case version.Dpkg:
			return "dpkg"
		case version.RPM:
			return "rpm"
		case version.APK:
			return "apk"
		}
	}
	return ""
}

func buildSite(s store.InventorySite, counts Counts, lifecycle func(product, cycle string) (*Lifecycle, error)) (Site, error) {
	site := Site{
		Root: s.Root, DocumentRoot: s.DocumentRoot, ServerNames: nonNil(s.ServerNames), WebServer: s.WebServer,
		Readable: s.Readable, PHPFPM: s.PHPFPMVersion, PHPRequirement: s.PHPRequirement,
		Framework: s.Framework, FrameworkVersion: s.FrameworkVersion, Packages: len(s.Packages), Counts: counts,
		NpmPackages: len(s.NpmPackages),
	}
	for _, p := range s.NpmPackages {
		if p.Dev {
			site.NpmDev++
		}
	}
	if !s.DeployedAt.IsZero() {
		d := s.DeployedAt
		site.DeployedAt = &d
	}
	var err error
	if s.PHPFPMVersion != "" {
		if site.PHPLife, err = lifecycle(eol.ProductPHP, s.PHPFPMVersion); err != nil {
			return site, err
		}
		if s.PHPRequirement != "" {
			if c, perr := composer.Parse(s.PHPRequirement); perr == nil {
				ok := c.AllowsMinor(s.PHPFPMVersion)
				site.PHPSatisfied = &ok
			}
		}
	}
	if s.Framework == "laravel" && s.FrameworkVersion != "" {
		if cycle, ok := eol.RuntimeCycle(eol.ProductLaravel, s.FrameworkVersion); ok {
			if site.FrameworkLife, err = lifecycle(eol.ProductLaravel, cycle); err != nil {
				return site, err
			}
		}
	}
	return site, nil
}

// add counts one finding with its kernel status, and whether it's on a
// source installed only for its clients (Finding.ClientOnly). The store's
// recount (countsSQL in internal/store) counts the same way.
func (c *Counts) add(f store.ReportFinding, kernelStatus string, clientOnly, livepatched bool) {
	c.Total++
	if f.Dev {
		c.Dev++
		return
	}
	if livepatched {
		c.Livepatched++
		return
	}
	switch {
	case kernelStatus == kernel.StatusNotRunning:
		c.NotRunning++
	case kernelStatus == kernel.StatusUserland:
		c.KernelUserland++
	case f.FixedVersion != "":
		c.Fixable++
		if f.Severity == "critical" || f.Severity == "high" {
			c.FixUrgent++
		}
	default:
		c.NoFix++
		if f.KEV || (!clientOnly && (f.InNews || f.EPSS >= store.WatchEPSS)) {
			c.Watch++
		}
	}
	if kernelStatus != kernel.StatusNotRunning && kernelStatus != kernel.StatusUserland {
		if f.KEV {
			c.KEV++
		}
		if f.FixPending {
			c.FixPending++
		}
	}
	if kernelStatus == kernel.StatusRebootPending {
		c.RebootPending++
	}
	if f.InNews {
		c.InNews++
	}
	switch f.Severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	default:
		c.Unknown++
	}
}

// countsFrom converts the store's SQL tally.
func countsFrom(c store.FindingCounts) Counts {
	return Counts{Total: c.Total, KEV: c.KEV, Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low,
		Unknown: c.Unknown, Fixable: c.Fixable, FixPending: c.FixPending, NoFix: c.NoFix, FixUrgent: c.FixUrgent,
		InNews: c.InNews, NotRunning: c.NotRunning, RebootPending: c.RebootPending,
		KernelUserland: c.KernelUserland, Watch: c.Watch, Dev: c.Dev, Livepatched: c.Livepatched}
}

func (c *Counts) merge(o Counts) {
	c.Total += o.Total
	c.KEV += o.KEV
	c.Critical += o.Critical
	c.High += o.High
	c.Medium += o.Medium
	c.Low += o.Low
	c.Unknown += o.Unknown
	c.Fixable += o.Fixable
	c.FixPending += o.FixPending
	c.NoFix += o.NoFix
	c.Livepatched += o.Livepatched
	c.FixUrgent += o.FixUrgent
	c.InNews += o.InNews
	c.NotRunning += o.NotRunning
	c.RebootPending += o.RebootPending
	c.KernelUserland += o.KernelUserland
	c.Watch += o.Watch
	c.Dev += o.Dev
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// WriteText renders a human summary, showing up to limit findings per host.
func WriteText(w io.Writer, r *Report, limit int) {
	if len(r.Hosts) == 0 {
		fmt.Fprintln(w, "No hosts have reported yet.")
		return
	}
	for i, h := range r.Hosts {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s (org %s): %s, last seen %s\n", h.Name, h.Org, h.OS, h.LastSeen.Local().Format("2006-01-02 15:04"))
		if h.OSLife != nil {
			fmt.Fprintf(w, "  OS lifecycle: %s\n", h.OSLife.describe())
		}
		for _, rt := range h.Runtimes {
			life := "lifecycle unknown"
			if rt.Life != nil {
				life = rt.Life.describe()
			}
			fmt.Fprintf(w, "  Runtime: %s %s (%s)\n", rt.Name, rt.Version, life)
		}
		if h.Ecosystem == "" {
			fmt.Fprintln(w, "  Findings: vulnerability matching isn't supported for this OS yet")
			continue
		}
		c := h.Counts
		fmt.Fprintf(w, "  Findings: %d open (%d KEV, %d critical, %d high, %d medium, %d low, %d unrated)\n",
			c.Total, c.KEV, c.Critical, c.High, c.Medium, c.Low, c.Unknown)
		fmt.Fprintf(w, "            %d fixable now (%d via updates already pending), %d with no fix released yet\n",
			c.Fixable, c.FixPending, c.NoFix)
		if c.NotRunning > 0 {
			fmt.Fprintf(w, "            %d on old kernels that are installed but not running\n", c.NotRunning)
		}
		if c.KernelUserland > 0 {
			fmt.Fprintf(w, "            %d on kernel userland packages (tools, headers), not the running kernel\n", c.KernelUserland)
		}
		if h.NewerKernel != "" {
			fmt.Fprintf(w, "  Kernel: %s installed but %s still running: reboot to run it (%d findings clear)\n",
				h.NewerKernel, h.Kernel, c.RebootPending)
		}
		if s := h.Crypto.Summary(); s != "" {
			fmt.Fprintf(w, "  Crypto (%s): %s\n", h.Crypto.Severity, s)
		}
		if l := h.ReleaseLeftovers; l != nil {
			fmt.Fprintf(w, "  Release leftovers (%s): %d apt source(s) naming an older release, %d obsolete package(s), %d still built for an older release, %d loaded by running processes\n",
				l.Severity, len(l.Sources), len(l.Obsolete), len(l.OldBuilds), len(l.UsedBy))
		}
		for _, s := range h.Sites {
			fmt.Fprintf(w, "  Site: %s (%s)\n", s.Root, strings.Join(s.ServerNames, ", "))
			if s.Framework != "" {
				life := "lifecycle unknown"
				if s.FrameworkLife != nil {
					life = s.FrameworkLife.describe()
				}
				fmt.Fprintf(w, "    %s %s (%s)\n", s.Framework, s.FrameworkVersion, life)
			}
			if s.PHPFPM != "" {
				life := "lifecycle unknown"
				if s.PHPLife != nil {
					life = s.PHPLife.describe()
				}
				req := ""
				if s.PHPSatisfied != nil && !*s.PHPSatisfied {
					req = fmt.Sprintf("; DOES NOT satisfy composer.json php %s", s.PHPRequirement)
				}
				fmt.Fprintf(w, "    PHP-FPM %s (%s%s)\n", s.PHPFPM, life, req)
			}
			if !s.Readable {
				fmt.Fprintln(w, "    composer files not readable by the collector")
			} else if s.Packages > 0 {
				fmt.Fprintf(w, "    %d Composer and %d npm packages, %d findings (%d fixable)\n", s.Packages, s.NpmPackages, s.Counts.Total, s.Counts.Fixable)
			}
		}
		for j, f := range h.Findings {
			if j == limit {
				fmt.Fprintf(w, "    … and %d more (use --format json or --limit 0 for all)\n", len(h.Findings)-limit)
				break
			}
			tag := "   "
			if f.KEV {
				tag = "KEV"
			}
			id := f.Advisory
			if len(f.CVEs) > 0 {
				id = f.CVEs[0]
			}
			fix := "no fix yet"
			switch {
			case f.FixPending:
				fix = "fixed in " + f.Fixed + ", update pending"
			case f.Fixed != "":
				fix = "fixed in " + f.Fixed
			}
			where := ""
			if f.Site != "" {
				where = " in " + f.Site
			}
			fmt.Fprintf(w, "    %s %-8s %-16s %s %s%s (%s)\n", tag, f.Severity, id, f.Package, f.Version, where, fix)
		}
	}
}

func (l *Lifecycle) describe() string {
	name := l.Product + " " + l.Cycle
	switch {
	case !l.Known:
		return name + ": no lifecycle data (run `heimdall feeds sync`)"
	case l.EOL && l.EOLDate != nil:
		return fmt.Sprintf("%s: END OF LIFE since %s", name, l.EOLDate.Format(time.DateOnly))
	case l.EOL:
		return name + ": END OF LIFE"
	case l.EOLDate != nil:
		return fmt.Sprintf("%s: supported until %s (%d days)", name, l.EOLDate.Format(time.DateOnly), l.DaysLeft)
	}
	return name + ": supported, no end date announced"
}

// clientOnly is clientonly.Sources for a Debian/Ubuntu host's packages.
func clientOnly(inv store.HostInventory) map[string]string {
	if findings.PackageManager(inv) != "dpkg" {
		return nil
	}
	pkgs := make([]clientonly.Package, len(inv.Packages))
	for i, p := range inv.Packages {
		pkgs[i] = clientonly.Package{Name: p.Name, Source: p.SourceName}
	}
	return clientonly.Sources(pkgs)
}

// livepatchedBy reports whether a host's applied live patch, which fixes
// mitigates, covers an open finding: an OS finding on a kernel source that
// isn't only on an old kernel or kernel userland packages, whose advisory
// or one of its CVEs the patch fixes. The store's recount (countsSQL)
// decides the same way.
func livepatchedBy(mitigates []string, f store.ReportFinding, kernelStatus string) bool {
	if len(mitigates) == 0 || f.SiteRoot != "" || f.Dev || !store.KernelSource(f.Package) ||
		kernelStatus == kernel.StatusNotRunning || kernelStatus == kernel.StatusUserland {
		return false
	}
	if slices.Contains(mitigates, f.AdvisoryID) {
		return true
	}
	return slices.ContainsFunc(f.CVEs, func(c string) bool { return slices.Contains(mitigates, c) })
}
