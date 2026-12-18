// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/updates"
)

// patch_candidates (docs/mcp.md): what each visible host needs to stay
// patched, for a change-management tool that drafts those proposals on a
// schedule (routine) or as soon as a fix for something urgent is ready.
// Read-only like every tool: it says what's needed, never acts.

// Patch actions, as Heimdall's change links name them.
const (
	actionUpdates   = "updates.install"
	actionReboot    = "system.reboot"
	actionKernels   = "kernel.remove"
	actionCollector = "collector.upgrade"
)

// changesSince is how far back the host tool's proposals go.
const changesSince = 30 * 24 * time.Hour

type patchNeed struct {
	Action        string     `json:"action"`
	Urgency       string     `json:"urgency"` // routine or urgent
	Reason        string     `json:"reason"`
	UrgentSince   *time.Time `json:"urgent_since"`
	SecurityCount *int       `json:"security_count,omitempty"` // updates.install only
	InFlight      bool       `json:"in_flight"`
}

type patchCandidate struct {
	Org           string      `json:"org"`
	Host          string      `json:"host"`
	Env           *string     `json:"env"` // prod, staging or dev; null when the environment's name doesn't say
	EnvSlug       string      `json:"env_slug"`
	Batch         *int        `json:"batch"` // in an open patch plan
	Needed        []patchNeed `json:"needed"`
	InFlight      bool        `json:"in_flight"` // any proposal for the host still under way
	BlockedReason *string     `json:"blocked_reason"`
	// AptKeyRotations are the apt key rotations the host needs first
	// (blocked_reason "apt_key: ..."): apply each with apt.repo_key.
	AptKeyRotations []string   `json:"apt_key_rotations,omitempty"`
	LastSeen        *time.Time `json:"last_seen"`
}

var releaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// envRing maps an environment's slug to a rollout ring, or "" when it
// doesn't say.
func envRing(slug string) string {
	s := strings.ToLower(slug)
	switch {
	case strings.Contains(s, "prod") || s == "live":
		return "prod"
	case strings.Contains(s, "stag") || strings.Contains(s, "uat") || strings.Contains(s, "preprod"):
		return "staging"
	case strings.Contains(s, "dev") || strings.Contains(s, "test") || strings.Contains(s, "qa") || strings.Contains(s, "sandbox"):
		return "dev"
	}
	return ""
}

// urgentFinding says why a finding makes patching urgent, and since when:
// a fix is out and it's known-exploited, critical, or in the news. ""
// when it doesn't.
func urgentFinding(f report.Finding) (string, time.Time) {
	if f.Fixed == "" || f.Livepatched || f.NotRunning || f.Dev || f.Site != "" {
		return "", time.Time{}
	}
	since := func(t time.Time) time.Time {
		if t.IsZero() || t.Before(f.FirstSeen) {
			return f.FirstSeen
		}
		return t
	}
	name := f.Advisory
	if len(f.CVEs) > 0 {
		name = f.CVEs[0]
	}
	switch {
	case f.KEV:
		return fmt.Sprintf("known-exploited %s in %s, fixed in %s", name, f.Package, f.Fixed), since(f.KEVAdded)
	case f.InNews:
		return fmt.Sprintf("%s in %s is in the news, fixed in %s", name, f.Package, f.Fixed), since(f.NewsSince)
	case f.Severity == "critical":
		return fmt.Sprintf("critical %s in %s, fixed in %s", name, f.Package, f.Fixed), since(f.Published)
	}
	return "", time.Time{}
}

// patchCandidates builds the tool's answer.
func (s *Server) patchCandidates(ctx context.Context, c caller, org string) (map[string]any, error) {
	now := s.now()
	rep, err := report.Build(ctx, s.st, report.Filter{Org: org, Scope: c.scope}, now)
	if err != nil {
		return nil, err
	}
	reported := map[string]report.Host{}
	for _, h := range rep.Hosts {
		reported[h.Org+"/"+h.Name] = h
	}
	orgs, err := s.st.ListOrgs(ctx)
	if err != nil {
		return nil, err
	}
	orgID := map[string]int64{}
	for _, o := range orgs {
		orgID[o.Slug] = o.ID
	}
	hosts, err := s.st.ListHosts(ctx, org)
	if err != nil {
		return nil, err
	}
	states, err := s.st.HostStates(ctx)
	if err != nil {
		return nil, err
	}
	anomalies, err := s.st.OpenAnomalies(ctx, c.scope)
	if err != nil {
		return nil, err
	}
	openAnomaly := map[int64]string{}
	for _, a := range anomalies {
		if _, ok := openAnomaly[a.Host.ID]; !ok {
			openAnomaly[a.Host.ID] = a.Rule
		}
	}
	batches, err := s.openBatches(ctx, c.scope)
	if err != nil {
		return nil, err
	}
	changes, err := s.st.Changes(ctx, now.Add(-changesSince), 5000)
	if err != nil {
		return nil, err
	}
	release := releaseTag.MatchString(s.cfg.Version)
	out := []patchCandidate{}
	for _, h := range hosts {
		oid := orgID[h.OrgSlug]
		if h.Awaiting || !c.scope.CanView(oid) {
			continue
		}
		rh, ok := reported[h.OrgSlug+"/"+h.Name]
		if !ok {
			continue // never reported: nothing known to patch
		}
		st := states[h.ID]
		pc := patchCandidate{Org: h.OrgSlug, Host: h.Name, EnvSlug: h.EnvSlug, Needed: []patchNeed{}}
		if ring := envRing(h.EnvSlug); ring != "" {
			pc.Env = &ring
		}
		if b, ok := batches[h.ID]; ok {
			pc.Batch = &b
		}
		if !rh.LastSeen.IsZero() {
			t := rh.LastSeen.UTC()
			pc.LastSeen = &t
		}
		inFlight := map[string]bool{}
		for _, ch := range changes {
			if ch.OrgID == oid && ch.InFlight() && ch.HasHost(h.ID) {
				pc.InFlight = true
				if ch.Action != "" {
					inFlight[ch.Action] = true
				}
			}
		}
		// Updates: urgent when a pending update fixes something urgent.
		var urgent []string
		var urgentSince time.Time
		kernelUrgent := false
		for _, f := range rh.Findings {
			why, since := urgentFinding(f)
			if why == "" {
				continue
			}
			if f.KernelStatus == "reboot_pending" { // installed: the reboot is what's left
				kernelUrgent = true
				continue
			}
			urgent = append(urgent, why)
			if urgentSince.IsZero() || since.Before(urgentSince) {
				urgentSince = since
			}
		}
		if st.PendingUpdates > 0 {
			n := st.PendingSecurity
			need := patchNeed{Action: actionUpdates, Urgency: "routine", SecurityCount: &n,
				Reason: fmt.Sprintf("%d pending updates, %d security", st.PendingUpdates, st.PendingSecurity)}
			if len(urgent) > 0 {
				t := urgentSince.UTC()
				need.Urgency, need.UrgentSince = "urgent", &t
				need.Reason = urgent[0]
				if len(urgent) > 1 {
					need.Reason += fmt.Sprintf(" (and %d more)", len(urgent)-1)
				}
			}
			pc.Needed = append(pc.Needed, need)
		}
		if st.RebootRequired != nil && *st.RebootRequired && !rh.RebootCanWait {
			need := patchNeed{Action: actionReboot, Urgency: "routine", Reason: "a reboot is required"}
			if rh.NewerKernel != "" {
				need.Reason = "kernel " + rh.NewerKernel + " is installed, not running"
			}
			if kernelUrgent {
				need.Urgency = "urgent"
				t := urgentKernelSince(rh).UTC()
				need.UrgentSince = &t
				need.Reason += "; it fixes an urgent kernel finding"
			}
			pc.Needed = append(pc.Needed, need)
		}
		if n := len(rh.OldKernelReleases); n > 0 {
			pc.Needed = append(pc.Needed, patchNeed{Action: actionKernels, Urgency: "routine",
				Reason: fmt.Sprintf("%d old kernel%s installed", n, map[bool]string{true: "s"}[n != 1])})
		}
		if v := strings.TrimSpace(st.CollectorVersion); v != "" && release && updates.CollectorBehind(v) {
			pc.Needed = append(pc.Needed, patchNeed{Action: actionCollector, Urgency: "routine", Reason: "collector " + v + " is behind"})
		}
		for i := range pc.Needed {
			pc.Needed[i].InFlight = inFlight[pc.Needed[i].Action]
		}
		if why := blocked(st, rh, openAnomaly[h.ID], s.cfg.StaleAfter, now); why != "" {
			pc.BlockedReason = &why
		}
		if rh.AptTrust.Blocks() {
			pc.AptKeyRotations = rh.AptTrust.Rotations
		}
		out = append(out, pc)
	}
	slices.SortFunc(out, func(a, b patchCandidate) int {
		return cmp.Or(cmp.Compare(a.Org, b.Org), cmp.Compare(a.Host, b.Host))
	})
	return map[string]any{"generated_at": now.UTC(), "hosts": out}, nil
}

// urgentKernelSince is when the earliest urgent finding a pending reboot
// fixes became urgent (zero: none).
func urgentKernelSince(h report.Host) time.Time {
	var t time.Time
	for _, f := range h.Findings {
		if f.KernelStatus != "reboot_pending" {
			continue
		}
		if why, since := urgentFinding(f); why != "" && (t.IsZero() || since.Before(t)) {
			t = since
		}
	}
	return t
}

// blocked says why nothing should run on the host now ("" when nothing
// stops it): an open anomaly (a tripwire), a host that stopped
// reporting, an apt key rotation it needs (updates fail, or would trust
// a compromised key) or stale apt lists.
func blocked(st store.HostState, h report.Host, anomaly string, staleAfter time.Duration, now time.Time) string {
	switch {
	case anomaly != "":
		return "open anomaly: " + anomaly
	case staleAfter > 0 && now.Sub(h.LastSeen) > staleAfter:
		return "not reporting since " + h.LastSeen.UTC().Format(time.RFC3339)
	case h.AptTrust.Blocks():
		return "apt_key: a repository's signing key rotation needs applying first (" + strings.Join(h.AptTrust.Rotations, ", ") +
			"): apt-get update fails on it, or a compromised key is still trusted"
	case h.AptStale:
		return "apt package lists are stale: pending updates may be incomplete"
	}
	return ""
}

// openBatches maps each host in an open patch plan, not yet done, to its
// batch (the lowest, if it's in several).
func (s *Server) openBatches(ctx context.Context, sc store.Scope) (map[int64]int, error) {
	plans, err := s.st.ListPlans(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[int64]int{}
	for _, p := range plans {
		if !p.ClosedAt.IsZero() {
			continue
		}
		items, err := s.st.PlanItems(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if !it.DoneAt.IsZero() {
				continue
			}
			if b, ok := out[it.Host.ID]; !ok || it.Batch < b {
				out[it.Host.ID] = it.Batch
			}
		}
	}
	return out, nil
}

// changeView is a proposal in the host tool's output.
type changeView struct {
	ID         string    `json:"id"`
	Action     *string   `json:"action"`
	Operations []string  `json:"operations"`
	State      string    `json:"state"`
	InFlight   bool      `json:"in_flight"`
	Auto       bool      `json:"auto"`
	URL        string    `json:"url"`
	Detail     string    `json:"detail,omitempty"`
	At         time.Time `json:"at"`
	FirstAt    time.Time `json:"first_at"`
	Hosts      int       `json:"hosts"`
	// Source is "tool" (the change-management tool) or "amp" (a
	// hand-off's Amp thread, followed by Heimdall), and PRURL the pull
	// request an Amp thread opened, once known.
	Source string `json:"source"`
	PRURL  string `json:"pr_url,omitempty"`
}

// hostProposals are the host's proposals, newest first, at most 20, and
// whether any is still under way.
func (s *Server) hostProposals(ctx context.Context, hostID int64) ([]changeView, bool, error) {
	cs, err := s.st.ChangesForHost(ctx, hostID, 20)
	if err != nil {
		return nil, false, err
	}
	out := []changeView{}
	inFlight := false
	for _, c := range cs {
		v := changeView{ID: c.ExtID, Operations: c.Operations, State: c.State, InFlight: c.InFlight(), Auto: c.Auto, URL: c.URL,
			Detail: c.Detail, At: c.At, FirstAt: c.FirstAt, Hosts: len(c.Hosts), Source: c.Source, PRURL: c.PRURL}
		if v.Operations == nil {
			v.Operations = []string{}
		}
		if c.Action != "" {
			a := c.Action
			v.Action = &a
		}
		inFlight = inFlight || v.InFlight
		out = append(out, v)
	}
	return out, inFlight, nil
}
