// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"slices"
	"time"

	"github.com/realmwatch/heimdall/internal/auth"
	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/store"
)

// Following hand-offs' Amp threads (internal/amptrack): a thread started
// through Amp's API is recorded here, and the poller shows its state as a
// proposal (host pages, Proposals) and on the site page.

// AmpKeyPurpose binds sealed personal Amp keys, for the thread poller,
// which opens them to follow a user's threads.
const AmpKeyPurpose = ampKeyPurpose

// trackThread records a thread a hand-off just started, when its starter
// can follow it (Amp's API; the CLI can't).
func (s *server) trackThread(ctx context.Context, v *auth.Viewer, t handoffTarget, kind, requestID, thread string) {
	if thread == "" || !handoff.ThreadIDRe.MatchString(thread) {
		return
	}
	if _, ok := t.agent.Starter.(handoff.Tracker); !ok {
		return
	}
	hosts := []int64{t.host.ID}
	for _, r := range t.rows {
		if r.Org != t.host.OrgSlug || r.Host == t.host.Name {
			continue
		}
		if h, err := s.st.HostByName(ctx, r.Org, r.Host); err == nil && !slices.Contains(hosts, h.ID) {
			hosts = append(hosts, h.ID)
		}
	}
	th := store.AmpThread{ThreadID: thread, OrgID: t.host.OrgID, HostID: t.host.ID, HostIDs: hosts, SiteRoot: t.site.Root,
		Repo: t.repo.Repo(), Kind: kind, RequestID: requestID, Agent: t.agent.Name, StartedBy: actorOf(v),
		Personal: t.as == asPersonal, StartedAt: s.now(), NextPollAt: s.now().Add(ampFirstPoll)}
	if th.Personal {
		th.UserID = v.UserID
	}
	if _, err := s.st.AddAmpThread(ctx, th); err != nil {
		s.log.Warn("amp thread not recorded: it won't be followed", "thread", thread, "err", err)
	}
}

// ampFirstPoll is when a new thread is first polled: once Amp has had
// time to start its orb.
const ampFirstPoll = time.Minute

// ampThreadView is a site's Amp thread on its page.
type ampThreadView struct {
	store.AmpThread
	Label, Class string
	KindLabel    string // "Security" or "PHP upgrade"
	SafePR       string // its pull request, when it's on the site's repository
}

// siteAmpThreads are the site's newest Amp threads, for its page.
func (s *server) siteAmpThreads(ctx context.Context, hostID int64, root string) []ampThreadView {
	ts, err := s.st.AmpThreadsForSite(ctx, hostID, root, 3)
	if err != nil {
		s.log.Warn("listing a site's amp threads failed", "err", err)
		return nil
	}
	var out []ampThreadView
	for _, t := range ts {
		v := ampThreadView{AmpThread: t, KindLabel: "Security"}
		if t.Kind == handoff.KindPHP {
			v.KindLabel = "PHP upgrade"
		}
		switch {
		case t.State == store.AmpThreadUntracked:
			v.Label, v.Class = "not followed", "muted"
		case t.State == handoff.AgentError:
			v.Label, v.Class = "failed", "bad"
		case t.State == handoff.AgentAwaitingApproval:
			v.Label, v.Class = "awaiting approval", "warn"
		case t.State == handoff.AgentIdle && t.PRURL != "":
			v.Label, v.Class = "done", "ok"
		case t.State == handoff.AgentIdle:
			v.Label, v.Class = "finished, no PR", "warn"
		default:
			v.Label, v.Class = "working", "info"
		}
		if handoff.ValidPullRequest(t.Repo, t.PRURL) {
			v.SafePR = t.PRURL
		}
		out = append(out, v)
	}
	return out
}
