// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/store"
)

// trackingStarter is an Amp API starter: it can follow its threads.
type trackingStarter struct{ *fakeStarter }

func (trackingStarter) ThreadState(context.Context, string) (handoff.ThreadState, error) {
	return handoff.ThreadState{State: handoff.AgentWorking}, nil
}
func (trackingStarter) ThreadMessages(context.Context, string, int) ([][]byte, error) {
	return nil, nil
}

// A hand-off through Amp's API is followed: it shows as an Amp proposal
// on the host page, and on the site page with its pull request once it's
// done.
func TestHandoffAmpTracked(t *testing.T) {
	t.Parallel()
	fs := &fakeStarter{id: testThread}
	e := handoffEnv(t, handoff.Agent{Name: "amp", Starter: trackingStarter{fs}})
	host := e.seedSites()
	asRole(e, host.OrgID, store.RoleOperator)
	if err := e.st.SetSiteRepo(t.Context(), "test", host.ID, siteRoot, "https://github.com/acme/example.com"); err != nil {
		t.Fatal(err)
	}
	form, _ := confirm(t, e, "amp")
	e.post("/hosts/acme/app-01/handoff", form, signedIn(e), origin(e.baseURL))
	reqs := fs.started()
	if len(reqs) != 1 || !slices.Equal(reqs[0].Labels, []string{"heimdall", "security", "req-" + reqs[0].RequestID}) || reqs[0].Kind != handoff.KindSecurity {
		t.Fatalf("thread request %+v", reqs)
	}
	th, err := e.st.AmpThreadByID(t.Context(), testThread)
	if err != nil || th.HostID != host.ID || th.SiteRoot != siteRoot || th.Kind != handoff.KindSecurity || th.Agent != "amp" ||
		th.Repo != "https://github.com/acme/example.com" || th.Personal || th.RequestID != reqs[0].RequestID {
		t.Fatalf("thread %+v %v", th, err)
	}

	site := e.get(siteURL("acme", "app-01", siteRoot), signedIn(e)).Body.String()
	if !strings.Contains(site, `id="amp-threads"`) || !strings.Contains(site, "Security · working") || strings.Contains(site, "PR ↗") {
		t.Errorf("site page while it works:\n%s", ampFact(site))
	}
	hostPage := e.get("/hosts/acme/app-01", signedIn(e)).Body.String()
	if !strings.Contains(hostPage, "handoff.security") || !strings.Contains(hostPage, `title="A hand-off's Amp thread, followed by Heimdall">Amp</span>`) {
		t.Error("the host page doesn't list the hand-off's thread")
	}

	// Done, with its pull request.
	pr := "https://github.com/acme/example.com/pull/7"
	if err := e.st.UpdateAmpThread(t.Context(), th, store.AmpThreadUpdate{State: handoff.AgentIdle, PRURL: pr, NextPoll: testNow, Finished: true,
		Change: store.ChangeDone, Detail: "PR: " + pr}, testNow.Add(1)); err != nil {
		t.Fatal(err)
	}
	site = e.get(siteURL("acme", "app-01", siteRoot), signedIn(e)).Body.String()
	if !strings.Contains(site, "Security · done") || !strings.Contains(site, `href="`+pr+`"`) {
		t.Errorf("site page once done:\n%s", ampFact(site))
	}
	if p := e.get("/proposals", signedIn(e)).Body.String(); !strings.Contains(p, `href="`+pr+`"`) {
		t.Error("Proposals doesn't link the pull request")
	}
}

// A CLI starter can't follow its threads: nothing is recorded.
func TestHandoffAmpCLINotTracked(t *testing.T) {
	t.Parallel()
	fs := &fakeStarter{id: testThread}
	e := handoffEnv(t, handoff.Agent{Name: "amp", Starter: fs})
	host := e.seedSites()
	asRole(e, host.OrgID, store.RoleOperator)
	if err := e.st.SetSiteRepo(t.Context(), "test", host.ID, siteRoot, "https://github.com/acme/example.com"); err != nil {
		t.Fatal(err)
	}
	form, _ := confirm(t, e, "amp")
	e.post("/hosts/acme/app-01/handoff", form, signedIn(e), origin(e.baseURL))
	if _, err := e.st.AmpThreadByID(t.Context(), testThread); err == nil {
		t.Error("a CLI thread was recorded")
	}
	if strings.Contains(e.get(siteURL("acme", "app-01", siteRoot), signedIn(e)).Body.String(), `id="amp-threads"`) {
		t.Error("the site page lists threads it doesn't follow")
	}
}

func ampFact(page string) string {
	_, s, _ := strings.Cut(page, `id="amp-threads"`)
	s, _, _ = strings.Cut(s, "</div>")
	return s
}
