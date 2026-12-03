// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/realmwatch/heimdall/internal/handoff"
)

const apiThread = "T-12345678-aaaa-bbbb-cccc-000000000001"

// fakeAmpAPI is Amp's API: it records each request and answers with
// handler.
type fakeAmpAPI struct {
	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	handler func(w http.ResponseWriter, r *http.Request)
}

func newFakeAmpAPI(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*fakeAmpAPI, *ampAPI) {
	f := &fakeAmpAPI{handler: h}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs, f.bodies = append(f.reqs, r), append(f.bodies, string(b))
		f.mu.Unlock()
		f.handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return f, &ampAPI{key: "sgamp_test_key", hc: srv.Client(), base: srv.URL + "/api/v2", orbSize: "a1.small", mode: "medium"}
}

func (f *fakeAmpAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func TestAmpAPIStartThread(t *testing.T) {
	f, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"thread":{"id":"`+apiThread+`","url":"https://evil.example/x","agentMode":"medium"}}`)
	})
	th, err := api.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "Fix it", Title: "Heimdall hand-off · acme/app · 0123456789abcdef",
		Project: "0d0c0b0a-0000-0000-0000-000000000001", Labels: []string{"heimdall", "security", "Bad Label", "req-0123456789abcdef"}})
	if err != nil || th.ID != apiThread || th.URL != "https://ampcode.com/threads/"+apiThread {
		t.Fatalf("%+v %v", th, err)
	}
	r := f.reqs[0]
	if r.Method != http.MethodPost || r.URL.Path != "/api/v2/threads" || r.Header.Get("Authorization") != "Bearer sgamp_test_key" ||
		r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request %s %s %v", r.Method, r.URL.Path, r.Header)
	}
	var body ampCreate
	if err := json.Unmarshal([]byte(f.bodies[0]), &body); err != nil {
		t.Fatal(err)
	}
	if body.Project != "0d0c0b0a-0000-0000-0000-000000000001" || body.Message != "Fix it" || body.OrbSize != "a1.small" || body.AgentMode != "medium" ||
		!slices.Equal(body.Labels, []string{"heimdall", "security", "req-0123456789abcdef"}) || !strings.HasPrefix(body.Title, "Heimdall hand-off") {
		t.Errorf("body %+v", body)
	}
	// No project, no request.
	if _, err := api.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x"}); !errors.Is(err, handoff.ErrNoProject) || f.count() != 1 {
		t.Errorf("no project: %v", err)
	}
}

// A refused start says why for the operator, never holds the key, and
// is never retried: the API has no idempotency key.
func TestAmpAPIStartThreadFails(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusUnauthorized:        "refused the key",
		http.StatusPaymentRequired:     "out of credits",
		http.StatusForbidden:           "amp.api:threads:write",
		http.StatusNotFound:            "can't find the project",
		http.StatusTooManyRequests:     "rate limit",
		http.StatusInternalServerError: "HTTP 500",
	} {
		f, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"nope for sgamp_test_key"}`)
		})
		_, err := api.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x", Project: "0d0c0b0a-0000-0000-0000-000000000001"})
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nope for [key]") || strings.Contains(err.Error(), "sgamp_test_key") {
			t.Errorf("%d: %v", status, err)
		}
		if f.count() != 1 {
			t.Errorf("%d: %d requests: a start is never retried", status, f.count())
		}
	}
	// A 201 without a thread ID is a failure too.
	_, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"thread":{"id":"nope"}}`)
	})
	if _, err := api.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x", Project: "0d0c0b0a-0000-0000-0000-000000000001"}); err == nil {
		t.Error("a thread ID that isn't one")
	}
}

func TestAmpAPIThreadState(t *testing.T) {
	state := `{"id":"` + apiThread + `","creatorUserID":"u","archived":false,"agentState":{"state":"awaiting_approval","updatedAt":"2026-12-03T10:00:00Z"}}`
	status := http.StatusOK
	f, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, state)
	})
	st, err := api.ThreadState(t.Context(), apiThread)
	if err != nil || st.State != handoff.AgentAwaitingApproval || st.UpdatedAt.IsZero() || f.reqs[0].URL.Path != "/api/v2/threads/"+apiThread+"/metadata" {
		t.Errorf("%+v %v", st, err)
	}
	// Before the agent reports, there's no state; one Amp added since
	// counts as still going.
	state = `{"id":"` + apiThread + `","creatorUserID":"u"}`
	if st, err := api.ThreadState(t.Context(), apiThread); err != nil || st.State != "" {
		t.Errorf("unset: %+v %v", st, err)
	}
	state = `{"id":"` + apiThread + `","creatorUserID":"u","agentState":{"state":"thinking"}}`
	if st, _ := api.ThreadState(t.Context(), apiThread); st.State != handoff.AgentWorking {
		t.Errorf("new state: %+v", st)
	}
	state = `{"error":"no"}`
	for code, want := range map[int]error{http.StatusNotFound: handoff.ErrThreadGone, http.StatusForbidden: handoff.ErrThreadDenied, http.StatusUnauthorized: handoff.ErrThreadDenied} {
		status = code
		if _, err := api.ThreadState(t.Context(), apiThread); !errors.Is(err, want) {
			t.Errorf("%d: %v", code, err)
		}
	}
	status = http.StatusBadGateway
	if _, err := api.ThreadState(t.Context(), apiThread); err == nil || errors.Is(err, handoff.ErrThreadGone) || errors.Is(err, handoff.ErrThreadDenied) {
		t.Errorf("a passing failure: %v", err)
	}
	// An ID that isn't one never reaches the API.
	n := f.count()
	if _, err := api.ThreadState(t.Context(), "../actor"); !errors.Is(err, handoff.ErrThreadGone) || f.count() != n {
		t.Errorf("bad ID: %v", err)
	}
}

func TestAmpAPIThreadMessages(t *testing.T) {
	_, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "":
			io.WriteString(w, `{"nextCursor":"c2","messages":[{"messageID":"1"},{"messageID":"2"}]}`)
		case "c2":
			io.WriteString(w, `{"nextCursor":"","messages":[{"messageID":"3","text":"https://github.com/acme/app/pull/9"}]}`)
		}
	})
	msgs, err := api.ThreadMessages(t.Context(), apiThread, 2)
	if err != nil || len(msgs) != 2 || !strings.Contains(string(msgs[0]), `"2"`) || !strings.Contains(string(msgs[1]), "pull/9") {
		t.Fatalf("%q %v", msgs, err)
	}
	if pr := handoff.FindPullRequest("https://github.com/acme/app", msgs); pr != "https://github.com/acme/app/pull/9" {
		t.Errorf("pr %q", pr)
	}
}

func TestAmpAPIActor(t *testing.T) {
	_, api := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"actor":{"type":"user","id":"u1","scopes":["amp.api:threads:write","amp.api:threads:read"]}}`)
	})
	a, err := api.Actor(t.Context())
	if err != nil || a.Type != "user" || len(missingScopes(a.Scopes)) != 0 {
		t.Errorf("%+v %v %v", a, err, missingScopes(a.Scopes))
	}
	if m := missingScopes([]string{"amp.api:threads.meta:read"}); !slices.Equal(m, []string{"amp.api:threads:write", "amp.api:threads.contents:read"}) {
		t.Errorf("missing %v", m)
	}
}

// A personal key gets its own API starter, with the agent's settings.
func TestPersonalAmpAPI(t *testing.T) {
	_, svc := newFakeAmpAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sgamp_user_key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"actor":{"type":"user","id":"u2","scopes":["amp.api:threads:write","amp.api:threads.meta:read","amp.api:threads.contents:read"]}}`)
	})
	p := &personalAmp{base: t.TempDir(), lists: map[string]*ampProjectCache{}}
	agent := handoff.Agent{Name: "amp", Starter: svc}
	st, ok := p.Starter(agent, 7, "sgamp_user_key").(*ampAPI)
	if !ok || st.key != "sgamp_user_key" || st.orbSize != "a1.small" || st.cli != nil {
		t.Fatalf("starter %+v", st)
	}
	if _, ok := any(st).(handoff.Tracker); !ok {
		t.Error("a personal API starter can't follow threads")
	}
	if err := p.Check(t.Context(), agent, 7, "sgamp_user_key"); err != nil {
		t.Errorf("check: %v", err)
	}
	if err := p.Check(t.Context(), agent, 7, "sgamp_wrong_key_123"); err == nil || strings.Contains(err.Error(), "sgamp_wrong_key_123") {
		t.Errorf("wrong key: %v", err)
	}
}
