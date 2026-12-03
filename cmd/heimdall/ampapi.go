// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/handoff"
	"github.com/realmwatch/heimdall/internal/netx"
)

// An Amp agent with transport = "api" (the default) starts threads with
// Amp's thread API (POST /api/v2/threads) and follows them
// (internal/amptrack) by reading their state and messages. The Amp CLI,
// when it's installed, still lists the projects: Amp's API lists them
// only for workspace apps, not the access tokens threads start with.
//
// A thread start is never retried: the API has no idempotency key, so a
// retry could start a second thread.

// ampAPIBase is Amp's API; a seam for tests.
var ampAPIBase = "https://ampcode.com/api/v2"

// ampAPIClient is the API's HTTP client: HTTPS to ampcode.com only. A seam
// for tests.
var ampAPIClient = func() *http.Client { return netx.New(netx.AmpHosts, "heimdall/"+version).HTTPClient() }

// Caps on what's read from the API.
const (
	ampAPIBodyMax     = 1 << 20  // a thread or the actor
	ampAPIMessagesMax = 16 << 20 // one page of messages
	ampAPIErrMax      = 4 << 10
	ampMessagePage    = 100
	ampMessagePages   = 20
)

// ampAPI starts and follows Amp threads with one key.
type ampAPI struct {
	key           string
	hc            *http.Client
	orbSize, mode string
	cli           *ampStarter // lists projects; nil when the CLI isn't installed
	base          string
}

func newAmpAPI(key, orbSize, mode string, cli *ampStarter) *ampAPI {
	return &ampAPI{key: key, hc: ampAPIClient(), orbSize: orbSize, mode: mode, cli: cli, base: ampAPIBase}
}

// errNoAmpCLI: with no CLI, projects can't be listed.
var errNoAmpCLI = errors.New("amp: listing projects needs the Amp CLI on the hub (Amp's API lists projects only for workspace apps, not access tokens; see docs/deployment.md)")

// Projects lists the projects with the CLI, as the CLI transport does.
func (a *ampAPI) Projects(ctx context.Context) ([]handoff.Project, error) {
	if a.cli == nil {
		return nil, errNoAmpCLI
	}
	return a.cli.Projects(ctx)
}

// ampCreate is POST /threads' body.
type ampCreate struct {
	Project   string   `json:"project"`
	Message   string   `json:"message"`
	Title     string   `json:"title,omitempty"`
	Labels    []string `json:"labels,omitempty"`
	AgentMode string   `json:"agentMode,omitempty"`
	OrbSize   string   `json:"orbSize,omitempty"`
}

// StartThread starts the hand-off's thread. It's never retried.
func (a *ampAPI) StartThread(ctx context.Context, req handoff.ThreadRequest) (handoff.Thread, error) {
	if !handoff.ProjectIDRe.MatchString(req.Project) {
		return handoff.Thread{}, handoff.ErrNoProject
	}
	body := ampCreate{Project: req.Project, Message: req.Prompt, Title: req.Title, AgentMode: a.mode, OrbSize: a.orbSize}
	for _, l := range req.Labels {
		if handoff.ValidLabel(l) && len(body.Labels) < 20 && !slices.Contains(body.Labels, l) {
			body.Labels = append(body.Labels, l)
		}
	}
	var out struct {
		Thread struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"thread"`
	}
	if err := a.do(ctx, http.MethodPost, "/threads", body, ampAPIBodyMax, &out, http.StatusCreated, http.StatusOK); err != nil {
		return handoff.Thread{}, err
	}
	if !handoff.ThreadIDRe.MatchString(out.Thread.ID) {
		return handoff.Thread{}, errors.New("amp: the API's thread ID doesn't look like one")
	}
	return handoff.Thread{ID: out.Thread.ID, URL: handoff.ThreadURL(out.Thread.ID)}, nil
}

// ThreadState reads the thread's agent state.
func (a *ampAPI) ThreadState(ctx context.Context, id string) (handoff.ThreadState, error) {
	if !handoff.ThreadIDRe.MatchString(id) {
		return handoff.ThreadState{}, handoff.ErrThreadGone
	}
	var out struct {
		Archived   bool `json:"archived"`
		AgentState *struct {
			State     string    `json:"state"`
			UpdatedAt time.Time `json:"updatedAt"`
		} `json:"agentState"`
	}
	if err := a.do(ctx, http.MethodGet, "/threads/"+id+"/metadata", nil, ampAPIBodyMax, &out, http.StatusOK); err != nil {
		return handoff.ThreadState{}, threadErr(err)
	}
	st := handoff.ThreadState{Archived: out.Archived}
	if out.AgentState != nil {
		switch s := out.AgentState.State; s {
		case handoff.AgentWorking, handoff.AgentIdle, handoff.AgentAwaitingApproval, handoff.AgentError:
			st.State = s
		default:
			if s != "" {
				st.State = handoff.AgentWorking // a state Amp added since: treat as still going
			}
		}
		st.UpdatedAt = out.AgentState.UpdatedAt
	}
	return st, nil
}

// ThreadMessages reads the thread's messages, oldest first, keeping the
// newest max.
func (a *ampAPI) ThreadMessages(ctx context.Context, id string, max int) ([][]byte, error) {
	if !handoff.ThreadIDRe.MatchString(id) {
		return nil, handoff.ErrThreadGone
	}
	var all [][]byte
	cursor := ""
	for page := 0; page < ampMessagePages; page++ {
		q := url.Values{"limit": {strconv.Itoa(ampMessagePage)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var out struct {
			NextCursor string            `json:"nextCursor"`
			Messages   []json.RawMessage `json:"messages"`
		}
		if err := a.do(ctx, http.MethodGet, "/threads/"+id+"/messages?"+q.Encode(), nil, ampAPIMessagesMax, &out, http.StatusOK); err != nil {
			return nil, threadErr(err)
		}
		for _, m := range out.Messages {
			all = append(all, []byte(m))
		}
		if len(all) > max {
			all = all[len(all)-max:]
		}
		if out.NextCursor == "" || out.NextCursor == cursor {
			break
		}
		cursor = out.NextCursor
	}
	return all, nil
}

// ampActor is GET /actor's: who the key acts as and its scopes.
type ampActor struct {
	Type   string   `json:"type"`
	ID     string   `json:"id"`
	Scopes []string `json:"scopes"`
}

// Actor checks the key without starting anything.
func (a *ampAPI) Actor(ctx context.Context) (ampActor, error) {
	var out struct {
		Actor ampActor `json:"actor"`
	}
	err := a.do(ctx, http.MethodGet, "/actor", nil, ampAPIBodyMax, &out, http.StatusOK)
	return out.Actor, err
}

// ampScopes are the scopes hand-offs need, each with its deprecated
// names, which Amp still accepts.
var ampScopes = [][]string{
	{"amp.api:threads:write", "amp.api:threads:create"},
	{"amp.api:threads.meta:read", "amp.api:threads:read", "amp.api:threads:view"},
	{"amp.api:threads.contents:read", "amp.api:threads:read", "amp.api:threads:view"},
}

// missingScopes are the scopes hand-offs need that the key lacks.
func missingScopes(have []string) []string {
	var out []string
	for _, names := range ampScopes {
		if !slices.ContainsFunc(names, func(n string) bool { return slices.Contains(have, n) }) {
			out = append(out, names[0])
		}
	}
	return out
}

// ampAPIError is a refused request, said for the operator. It never holds
// the key.
type ampAPIError struct {
	Status int
	Msg    string
}

func (e *ampAPIError) Error() string { return e.Msg }

// threadErr maps a refused poll to handoff's errors.
func threadErr(err error) error {
	var ae *ampAPIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusNotFound:
			return handoff.ErrThreadGone
		case http.StatusUnauthorized, http.StatusForbidden:
			return handoff.ErrThreadDenied
		}
	}
	return err
}

func (a *ampAPI) do(ctx context.Context, method, path string, in any, max int64, out any, ok ...int) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "heimdall/"+version)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return fmt.Errorf("amp: %s %s: %w", method, apiPath(path), a.mask(err))
	}
	defer resp.Body.Close()
	if !slices.Contains(ok, resp.StatusCode) {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, ampAPIErrMax))
		return &ampAPIError{Status: resp.StatusCode, Msg: a.mask(errors.New(ampStatusText(resp.StatusCode, raw))).Error()}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return fmt.Errorf("amp: %s %s: %w", method, apiPath(path), err)
	}
	if int64(len(b)) > max {
		return fmt.Errorf("amp: %s %s: the response is over %d bytes", method, apiPath(path), max)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("amp: %s %s: %w", method, apiPath(path), err)
	}
	return nil
}

// apiPath is a request's path without its query, for errors.
func apiPath(p string) string {
	p, _, _ = strings.Cut(p, "?")
	return p
}

// mask keeps the key out of an error.
func (a *ampAPI) mask(err error) error {
	if a.key == "" || !strings.Contains(err.Error(), a.key) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), a.key, "[key]"))
}

// ampStatusText says what a refused request means, with Amp's own message
// (one line, capped).
func ampStatusText(status int, raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	json.Unmarshal(raw, &e)
	msg := strings.Join(strings.Fields(e.Error), " ")
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	var s string
	switch {
	case status == http.StatusBadRequest:
		s = "amp: Amp refused the request"
	case status == http.StatusUnauthorized:
		s = "amp: Amp refused the key: it's expired, revoked or wrong (store a new one)"
	case status == http.StatusPaymentRequired:
		s = "amp: the Amp account is out of credits"
	case status == http.StatusForbidden:
		s = "amp: Amp says this key may not do that: it needs the amp.api:threads:write scope, access to the project, and personal access tokens allowed in the workspace"
	case status == http.StatusNotFound:
		s = "amp: Amp can't find the project or thread, or this key can't use it"
	case status == http.StatusTooManyRequests:
		s = "amp: Amp's rate limit (over 100 threads a minute): try again shortly"
	case status >= 500:
		s = fmt.Sprintf("amp: Amp's API failed (HTTP %d)", status)
	default:
		s = fmt.Sprintf("amp: Amp's API answered HTTP %d", status)
	}
	if msg != "" {
		s += " (" + msg + ")"
	}
	return s
}
