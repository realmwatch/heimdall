// SPDX-License-Identifier: AGPL-3.0-or-later

package handoff

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Following a hand-off's Amp thread (internal/amptrack): a Starter that
// talks to Amp's thread API can also say how the thread is doing and read
// its messages, so the hub can show its state and the pull request it
// opened.

// Tracker reads a thread's state and messages.
type Tracker interface {
	ThreadState(ctx context.Context, id string) (ThreadState, error)
	// ThreadMessages returns the thread's messages, oldest first, each as
	// the API's raw JSON (its fields aren't stable, so they're scanned
	// whole), at most the newest max.
	ThreadMessages(ctx context.Context, id string, max int) ([][]byte, error)
}

// Amp's agent states.
const (
	AgentWorking          = "working"
	AgentIdle             = "idle"
	AgentAwaitingApproval = "awaiting_approval"
	AgentError            = "error"
)

// ThreadState is a thread's agent state; State is "" until the agent
// first reports one.
type ThreadState struct {
	State     string
	UpdatedAt time.Time
	Archived  bool
}

// ErrThreadGone: the thread doesn't exist or the key can't read it any
// more (404); following it stops.
var ErrThreadGone = errors.New("amp: the thread is gone, or this key can't read it")

// ErrThreadDenied: the key was refused (401 or 403); following it stops.
var ErrThreadDenied = errors.New("amp: the key was refused")

// Hand-off kinds, for a thread's labels and the proposal it shows as.
const (
	KindSecurity = "security"
	KindPHP      = "php"
)

// labelRe is a label Amp accepts: lowercase letters, digits and hyphens.
var labelRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Labels are a hand-off thread's labels: "heimdall", its kind and its
// request ID, each valid for Amp.
func Labels(kind, requestID string) []string {
	out := []string{"heimdall"}
	for _, l := range []string{kind, "req-" + requestID} {
		if len(l) <= 64 && labelRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// ValidLabel reports whether Amp accepts l as a label.
func ValidLabel(l string) bool { return len(l) <= 64 && labelRe.MatchString(l) }

// prURLRe finds https URLs in a message's JSON.
var prURLRe = regexp.MustCompile(`https://[A-Za-z0-9.\-]+(?::[0-9]{1,5})?/[A-Za-z0-9._~/%-]+`)

// prPathRe is a pull or merge request's path after the repository:
// GitHub's /pull/N, GitLab's /-/merge_requests/N and Bitbucket's
// /pull-requests/N.
var prPathRe = regexp.MustCompile(`^(.+?)(/pull/[0-9]{1,9}|/-/merge_requests/[0-9]{1,9}|/pull-requests/[0-9]{1,9})/?$`)

// FindPullRequest finds the pull request a thread opened on repo: the last
// pull or merge request URL on repo in the newest message that has one.
// URLs on other repositories, or anything else, are ignored; "" when
// there's none.
func FindPullRequest(repo string, messages [][]byte) string {
	key := repoKeyOf(repo)
	if key == "" {
		return ""
	}
	for i := len(messages) - 1; i >= 0; i-- {
		found := ""
		for _, u := range prURLRe.FindAllString(string(messages[i]), -1) {
			if pr := matchPR(key, strings.TrimRight(u, ".,;:")); pr != "" {
				found = pr
			}
		}
		if found != "" {
			return found
		}
	}
	return ""
}

// matchPR is u when it's a pull request on the repository with key, as
// the canonical https URL; "" otherwise.
func matchPR(key, u string) string {
	if len(u) > 512 {
		return ""
	}
	m := prPathRe.FindStringSubmatch(u)
	if m == nil || !strings.EqualFold(repoKeyOf(m[1]), key) {
		return ""
	}
	return m[1] + m[2]
}

// ValidPullRequest reports whether u is a pull request URL on repo, as
// FindPullRequest would return it.
func ValidPullRequest(repo, u string) bool {
	key := repoKeyOf(repo)
	return key != "" && u != "" && matchPR(key, u) == u
}

// repoKeyOf is RepoKey of repo however it's written; "" when it isn't one.
func repoKeyOf(repo string) string {
	n, err := NormalizeRepo(repo)
	if err != nil {
		return ""
	}
	return RepoKey(n)
}
