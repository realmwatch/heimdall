// SPDX-License-Identifier: AGPL-3.0-or-later

package handoff

import (
	"slices"
	"testing"
)

func TestLabels(t *testing.T) {
	if got := Labels(KindSecurity, "0123456789abcdef"); !slices.Equal(got, []string{"heimdall", "security", "req-0123456789abcdef"}) {
		t.Errorf("labels %v", got)
	}
	// Anything Amp wouldn't take is left out.
	if got := Labels("Bad Kind", "x y"); !slices.Equal(got, []string{"heimdall"}) {
		t.Errorf("labels %v", got)
	}
	for l, ok := range map[string]bool{"php": true, "req-1a": true, "-x": false, "x-": false, "A": false, "a_b": false, "": false} {
		if ValidLabel(l) != ok {
			t.Errorf("ValidLabel(%q) = %v", l, !ok)
		}
	}
}

func TestFindPullRequest(t *testing.T) {
	const repo = "git@github.com:acme/example.com.git"
	msgs := [][]byte{
		[]byte(`{"role":"user","content":"Fix https://github.com/acme/example.com/pull/1 like before"}`),
		[]byte(`{"role":"assistant","content":[{"type":"text","text":"Opened https://github.com/acme/example.com/pull/41 then https://github.com/acme/example.com/pull/42."}]}`),
		[]byte(`{"role":"assistant","content":"Also see https://github.com/acme/other/pull/7 and https://evil.example/acme/example.com/pull/9"}`),
	}
	// The newest message with a pull request on the repository wins, and
	// within it the last one; other repositories and hosts are ignored.
	if got := FindPullRequest(repo, msgs); got != "https://github.com/acme/example.com/pull/42" {
		t.Errorf("got %q", got)
	}
	if got := FindPullRequest(repo, msgs[2:]); got != "" {
		t.Errorf("other repositories: %q", got)
	}
	if got := FindPullRequest("https://gitlab.com/acme/group/app", [][]byte{[]byte(`"see https://gitlab.com/acme/group/app/-/merge_requests/12#note"`)}); got != "https://gitlab.com/acme/group/app/-/merge_requests/12" {
		t.Errorf("gitlab %q", got)
	}
	if got := FindPullRequest("https://bitbucket.org/acme/app", [][]byte{[]byte(`https://bitbucket.org/acme/app/pull-requests/3/`)}); got != "https://bitbucket.org/acme/app/pull-requests/3" {
		t.Errorf("bitbucket %q", got)
	}
	// Case doesn't matter for the repository; an issue isn't a pull request.
	if got := FindPullRequest(repo, [][]byte{[]byte(`https://github.com/Acme/Example.com/pull/5 https://github.com/acme/example.com/issues/6`)}); got != "https://github.com/Acme/Example.com/pull/5" {
		t.Errorf("case %q", got)
	}
	if FindPullRequest("", msgs) != "" || FindPullRequest(repo, nil) != "" {
		t.Error("no repository or no messages")
	}
	if !ValidPullRequest(repo, "https://github.com/acme/example.com/pull/42") || ValidPullRequest(repo, "https://github.com/acme/other/pull/42") ||
		ValidPullRequest(repo, "https://github.com/acme/example.com/pull/42?x=1") || ValidPullRequest(repo, "") {
		t.Error("ValidPullRequest")
	}
}
