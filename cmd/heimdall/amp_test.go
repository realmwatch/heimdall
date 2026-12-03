// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/config"
	"github.com/realmwatch/heimdall/internal/handoff"
)

// fakeAmp writes a stand-in for the Amp CLI that records its arguments,
// environment and stdin in dir, then prints out and exits with code.
func fakeAmp(t *testing.T, dir, out string, code int) string {
	t.Helper()
	path := filepath.Join(dir, "amp-cli")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > " + dir + "/args\nenv > " + dir + "/env\ncat > " + dir + "/stdin\n" +
		"printf '%s\\n' '" + out + "'\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAmpStarter(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/heimdall.service")
	t.Setenv("HEIMDALL_SECRET", "nope")
	s := &ampStarter{path: fakeAmp(t, dir, "Started https://ampcode.com/threads/T-12345678-aaaa-bbbb-cccc-000000000000", 0),
		key: "sgamp_test_key", home: filepath.Join(dir, "home", "amp")}
	th, err := s.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "**Heimdall hand-off**\n```json\n{}\n```\n",
		Title: "Heimdall hand-off · acme/app · 0123456789abcdef", Project: "https://github.com/acme/app"})
	if err != nil || th.ID != "T-12345678-aaaa-bbbb-cccc-000000000000" || th.URL != "https://ampcode.com/threads/"+th.ID {
		t.Fatalf("thread %+v %v", th, err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if want := "--execute\n--orb-execute\n--no-archive-after-execute\n--title\nHeimdall hand-off · acme/app · 0123456789abcdef\n--project\nhttps://github.com/acme/app\n"; string(args) != want {
		t.Errorf("args:\n%s", args)
	}
	if stdin, _ := os.ReadFile(filepath.Join(dir, "stdin")); string(stdin) != "**Heimdall hand-off**\n```json\n{}\n```\n" {
		t.Errorf("stdin %q", stdin)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "env"))
	for _, want := range []string{"AMP_API_KEY=sgamp_test_key\n", "HOME=" + s.home + "\n", "AMP_SKIP_UPDATE_CHECK=1\n", "BUN_JSC_useJIT=0\n"} {
		if !bytes.Contains(env, []byte(want)) {
			t.Errorf("env lacks %q", want)
		}
	}
	// None of the hub's own environment (its credentials directory above all).
	if bytes.Contains(env, []byte("CREDENTIALS_DIRECTORY")) || bytes.Contains(env, []byte("HEIMDALL_SECRET")) {
		t.Errorf("the hub's environment leaked:\n%s", env)
	}
	if fi, err := os.Stat(s.home); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("home %v %v", fi, err)
	}
}

func TestAmpStarterFails(t *testing.T) {
	dir := t.TempDir()
	// A failure says why, with the key masked.
	s := &ampStarter{path: fakeAmp(t, dir, "error: invalid key sgamp_test_key", 1), key: "sgamp_test_key", home: filepath.Join(dir, "amp")}
	_, err := s.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x", Title: "t"})
	if err == nil || !strings.Contains(err.Error(), "invalid key [key]") || strings.Contains(err.Error(), "sgamp_test_key") {
		t.Errorf("err = %v", err)
	}
	// No URL in the output is a failure too.
	s.path = fakeAmp(t, dir, "done", 0)
	if _, err := s.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x", Title: "t"}); err == nil || !strings.Contains(err.Error(), "no thread URL") {
		t.Errorf("err = %v", err)
	}
	// A thread that started counts even if the CLI then failed.
	s.path = fakeAmp(t, dir, "https://ampcode.com/threads/T-12345678-aaaa-bbbb-cccc-000000000001 then lost the connection", 1)
	if th, err := s.StartThread(t.Context(), handoff.ThreadRequest{Prompt: "x", Title: "t"}); err != nil || th.ID != "T-12345678-aaaa-bbbb-cccc-000000000001" {
		t.Errorf("%+v %v", th, err)
	}
}

func TestHandoffAgentsAmp(t *testing.T) {
	dir := t.TempDir()
	amp := fakeAmp(t, dir, "", 0)
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("sgamp_test_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Database = filepath.Join(dir, "heimdall.db")
	cfg.Agents = []config.Agent{{Name: "amp", Kind: "amp", AmpPath: amp}, {Name: "amp-2", Kind: "amp", AmpPath: amp}, {Name: "amp-3", Kind: "amp", AmpPath: "/nonexistent/amp", Transport: "cli"},
		{Name: "amp-4", Kind: "amp", AmpPath: "/nonexistent/amp", OrbSize: "a1.small"}}
	t.Setenv("HEIMDALL_AGENT_AMP_FILE", key)
	t.Setenv("HEIMDALL_AGENT_AMP_3_FILE", key)
	t.Setenv("HEIMDALL_AGENT_AMP_4_FILE", key)
	t.Setenv("STATE_DIRECTORY", "")
	var logs bytes.Buffer
	agents := handoffAgents(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if len(agents) != 2 || agents[0].Name != "amp" || !agents[0].IsAmp() || agents[1].Name != "amp-4" {
		t.Fatalf("agents %+v", agents)
	}
	// The API by default, with the CLI to list projects.
	api := agents[0].Starter.(*ampAPI)
	if s := api.cli; api.key != "sgamp_test_key" || s == nil || s.key != "sgamp_test_key" || s.home != filepath.Join(dir, "amp") {
		t.Errorf("starter %+v", api)
	}
	// Without the CLI, an API agent still starts threads, but can't list
	// projects.
	if api4 := agents[1].Starter.(*ampAPI); api4.cli != nil || api4.orbSize != "a1.small" {
		t.Errorf("amp-4 %+v", api4)
	} else if _, err := api4.Projects(t.Context()); !errors.Is(err, errNoAmpCLI) {
		t.Errorf("projects without the CLI: %v", err)
	}
	// amp-2 has no key, and amp-3 (transport = "cli") no CLI: both left out and logged.
	if l := logs.String(); !strings.Contains(l, "agent=amp-2") || !strings.Contains(l, "agent set-key amp-2") || !strings.Contains(l, "isn't installed at /nonexistent/amp") {
		t.Errorf("log:\n%s", l)
	}
}

// Projects parses `amp projects list --json`, skips anything printed
// around the list or an ID that isn't one, and reuses the list for a while,
// standing in an older one when the CLI then fails.
func TestAmpStarterProjects(t *testing.T) {
	dir := t.TempDir()
	out := `notice: something [ignored
[{"id":"0d0c0b0a-1234-4abc-8def-000000000001","name":"app","namespace":"acme","repositoryURL":"https://github.com/acme/app","remoteURLs":["https://github.com/acme/app"]},
 {"id":"x","name":"bad","namespace":"acme"}]`
	path := filepath.Join(dir, "amp-cli")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + dir + "/calls\nif [ -e " + dir + "/fail ]; then echo boom; exit 1; fi\ncat <<'EOF'\n" + out + "\nEOF\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	ampNow = func() time.Time { return now }
	t.Cleanup(func() { ampNow = time.Now })
	s := &ampStarter{path: path, key: "sgamp_test_key", home: filepath.Join(dir, "amp")}
	ps, err := s.Projects(t.Context())
	if err != nil || len(ps) != 1 || ps[0].Ref() != "acme/app" || ps[0].RepositoryURL != "https://github.com/acme/app" {
		t.Fatalf("projects %+v %v", ps, err)
	}
	calls := func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "calls"))
		return strings.Count(string(b), "projects list --json\n")
	}
	now = now.Add(ampProjectsFresh - time.Second)
	if _, err := s.Projects(t.Context()); err != nil || calls() != 1 {
		t.Errorf("not reused: %d calls, %v", calls(), err)
	}
	// Past fresh it lists again; a failure then reuses the last list…
	os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600)
	now = now.Add(2 * time.Second)
	if ps, err := s.Projects(t.Context()); err != nil || len(ps) != 1 || calls() != 2 {
		t.Errorf("stale stand-in: %+v %v, %d calls", ps, err, calls())
	}
	// …until it's too old.
	now = now.Add(ampProjectsStale)
	if _, err := s.Projects(t.Context()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("too old: %v", err)
	}
}
