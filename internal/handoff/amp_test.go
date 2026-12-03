// SPDX-License-Identifier: AGPL-3.0-or-later

package handoff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type nopStarter struct{}

func (nopStarter) StartThread(context.Context, ThreadRequest) (Thread, error) { return Thread{}, nil }
func (nopStarter) Projects(context.Context) ([]Project, error)                { return nil, nil }

var ampAgent = Agent{Name: "amp", Starter: nopStarter{}}

var testProject = Project{ID: "0d0c0b0a-0000-0000-0000-000000000001", Namespace: "acme", Name: "example", RepositoryURL: "https://github.com/acme/example.com"}

// ampRequest is testRequest with an Amp project chosen.
func ampRequest() Request {
	req := testRequest()
	req.AmpProject = testProject
	return req
}

func TestBuildAmp(t *testing.T) {
	m, err := Build(ampAgent, ampRequest())
	if err != nil {
		t.Fatal(err)
	}
	p := m.Thread.Prompt
	if m.Payload != nil || strings.Contains(p, "<@") || p != m.Content ||
		!strings.HasPrefix(p, "Heimdall hand-off · `acme/example.com` · request `0123456789abcdef`\n") {
		t.Errorf("an Amp prompt mentions no one, has no webhook payload, and is exactly what the page shows:\n%s", p)
	}
	if strings.Contains(p, "tok@") || strings.Contains(p, "forge:") {
		t.Error("credential leaked into the prompt")
	}
	if m.Thread.Project != testProject.ID || m.Thread.Title != "Heimdall hand-off · acme/example.com · 0123456789abcdef" {
		t.Errorf("thread %+v", m.Thread)
	}
	var f FileData
	if err := json.Unmarshal(m.File, &f); err != nil {
		t.Fatal(err)
	}
	if last := f.Steps[len(f.Steps)-1]; last != "Finish by giving the pull request's link." {
		t.Errorf("an Amp thread has no message to reply to: %q", last)
	}
	// The digest covers the text, the file and the project: another
	// project is another message to confirm.
	other := ampRequest()
	other.AmpProject.ID = "0d0c0b0a-0000-0000-0000-000000000002"
	if m2, _ := Build(ampAgent, other); m.Digest == digest(m.Content, m.File) || m2.Digest == m.Digest || m2.Content != m.Content {
		t.Error("digest")
	}
	// And whose key starts it: running as the user is another message to
	// confirm, with the same prompt.
	personal := ampRequest()
	personal.AmpPersonal = true
	if m3, _ := Build(ampAgent, personal); m3.Digest == m.Digest || m3.Content != m.Content || !reflect.DeepEqual(m3.Thread, m.Thread) {
		t.Error("digest as the user")
	}
}

// A thread never starts without a project: it's what gives the orb the
// repository.
func TestBuildAmpNeedsProject(t *testing.T) {
	for _, id := range []string{"", "x", "../../etc/passwd"} {
		req := ampRequest()
		req.AmpProject.ID = id
		if _, err := Build(ampAgent, req); !errors.Is(err, ErrNoProject) {
			t.Errorf("project %q: %v", id, err)
		}
	}
}

func TestMatchProjects(t *testing.T) {
	ps := []Project{
		{ID: "p1", RepositoryURL: "https://github.com/acme/app"},
		{ID: "p2", RepositoryURL: "https://github.com/acme/other", RemoteURLs: []string{"git@github.com:Acme/App.git"}},
		{ID: "p3", RepositoryURL: "https://github.com/acme/app-2"},
		{ID: "p4", RepositoryURL: "not a url"},
	}
	var ids []string
	for _, p := range MatchProjects(ps, "git@github.com:acme/app.git") {
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "p1,p2" {
		t.Errorf("matched %v", ids)
	}
	if MatchProjects(ps, "") != nil {
		t.Error("matched no repository")
	}
	if (Project{Namespace: "acme", Name: "app"}).Ref() != "acme/app" || (Project{Name: "app"}).Ref() != "app" {
		t.Error("Ref")
	}
}

func TestBuildAmpNeedsRepo(t *testing.T) {
	req := ampRequest()
	req.Repo = ""
	if _, err := Build(ampAgent, req); !errors.Is(err, ErrNoRepo) {
		t.Errorf("an Amp hand-off without a repository: %v", err)
	}
}

// A prompt has no 2,000-character limit: every package is listed.
func TestBuildAmpListsEveryPackage(t *testing.T) {
	req := ampRequest()
	req.Findings = nil
	for i := range 80 {
		req.Findings = append(req.Findings, Finding{Ecosystem: "composer", Package: fmt.Sprintf("vendor%02d/package-name", i),
			Installed: "1.2.3", Fixed: "1.2.4", Advisory: fmt.Sprintf("GHSA-%04d-aaaa-bbbb", i)})
	}
	m, err := Build(ampAgent, req)
	if err != nil {
		t.Fatal(err)
	}
	if m.Omitted != 0 || m.Packages != 80 || strings.Count(m.Content, "\n- `") != 80 {
		t.Errorf("listed %d, omitted %d", m.Packages, m.Omitted)
	}
}

func TestThreadURL(t *testing.T) {
	if got := ThreadURL("T-12345678-0000-0000-0000-000000000000"); got != "https://ampcode.com/threads/T-12345678-0000-0000-0000-000000000000" {
		t.Error(got)
	}
	for _, bad := range []string{"", "T-1", "T-12345678/../x", "https://evil.example/threads/T-12345678", "T-12345678 x"} {
		if ThreadURL(bad) != "" {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The prompt is prose: every package, fixed version and advisory, what
// the orb can't find in the repository (known-exploited status, the PHP
// production runs, smaller fixes), the lock files as the repository has
// them, and no data block.
func TestAmpPrompt(t *testing.T) {
	req := ampRequest()
	req.Findings[0].KEV, req.Findings[0].Severity = true, "critical"
	req.Findings = append(req.Findings,
		Finding{Ecosystem: "npm", Package: "vite", Installed: "4.5.0", Fixed: "5.4.12", Advisory: "GHSA-7777-8888-9999", Severity: "high",
			Lockfile: "/home/forge/example.com/frontend/package-lock.json"},
		Finding{Ecosystem: "npm", Package: "elsewhere", Installed: "1.0.0", Fixed: "1.0.1", Advisory: "GHSA-0000-0000-0000",
			Lockfile: "/srv/other/package-lock.json"},
		Finding{Ecosystem: "npm", Package: "escape", Installed: "1.0.0", Fixed: "1.0.1", Advisory: "GHSA-0000-0000-0001",
			Lockfile: "/home/forge/example.com/../x/package-lock.json"})
	req.Facts = SiteFacts{PHP: "8.3", PHPRequirement: "^8.2", Framework: "laravel", FrameworkVersion: "11.31.0", DocumentRoot: "/home/forge/example.com/public"}
	m, err := Build(ampAgent, req)
	if err != nil {
		t.Fatal(err)
	}
	p := m.Thread.Prompt
	for _, want := range []string{
		"one pull request against the default branch, from a new branch `heimdall/security-0123456789abcdef`.",
		"Composer: run `composer update guzzlehttp/guzzle laravel/framework --with-dependencies` in the repository root.\n",
		"- `guzzlehttp/guzzle` 7.9.2 → 7.9.3 · GHSA-1111-2222-3333\n",
		"- `laravel/framework` 11.31.0 → 11.44.1 · GHSA-aaaa-bbbb-cccc (critical, known exploited), GHSA-dddd-eeee-ffff; GHSA-dddd-eeee-ffff is already fixed in 11.36.0\n",
		"- `@babel/core` 7.24.0 → 7.26.10 in `package-lock.json` · GHSA-4444-5555-6666\n",
		"- `vite` 4.5.0 → 5.4.12 (major upgrade) in `frontend/package-lock.json` · GHSA-7777-8888-9999 (high)\n",
		"Production: `app-01` serves this site with PHP 8.3, and composer.json requires `^8.2`. Every update must still install and run on PHP 8.3.\n",
		"Known exploited (CISA KEV): `GHSA-aaaa-bbbb-cccc` (`laravel/framework`). Say so first in the pull request.\n",
		"never make a major upgrade silently",
		"`composer audit` and `npm audit` (in each lock file's directory) should no longer list these advisories",
		"and request `0123456789abcdef`.",
		"Finish by giving the pull request's link.",
		"Requested by `Jane Operator` · https://hub.example.com/hosts/acme/app-01/site?root=%2Fhome%2Fforge%2Fexample.com",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt lacks %q:\n%s", want, p)
		}
	}
	for _, not := range []string{"```", "{", "/home/forge", "elsewhere", "escape", "Clone", "`repo`", "laravel 11", "public"} {
		if strings.Contains(p, not) {
			t.Errorf("prompt has %q:\n%s", not, p)
		}
	}
	// The file the hub keeps has the same relative lock files.
	if f := fileOf(t, m); f.Packages[len(f.Packages)-1].Lockfile != "frontend/package-lock.json" {
		t.Errorf("file lock file: %+v", f.Packages)
	}

	// One pull request per branch: each branch with its sites, and the
	// untargeted ones named.
	req = ampRequest()
	req.Sites, req.Findings = threeSites().Sites, threeSites().Sites[0].Findings
	req.Target = Target{Mode: TargetEach}
	m, err = Build(ampAgent, req)
	if err != nil {
		t.Fatal(err)
	}
	p = m.Thread.Prompt
	for _, want := range []string{
		"one pull request per branch, each from its own new branch.\n",
		"- `dev` → new branch `heimdall/security-0123456789abcdef-dev` (deployed to `staging.example.com` on `staging-01` (staging))\n",
		"- `main` → new branch `heimdall/security-0123456789abcdef-main` (deployed to `example.com` on `app-01` (production))\n",
		"Not targeted (branch unknown): `old.example.com` on `web-02`.\n",
		"Each branch's lock files can pin different versions",
		"1. For each branch above: check it out",
		"Finish by giving every pull request's link, each with its branch.",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("each-branch prompt lacks %q:\n%s", want, p)
		}
	}

	// One chosen branch.
	req.Target = Target{Mode: TargetBranch, Branches: []string{"dev"}}
	if m, err = Build(ampAgent, req); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"one pull request against `dev` (not the default branch), from a new branch `heimdall/security-0123456789abcdef-dev`.",
		"Sites that deploy it: `example.com` on `app-01` (production), branch `main`;", "1. Check out `dev` and create `heimdall/security-0123456789abcdef-dev` from it."} {
		if !strings.Contains(m.Thread.Prompt, want) {
			t.Errorf("branch prompt lacks %q:\n%s", want, m.Thread.Prompt)
		}
	}
}
