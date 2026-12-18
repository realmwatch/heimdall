// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/history"
	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/search"
	"github.com/realmwatch/heimdall/internal/store"
)

// maxItems bounds every list so a large fleet can't flood the model's context.
const maxItems = 100

type tool struct {
	description string
	schema      map[string]any
	run         func(ctx context.Context, c caller, args map[string]any) (any, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func arg(args map[string]any, k string) string {
	v, _ := args[k].(string)
	return strings.TrimSpace(v)
}

func limit(args map[string]any, def int) int {
	n := def
	if f, ok := args["limit"].(float64); ok {
		n = int(f)
	}
	return max(1, min(n, maxItems))
}

func (s *Server) add(name string, t tool) {
	if s.tools == nil {
		s.tools = map[string]tool{}
	}
	s.tools[name] = t
	s.order = append(s.order, name)
}

func (s *Server) registerTools() {
	orgArg := str("Organization slug (optional when the install has one org)")
	s.add("search", tool{
		description: "Fleet search. Examples: 'openssl < 3.0.13', 'php = 8.1', 'laravel < 11', 'php-fpm = 8.2', " +
			"'composer:laravel/framework < 11.31', 'CVE-2024-6387', 'site:example.com', 'host:web'.",
		schema: obj(map[string]any{"query": str("Search query"), "limit": map[string]any{"type": "integer"}}, "query"),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			q, err := search.Parse(arg(a, "query"))
			if err != nil {
				return nil, fmt.Errorf("%w: %v", errUser, err)
			}
			res, err := search.Run(ctx, s.st, q, c.scope)
			if err != nil {
				return nil, err
			}
			n := limit(a, 50)
			return map[string]any{"matches": first(res.Matches, n), "total": len(res.Matches),
				"truncated": len(res.Matches) > n, "note": res.Note}, nil
		},
	})
	s.add("patch_priorities", tool{
		description: "What to patch first: open findings across visible hosts, ordered known-exploited (KEV), fixable, severity, EPSS.",
		schema:      obj(map[string]any{"org": orgArg, "limit": map[string]any{"type": "integer"}}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			r, err := report.Build(ctx, s.st, report.Filter{Org: arg(a, "org"), Scope: c.scope}, s.now())
			if err != nil {
				return nil, err
			}
			type item = priorityItem
			var items []item
			for _, h := range r.Hosts {
				for _, f := range h.Findings {
					items = append(items, item{h.Org, h.Name, f})
				}
			}
			sortItems(items, func(x item) report.Finding { return x.Finding })
			n := limit(a, 25)
			return map[string]any{"findings": first(items, n), "total": len(items), "truncated": len(items) > n}, nil
		},
	})
	s.add("patch_candidates", tool{
		description: "What each visible host needs to stay patched, for drafting patch proposals on a schedule or as soon as an urgent fix is ready. " +
			"Per host: org, host, env (prod, staging or dev from its environment's name; null when it doesn't say) and env_slug, batch (its batch in an open patch plan, or null), " +
			"needed (each action: updates.install, system.reboot, kernel.remove or collector.upgrade, with urgency routine or urgent, reason, urgent_since, " +
			"security_count for updates.install, and in_flight: a proposal for it is under way), in_flight (any proposal under way), " +
			"blocked_reason (why nothing should run now: an open anomaly, not reporting, an apt key rotation it needs first (it starts \"apt_key:\", with apt_key_rotations: the rotation ids to apply with apt.repo_key), stale apt lists; null when nothing blocks it) and last_seen. " +
			"Urgent: a pending update or reboot fixes a known-exploited, in-the-news or critical finding; urgent_since is when it first became so. Plus generated_at.",
		schema: obj(map[string]any{"org": orgArg}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			return s.patchCandidates(ctx, c, arg(a, "org"))
		},
	})
	s.add("host", tool{
		description: "One host: OS and lifecycle, runtimes, finding counts and top findings, sites, containers, last check-in, " +
			"how new its versions are (host.os_release_dates and each runtime's release: branch, released, latest and latest_date in the branch, " +
			"behind (newer releases in the branch; -1 when one is out but they can't be counted), newest, new (newest and out under 14 days), " +
			"distro_build (the distro patches it without changing the upstream version, so it's never called behind)), " +
			"release_leftovers (apt sources and packages an in-place release upgrade left, and what loads them), " +
			"node_installs (every Node.js binary: path, version, major, kind apt/opt/nvm/other, whether it runs, the sites using it; each site has node_bin, node_version and node_requirement), " +
			"crypto (the cryptographic inventory: every algorithm its SSH and served TLS use, each with area, where, family, status ok/legacy/weak, " +
			"hybrid, post_quantum and quantum_vulnerable, and leftover (a host key file sshd doesn't load), refused (an nginx setting OpenSSL turns away) or inferred (an OpenSSH default for its version); " +
			"weak items, the first post-quantum SSH key exchange (ssh_pq), ssh_known (false: unknown, not fine), how many TLS names negotiated a post-quantum group, " +
			"tls_accept (whether nginx accepted TLS 1.0, TLS 1.1, 3DES or RSA key exchange), and issues (what to do, worst first: key, kind, verdict accepted/fixnow/configured/unknown/leftover/refused/plan, detail, fix lines, " +
			"action and params (the change action that fixes it on this host and its parameters), certbot_cert (an rsa_2048 issue's certbot lineage)); " +
			"policy (the org's post-quantum policy: practical or cnsa2), pq_readiness (ready, config, os_upgrade, plan or unknown), os_release, upgrade_to and upgrade_path (the next LTS, and every one up to a release that can do post-quantum), " +
			"vpns (kind, version, count, pq yes/no/unknown, note); items also cover TLS on mail/database/LDAP ports (where is kind:port), VPNs, apt signing keys and apps' public keys (collector 0.5.57 on); " +
			"null before collector 0.5.52; an issue an older collector leaves untested has needs_collector, the version that would settle it), " +
			"host.collector (version, behind: upgrading it would change it, and missing_features: what Heimdall can't see on this host until its collector is upgraded, each with key, name, since and blind), " +
			"apt_trust (which keys apt trusts for which repository, collector 0.5.59 on: keyrings (path, keys: fpr and expires, unreadable), sources (file, uri, suite, components, signed_by, keys, unknown), " +
			"auth (the last apt refresh's authentication failures a change-management tool reported), rotations (the key rotations this host needs), and issues: " +
			"kind apt_repo_key_missing or apt_key_compromised (with rotation_id, action apt.repo_key and params id and rev), apt_repo_auth_failed (rotation_id and the action when a rotation matches), " +
			"apt_key_expired or apt_source_unscoped (no action), each with verdict (compromised, failing, expired, info), title, detail, sources and keyrings; null before collector 0.5.59 with no failures reported; " +
			"apt_key_rotation has a rotation's definition), " +
			"proposals (this host's change proposals reported by a change-management tool, and its hand-offs' Amp threads, newest first: id, action, operations, state, in_flight, auto, url, detail, at, first_at, hosts, source tool or amp, pr_url: the pull request an Amp thread opened) and proposal_in_flight, " +
			"and its machine ID hash. Name it by hostname, or by machine (the hex SHA-256 of \"heimdall-machine:\" and /etc/machine-id).",
		schema: obj(map[string]any{"host": str("Hostname"), "machine": str("Machine ID hash, instead of host"), "org": orgArg}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			h, err := s.hostArg(ctx, c, a)
			if err != nil {
				return nil, err
			}
			machine, err := s.st.HostMachine(ctx, h.ID)
			if err != nil {
				return nil, err
			}
			r, err := report.Build(ctx, s.st, report.Filter{Org: h.OrgSlug, Scope: c.scope}, s.now())
			if err != nil {
				return nil, err
			}
			for _, rh := range r.Hosts {
				if rh.Name == h.Name {
					truncated := len(rh.Findings) > maxItems
					rh.Findings = first(rh.Findings, maxItems)
					proposals, inFlight, err := s.hostProposals(ctx, h.ID)
					if err != nil {
						return nil, err
					}
					return map[string]any{"host": rh, "machine": machine, "findings_truncated": truncated, "node_installs": rh.NodeInstalls(), "crypto": rh.Crypto, "apt_trust": rh.AptTrust,
						"proposals": proposals, "proposal_in_flight": inFlight}, nil
				}
			}
			return map[string]any{"host": h.Name, "org": h.OrgSlug, "machine": machine, "status": "registered, never reported"}, nil
		},
	})
	s.add("finding", tool{
		description: "Findings by id (the id field of host and patch_priorities findings), open or resolved: " +
			"whether each is still open, when it was last seen and resolved, its package (the source package, with the installed binary packages built from it) and versions. " +
			"Use it to check that a fix took effect after the host's next report.",
		schema: obj(map[string]any{"ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
			"description": fmt.Sprintf("Finding ids (at most %d)", store.MaxFindingIDs)}}, "ids"),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			ids, err := idsArg(a, "ids")
			if err != nil {
				return nil, err
			}
			list, err := s.st.FindingsByID(ctx, ids)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", errUser, err)
			}
			out := []map[string]any{}
			found := map[int64]bool{}
			for _, f := range list {
				if !c.scope.CanView(f.OrgID) {
					continue // other orgs' findings look missing
				}
				found[f.ID] = true
				m := map[string]any{"id": f.ID, "org": f.Org, "host": f.Host, "status": "open",
					"advisory": f.Advisory, "cves": nonNil(f.CVEs), "severity": f.Severity, "kev": f.KEV,
					"package": f.Package, "binaries": nonNil(f.Binaries), "installed": f.Version, "ecosystem": f.Ecosystem,
					"first_seen": stamp(f.FirstSeen), "last_seen": stamp(f.LastSeen)}
				if f.Fixed != "" {
					m["fixed"] = f.Fixed
				}
				if f.SiteRoot != "" {
					m["site"] = f.SiteRoot
				}
				if !f.ResolvedAt.IsZero() {
					m["status"], m["resolved_at"] = "resolved", stamp(f.ResolvedAt)
				}
				out = append(out, m)
			}
			var missing []int64
			for _, id := range ids {
				if !found[id] {
					missing = append(missing, id)
				}
			}
			return map[string]any{"findings": out, "not_found": nonNil(missing)}, nil
		},
	})
	s.add("sites", tool{
		description: "Web apps (Laravel/PHP) across visible hosts: PHP-FPM and Laravel versions, lifecycle, require.php mismatches, findings.",
		schema:      obj(map[string]any{"org": orgArg}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			r, err := report.Build(ctx, s.st, report.Filter{Org: arg(a, "org"), Scope: c.scope}, s.now())
			if err != nil {
				return nil, err
			}
			type site struct {
				Org, Host string
				report.Site
			}
			var out []site
			for _, h := range r.Hosts {
				for _, st := range h.Sites {
					out = append(out, site{h.Org, h.Name, st})
				}
			}
			return map[string]any{"sites": first(out, maxItems), "total": len(out), "truncated": len(out) > maxItems}, nil
		},
	})
	s.add("anomalies", tool{
		description: "Open tripwire alerts (unplanned installs, downgrades, unexpected reboots, silent hosts, untrusted collector…), " +
			"plus ingest_down: orgs whose hosts went quiet at once (public ingest looks down).",
		schema: obj(map[string]any{}),
		run: func(ctx context.Context, c caller, _ map[string]any) (any, error) {
			list, err := s.st.OpenAnomalies(ctx, c.scope)
			if err != nil {
				return nil, err
			}
			type a struct {
				ID                                           int64
				Org, Host, Rule, Severity, Summary, Detected string
			}
			out := make([]a, 0, len(list))
			for _, v := range first(list, maxItems) {
				out = append(out, a{v.ID, v.Host.OrgSlug, v.Host.Name, v.Rule, v.Severity, v.Summary, v.DetectedAt.UTC().Format("2006-01-02T15:04:05Z")})
			}
			res := map[string]any{"anomalies": out, "total": len(list), "truncated": len(list) > maxItems}
			qs, err := s.st.FleetQuietStates(ctx)
			if err != nil {
				return nil, err
			}
			var down []string
			for _, q := range qs {
				if q.Down() && c.scope.CanView(q.OrgID) {
					down = append(down, q.Headline(s.now()))
				}
			}
			if len(down) > 0 {
				res["ingest_down"] = down
			}
			return res, nil
		},
	})
	s.add("changes", tool{
		description: "What changed on a host between its two most recent check-ins (packages added, removed, upgraded, downgraded).",
		schema:      obj(map[string]any{"host": str("Hostname"), "org": orgArg}, "host"),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			h, err := s.visibleHost(ctx, c, arg(a, "org"), arg(a, "host"))
			if err != nil {
				return nil, err
			}
			from, to, d, err := history.HostDiff(ctx, s.st, h, 0, 0)
			if err != nil {
				return nil, err
			}
			return map[string]any{"from": from, "to": to, "upgraded": first(d.Upgraded, maxItems),
				"downgraded": first(d.Downgraded, maxItems), "added": first(d.Added, maxItems), "removed": first(d.Removed, maxItems)}, nil
		},
	})
	s.add("drift", tool{
		description: "Packages that differ across visible hosts sharing a tag (e.g. 'web').",
		schema:      obj(map[string]any{"tag": str("Host tag")}, "tag"),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			hosts, rows, err := history.Drift(ctx, s.st, strings.ToLower(arg(a, "tag")), c.scope)
			if err != nil {
				return nil, err
			}
			return map[string]any{"hosts": hosts, "packages": first(rows, maxItems), "total": len(rows), "truncated": len(rows) > maxItems}, nil
		},
	})
	s.registerThreatTools()      // threats.go
	s.registerCryptoFleetTools() // cryptofleet.go
	s.registerAptKeyTools()      // aptkeys.go
	s.registerActivityTools()    // activity.go
}

// hostArg resolves a tool's host or machine argument to a host the caller
// may see.
func (s *Server) hostArg(ctx context.Context, c caller, a map[string]any) (store.IngestHost, error) {
	m := arg(a, "machine")
	if m == "" || arg(a, "host") != "" {
		return s.visibleHost(ctx, c, arg(a, "org"), arg(a, "host"))
	}
	org, err := s.orgArg(ctx, c, arg(a, "org"))
	if err != nil {
		return store.IngestHost{}, err
	}
	if store.NormalizeMachine(m) == "" {
		return store.IngestHost{}, fmt.Errorf("%w: machine must be a hex SHA-256 machine ID hash", errUser)
	}
	h, err := s.st.HostByMachine(ctx, org, m)
	if err != nil {
		return h, err
	}
	if !c.scope.CanView(h.OrgID) {
		return store.IngestHost{}, store.ErrNotFound
	}
	return h, nil
}

// idsArg reads an array of positive integer ids (JSON numbers).
func idsArg(a map[string]any, k string) ([]int64, error) {
	raw, _ := a[k].([]any)
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: %s is required", errUser, k)
	}
	if len(raw) > store.MaxFindingIDs {
		return nil, fmt.Errorf("%w: at most %d %s", errUser, store.MaxFindingIDs, k)
	}
	ids := make([]int64, 0, len(raw))
	for _, v := range raw {
		f, ok := v.(float64)
		if !ok || f < 1 || f != float64(int64(f)) {
			return nil, fmt.Errorf("%w: %s must be positive integers", errUser, k)
		}
		ids = append(ids, int64(f))
	}
	return ids, nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// visibleHost resolves a host the caller may see; others look missing.
func (s *Server) visibleHost(ctx context.Context, c caller, org, name string) (store.IngestHost, error) {
	if name == "" {
		return store.IngestHost{}, fmt.Errorf("%w: host is required", errUser)
	}
	org, err := s.orgArg(ctx, c, org)
	if err != nil {
		return store.IngestHost{}, err
	}
	h, err := s.st.HostByName(ctx, org, name)
	if err != nil {
		return h, err
	}
	if !c.scope.CanView(h.OrgID) {
		return store.IngestHost{}, store.ErrNotFound
	}
	return h, nil
}

// orgArg is org, or the caller's only visible org when org is "".
func (s *Server) orgArg(ctx context.Context, c caller, org string) (string, error) {
	if org != "" {
		return org, nil
	}
	visible, err := s.st.VisibleOrgSlugs(ctx, c.scope)
	if err != nil {
		return "", err
	}
	if len(visible) != 1 {
		return "", fmt.Errorf("%w: org is required (you can see %d orgs)", errUser, len(visible))
	}
	for slug := range visible {
		org = slug
	}
	return org, nil
}

func first[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// sortItems orders findings like the report: KEV, fixable, severity, EPSS.
func sortItems[T any](items []T, f func(T) report.Finding) {
	key := func(x report.Finding) (int, int, int, float64) {
		r, ok := sevRank[x.Severity]
		if !ok {
			r = 4
		}
		kev, fix := 1, 1
		if x.KEV {
			kev = 0
		}
		if x.Fixed != "" {
			fix = 0
		}
		return kev, fix, r, -x.EPSS
	}
	slices.SortStableFunc(items, func(a, b T) int {
		a1, a2, a3, a4 := key(f(a))
		b1, b2, b3, b4 := key(f(b))
		return cmp.Or(cmp.Compare(a1, b1), cmp.Compare(a2, b2), cmp.Compare(a3, b3), cmp.Compare(a4, b4))
	})
}

// priorityItem is one patch_priorities finding, with its host.
type priorityItem struct {
	Org  string `json:"org"`
	Host string `json:"host"`
	report.Finding
}
