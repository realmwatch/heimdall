// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/activity"
	"github.com/realmwatch/heimdall/internal/store"
)

// registerActivityTools adds activity: what happened on hosts, the same
// events as the activity page and its feed (docs/activity.md).
func (s *Server) registerActivityTools() {
	s.add("activity", tool{
		description: "What happened on hosts, newest first: events with id, kind, at, org, host (empty for a change, which lists its hosts), " +
			"title and data. Kinds: updates (packages upgraded/added/removed/downgraded between two reports: counts, security = upgrades that installed a pending security update, " +
			"packages = the changes, notable ones first, at most 200), reboot (up_for = seconds up before, booted_at, kernel_from/kernel_to, reboot_cleared), " +
			"collector (from, to), change (a change-management proposal reached a final state: action, state, url, hosts), offline and back (last_seen). " +
			"Kept 90 days. Read-only.",
		schema: obj(map[string]any{
			"org":   str("Organization slug (optional)"),
			"host":  str("Host name (optional); a change matches any host it covers"),
			"kind":  str("Kinds, comma-separated (optional): " + strings.Join(activity.Kinds, ", ")),
			"since": str("Only events at or after this time, RFC 3339 or YYYY-MM-DD (optional; default 7 days ago)"),
			"limit": map[string]any{"type": "integer", "description": "At most this many events (default 50, at most 200)"},
		}),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			f := store.ActivityFilter{Scope: c.scope, Org: arg(a, "org"), Host: arg(a, "host"), Limit: 50,
				Since: s.now().Add(-7 * 24 * time.Hour)}
			for _, k := range strings.Split(arg(a, "kind"), ",") {
				if k = strings.TrimSpace(k); k == "" {
					continue
				}
				if !slices.Contains(activity.Kinds, k) {
					return nil, fmt.Errorf("%w: kind %q isn't one of %s", errUser, k, strings.Join(activity.Kinds, ", "))
				}
				f.Kinds = append(f.Kinds, k)
			}
			if v := arg(a, "since"); v != "" {
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					if t, err = time.Parse(time.DateOnly, v); err != nil {
						return nil, fmt.Errorf("%w: since must be RFC 3339 or YYYY-MM-DD", errUser)
					}
				}
				f.Since = t
			}
			if n, ok := a["limit"].(float64); ok && n > 0 {
				f.Limit = min(int(n), 200)
			}
			evs, err := s.st.Activity(ctx, f)
			if err != nil {
				return nil, err
			}
			out := make([]map[string]any, 0, len(evs))
			for _, e := range evs {
				out = append(out, map[string]any{"id": e.ID, "kind": e.Kind, "at": e.At.UTC(), "org": e.Org, "host": e.Host,
					"title": e.Title(), "data": e.Data})
			}
			return map[string]any{"events": out}, nil
		},
	})
}
