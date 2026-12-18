// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/realmwatch/heimdall/internal/store"
)

// registerAptKeyTools adds apt_key_rotation: the definition a
// change-management tool fetches before acting on an apt.repo_key link, so
// the link itself never carries a URL or fingerprint.
func (s *Server) registerAptKeyTools() {
	s.add("apt_key_rotation", tool{
		description: "One apt repository key rotation, by id (the rotation_id of a host's apt_trust issue, or an apt.repo_key action's id param): " +
			"id, rev (the current revision: act only on it), repo_uri_prefix (sources under it are the repository's), key_url (https; where the new public key is), " +
			"fpr (the new key's full 40-hex fingerprint: trust only a downloaded key with exactly it), compromised_fprs (keys to stop trusting anywhere), " +
			"keyring_path (where the new key goes: /usr/share/keyrings/ or /etc/apt/keyrings/), registrable_domain (repo_uri_prefix's and key_url's hosts are in it), " +
			"advisory_urls, incident_date (YYYY-MM-DD or empty), builtin (ships with Heimdall), created_by, created_at, updated_at, " +
			"and current: false when the rev asked for isn't the current one (the definition returned is the current one). Read-only.",
		schema: obj(map[string]any{"id": str("Rotation id, e.g. redis-2026-12"),
			"rev": map[string]any{"type": "integer", "description": "The revision a link names (optional): current says whether it's still the current one"}}, "id"),
		run: func(ctx context.Context, c caller, a map[string]any) (any, error) {
			r, err := s.st.AptKeyRotationByID(ctx, arg(a, "id"))
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: no apt key rotation %q", errUser, arg(a, "id"))
			}
			if err != nil {
				return nil, err
			}
			current := true
			switch v := a["rev"].(type) {
			case nil:
			case float64:
				current = int(v) == r.Rev
			case string:
				n, err := strconv.Atoi(v)
				if err != nil {
					return nil, fmt.Errorf("%w: rev must be a number", errUser)
				}
				current = n == r.Rev
			default:
				return nil, fmt.Errorf("%w: rev must be a number", errUser)
			}
			return rotationJSON(r, current), nil
		},
	})
}

func rotationJSON(r store.AptKeyRotation, current bool) map[string]any {
	return map[string]any{"id": r.ID, "rev": r.Rev, "repo_uri_prefix": r.RepoURIPrefix, "key_url": r.KeyURL, "fpr": r.FPR,
		"compromised_fprs": nonNil(r.CompromisedFPRs), "keyring_path": r.KeyringPath, "registrable_domain": r.RegistrableDomain,
		"advisory_urls": nonNil(r.AdvisoryURLs), "incident_date": r.IncidentDate, "builtin": r.Builtin, "created_by": r.CreatedBy,
		"created_at": r.CreatedAt.UTC(), "updated_at": r.UpdatedAt.UTC(), "current": current}
}
