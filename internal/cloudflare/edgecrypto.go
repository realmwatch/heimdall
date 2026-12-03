// SPDX-License-Identifier: AGPL-3.0-or-later

package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/realmwatch/heimdall/internal/store"
)

// A zone's crypto posture for /crypto's edge section (docs/crypto.md),
// beyond the SSL mode and minimum TLS version Settings reads. Every read
// is optional: a token without the permission, or a zone without the
// setting, leaves the value "" (the last good one is kept).
//
// API references (checked Dec 2026):
//   - TLS 1.3: the zone setting tls_1_3 (on, off, zrt): https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/ (Zone Settings Read)
//   - post-quantum to origins: GET /zones/{zone_id}/cache/origin_post_quantum_encryption, value preferred (a post-quantum
//     key share in the first message), supported (offered; used when the origin asks for it) or off:
//     https://developers.cloudflare.com/api/resources/origin_post_quantum_encryption/methods/get/ (Zone Settings Read)
//   - DNSSEC: GET /zones/{zone_id}/dnssec, status active, pending, disabled, pending-disabled or error:
//     https://developers.cloudflare.com/api/resources/dns/subresources/dnssec/methods/get/ (Zone Read or DNS Read)
//
// None of them needs a permission the read-only token (ReadPerms) lacks.

// OriginPQValues are origin_post_quantum_encryption's values.
var OriginPQValues = []string{"preferred", "supported", "off"}

// DNSSECStatuses are the DNSSEC endpoint's statuses.
var DNSSECStatuses = []string{"active", "pending", "disabled", "pending-disabled", "error"}

// EdgeCrypto reads a zone's TLS 1.3 setting, post-quantum key agreement
// to origins and DNSSEC status. CertKeys isn't set: CertPacks reads it
// with the expiry. Only an unexpected failure is returned as an error;
// a missing permission is DNSSECState permission or a value left "".
func (c *Client) EdgeCrypto(ctx context.Context, zoneID string) (store.EdgeCrypto, error) {
	var e store.EdgeCrypto
	if !zoneIDRe(zoneID) {
		return e, fmt.Errorf("bad zone ID %q", zoneID)
	}
	var errs []error
	optional := func(err error) bool {
		var ae *APIError
		return IsPermission(err) || errors.As(err, &ae) && ae.Status == http.StatusNotFound
	}
	if v, err := c.ZoneSetting(ctx, zoneID, "tls_1_3"); err == nil {
		e.TLS13 = v
	} else if !optional(err) {
		errs = append(errs, fmt.Errorf("tls_1_3: %w", err))
	}
	var pq struct {
		Value json.RawMessage `json:"value"`
	}
	if _, err := c.get(ctx, "/zones/"+zoneID+"/cache/origin_post_quantum_encryption", nil, &pq); err == nil {
		var v string
		if json.Unmarshal(pq.Value, &v) == nil && slices.Contains(OriginPQValues, v) {
			e.OriginPQ = v
		}
	} else if !optional(err) {
		errs = append(errs, fmt.Errorf("origin post-quantum: %w", err))
	}
	var ds struct {
		Status string `json:"status"`
	}
	_, err := c.get(ctx, "/zones/"+zoneID+"/dnssec", nil, &ds)
	switch {
	case IsPermission(err):
		e.DNSSECState = store.SurfacePermission
	case err != nil:
		e.DNSSECState = store.SurfaceError
		errs = append(errs, fmt.Errorf("dnssec: %w", err))
	case slices.Contains(DNSSECStatuses, ds.Status):
		e.DNSSEC, e.DNSSECState = ds.Status, store.SurfaceOK
	default:
		e.DNSSECState = store.SurfaceError
	}
	return e, errors.Join(errs...)
}
