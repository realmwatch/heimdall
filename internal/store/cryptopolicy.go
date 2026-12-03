// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Crypto policies (CryptoPolicies): what an org's /crypto counts as
// post-quantum ready.
const (
	CryptoPolicyPractical = "practical" // hybrid ML-KEM-768 key exchange (the default)
	CryptoPolicyCNSA2     = "cnsa2"     // NSA's CNSA 2.0: ML-KEM-1024, P-384, AES-256, SHA-384
)

// CryptoPolicies is each org's crypto policy, by org ID; an org without
// one is CryptoPolicyPractical.
func (s *Store) CryptoPolicies(ctx context.Context) (map[int64]string, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT org_id, policy FROM crypto_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var p string
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

// SetCryptoPolicy sets an org's crypto policy (CryptoPolicyPractical or
// CryptoPolicyCNSA2).
func (s *Store) SetCryptoPolicy(ctx context.Context, actor string, orgID int64, policy string) error {
	if policy != CryptoPolicyPractical && policy != CryptoPolicyCNSA2 {
		return fmt.Errorf("unknown crypto policy %q", policy)
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO crypto_policies (org_id, policy, updated_by) VALUES (?, ?, ?)
			ON CONFLICT (org_id) DO UPDATE SET policy = excluded.policy, updated_by = excluded.updated_by,
			updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`, orgID, policy, actor); err != nil {
			return err
		}
		return audit(ctx, tx, AuditEntry{Actor: actor, Action: "crypto_policy.set", OrgID: orgID, Target: policy})
	})
}
