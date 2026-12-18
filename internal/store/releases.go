// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"time"
)

// ReleaseDate is when one upstream version came out (release_dates).
type ReleaseDate struct {
	Version  string
	Released time.Time
}

// ReplaceReleaseDates swaps in a product's release list.
func (s *Store) ReplaceReleaseDates(ctx context.Context, product string, rs []ReleaseDate) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM release_dates WHERE product = ?`, product); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO release_dates (product, version, released) VALUES (?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rs {
			if _, err := stmt.ExecContext(ctx, product, r.Version, r.Released.Format(time.DateOnly)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReleaseDates are a product's releases (empty before a sync).
func (s *Store) ReleaseDates(ctx context.Context, product string) ([]ReleaseDate, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT version, released FROM release_dates WHERE product = ?`, product)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReleaseDate
	for rows.Next() {
		var r ReleaseDate
		var d string
		if err := rows.Scan(&r.Version, &d); err != nil {
			return nil, err
		}
		if r.Released, err = time.Parse(time.DateOnly, d); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
