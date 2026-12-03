-- A Cloudflare zone's crypto posture, for /crypto's edge section
-- (docs/crypto.md), read by the same sync as the other zone settings:
-- TLS 1.3 (on, off, zrt), post-quantum key agreement to origins
-- (origin_pqe: preferred, supported, off), DNSSEC (active, pending,
-- disabled, pending-disabled, error) and the edge certificates' key types
-- (comma-separated: ECDSA, RSA). '' never read; like the rest, a failed
-- read keeps the last good value. dnssec_state is ok, permission or error.
ALTER TABLE surface_zone_settings ADD COLUMN tls13 TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_zone_settings ADD COLUMN origin_pqe TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_zone_settings ADD COLUMN dnssec TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_zone_settings ADD COLUMN dnssec_state TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_zone_settings ADD COLUMN cert_keys TEXT NOT NULL DEFAULT '';
