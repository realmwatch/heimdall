-- Each org's post-quantum policy for /crypto (internal/cryptoinv): what
-- counts as done. practical (the default, no row) is hybrid ML-KEM-768
-- key exchange; cnsa2 is NSA's CNSA 2.0 suite (ML-KEM-1024, P-384,
-- AES-256, SHA-384).
CREATE TABLE crypto_policies (
    org_id     INTEGER PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    policy     TEXT    NOT NULL CHECK (policy IN ('practical', 'cnsa2')),
    updated_by TEXT    NOT NULL,
    updated_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;
