-- Proposal status from a change-management tool (docs/integrations.md):
-- the tool reports each proposal's state to POST /api/v1/changes on the
-- MCP listener, with a per-org change-status token.
--
-- change_tokens are those tokens (the hash only; the plaintext is shown
-- once). changes is each proposal's newest state, keyed by the tool's own
-- id in the org; change_events every state it reported, for the timeline;
-- change_hosts the hosts it covers (those Heimdall knows).
CREATE TABLE change_tokens (
    id           INTEGER PRIMARY KEY,
    org_id       INTEGER NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    token_hash   BLOB    NOT NULL UNIQUE,
    created_by   TEXT    NOT NULL,
    created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at TEXT,
    revoked_at   TEXT
) STRICT;

CREATE TABLE changes (
    id          INTEGER PRIMARY KEY,
    org_id      INTEGER NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    ext_id      TEXT    NOT NULL,             -- the tool's proposal id
    ref         TEXT,                         -- Heimdall's link ref, when it drafted it
    action      TEXT,                         -- Heimdall's action name; null when Heimdall didn't originate it
    params_key  TEXT    NOT NULL DEFAULT '',  -- the params, canonical, without ref and hosts
    params      TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(params)),
    operations  TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(operations)),
    state       TEXT    NOT NULL,
    auto        INTEGER NOT NULL DEFAULT 0,
    url         TEXT    NOT NULL,
    detail      TEXT    NOT NULL DEFAULT '',
    at          TEXT    NOT NULL,             -- when the tool says this state began
    first_at    TEXT    NOT NULL,             -- the earliest state's at
    received_at TEXT    NOT NULL,
    UNIQUE (org_id, ext_id)
) STRICT;

CREATE TABLE change_events (
    change_id INTEGER NOT NULL REFERENCES changes (id) ON DELETE CASCADE,
    state     TEXT    NOT NULL,
    at        TEXT    NOT NULL,
    detail    TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (change_id, state, at)
) STRICT;

CREATE TABLE change_hosts (
    change_id INTEGER NOT NULL REFERENCES changes (id) ON DELETE CASCADE,
    host_id   INTEGER NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    PRIMARY KEY (change_id, host_id)
) STRICT;

CREATE INDEX change_hosts_host ON change_hosts (host_id);
CREATE INDEX changes_at ON changes (at);
