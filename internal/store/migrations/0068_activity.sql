-- Activity (docs/activity.md): what happened on hosts, for the activity
-- page, its Atom feed and the activity notification.
--
-- activity_events: one row per event. Ingest derives updates, reboot and
-- collector events from consecutive reports (internal/activity); a
-- change-management tool's proposal reaching a final state adds a change
-- event; the silence check adds offline and back. A change event can
-- cover several hosts, so its host_id is NULL and data.host_ids lists
-- them. dedupe (NULL for most) keeps an event that can be noticed twice
-- (a retried silence check, a repeated state report) to one row. Rows
-- older than 90 days are pruned.
CREATE TABLE activity_events (
    id         INTEGER PRIMARY KEY,
    org_id     INTEGER NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    host_id    INTEGER REFERENCES hosts (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('updates', 'reboot', 'collector', 'change', 'offline', 'back')),
    at         TEXT    NOT NULL,
    data       TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(data)),
    dedupe     TEXT    UNIQUE,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK ((kind = 'change') = (host_id IS NULL))
) STRICT;

CREATE INDEX activity_events_at ON activity_events (at);
CREATE INDEX activity_events_host ON activity_events (host_id, at);
CREATE INDEX activity_events_org ON activity_events (org_id, at);

-- A user's token gains a third purpose, 'activity': it reads only the
-- activity feed (/feeds/activity.atom). SQLite can't alter a CHECK, so
-- mcp_tokens is rebuilt exactly as in 0003 and 0030, plus the purpose.
CREATE TABLE mcp_tokens_new (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    token_hash   BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at TEXT,
    revoked_at   TEXT,
    purpose      TEXT    NOT NULL DEFAULT 'mcp' CHECK (purpose IN ('mcp', 'threats', 'activity'))
) STRICT;

INSERT INTO mcp_tokens_new (id, user_id, name, token_hash, created_at, last_used_at, revoked_at, purpose)
SELECT id, user_id, name, token_hash, created_at, last_used_at, revoked_at, purpose FROM mcp_tokens;

DROP TABLE mcp_tokens;
ALTER TABLE mcp_tokens_new RENAME TO mcp_tokens;
CREATE INDEX mcp_tokens_user ON mcp_tokens (user_id);
