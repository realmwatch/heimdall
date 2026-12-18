-- feed_state's CHECK lists the feeds by name; SQLite can't alter a CHECK,
-- so rebuild it with 'releases' (when each runtime version came out,
-- internal/feeds/releases) added. 0066 added the feed without it, so its
-- runs couldn't be recorded.
CREATE TABLE feed_state_new (
    feed            TEXT PRIMARY KEY CHECK (feed IN ('osv', 'kev', 'epss', 'endoflife', 'news', 'nginx', 'php', 'releases')),
    last_attempt_at TEXT,
    last_success_at TEXT,
    etag            TEXT,
    last_modified   TEXT,
    last_error      TEXT
) STRICT;
INSERT INTO feed_state_new SELECT feed, last_attempt_at, last_success_at, etag, last_modified, last_error FROM feed_state;
DROP TABLE feed_state;
ALTER TABLE feed_state_new RENAME TO feed_state;
