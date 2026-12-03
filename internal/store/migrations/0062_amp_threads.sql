-- Following hand-offs' Amp threads (internal/amptrack): each thread an Amp
-- hand-off started through Amp's thread API, polled until its agent is
-- done. Its state shows as a proposal (changes, source 'amp'), with the
-- pull request it opened.
--
-- user_id is the user whose own Amp key started it, polled with that key
-- while it's still saved; null for the agent's service account.
CREATE TABLE amp_threads (
    id           INTEGER PRIMARY KEY,
    thread_id    TEXT    NOT NULL UNIQUE,
    org_id       INTEGER NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    host_id      INTEGER REFERENCES hosts (id) ON DELETE SET NULL, -- the site's host
    host_ids     TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(host_ids)), -- every site's host
    site_root    TEXT    NOT NULL DEFAULT '',
    repo         TEXT    NOT NULL,
    kind         TEXT    NOT NULL,             -- security or php
    request_id   TEXT    NOT NULL,
    agent        TEXT    NOT NULL,             -- the [[agents]] name
    started_by   TEXT    NOT NULL,
    user_id      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    personal     INTEGER NOT NULL DEFAULT 0,
    started_at   TEXT    NOT NULL,
    next_poll_at TEXT    NOT NULL,
    polls        INTEGER NOT NULL DEFAULT 0,
    state        TEXT    NOT NULL DEFAULT '',  -- Amp's agent state, or untracked
    pr_url       TEXT,
    finished_at  TEXT
) STRICT;

CREATE INDEX amp_threads_due ON amp_threads (next_poll_at) WHERE finished_at IS NULL;
CREATE INDEX amp_threads_site ON amp_threads (host_id, site_root);

-- Where a proposal's state comes from: the change-management tool, or a
-- hand-off's Amp thread; and the pull request an Amp thread opened.
ALTER TABLE changes ADD COLUMN source TEXT NOT NULL DEFAULT 'tool';
ALTER TABLE changes ADD COLUMN pr_url TEXT;
