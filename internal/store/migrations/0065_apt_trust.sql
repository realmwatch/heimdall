-- apt repository trust (docs/apt-keys.md).
--
-- host_apt_trust: which keys apt trusts for which source, from the
-- collector's X-Heimdall-Apt-Trust header (collector 0.5.59 on): each
-- keyring's primary keys (full fingerprint, expiry) and each enabled
-- source's URI, suite, components and signed-by. state is a JSON object
-- (store.HostAptTrust). No row means an older collector.
CREATE TABLE host_apt_trust (
    host_id INTEGER PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    state   TEXT    NOT NULL CHECK (json_valid(state)),
    seen_at TEXT    NOT NULL
) STRICT;

-- host_apt_auth: the repositories apt couldn't authenticate on the host's
-- last refresh, as a change-management tool reports them on
-- POST /api/v1/changes (apt_auth): a JSON array of {uri, suite, error,
-- key}. The newest report (at) wins; an empty array clears it.
CREATE TABLE host_apt_auth (
    host_id  INTEGER PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    failures TEXT    NOT NULL CHECK (json_valid(failures)),
    at       TEXT    NOT NULL
) STRICT;

-- apt_key_rotations: repositories whose vendor rotated (or lost) its
-- signing key, added by admins (the built-in ones live in code). rev goes
-- up on every edit; compromised_fprs and advisory_urls are JSON arrays.
CREATE TABLE apt_key_rotations (
    id                 TEXT    PRIMARY KEY,
    rev                INTEGER NOT NULL CHECK (rev >= 1),
    repo_uri_prefix    TEXT    NOT NULL,
    key_url            TEXT    NOT NULL,
    fpr                TEXT    NOT NULL,
    compromised_fprs   TEXT    NOT NULL CHECK (json_valid(compromised_fprs)),
    keyring_path       TEXT    NOT NULL,
    registrable_domain TEXT    NOT NULL,
    advisory_urls      TEXT    NOT NULL CHECK (json_valid(advisory_urls)),
    incident_date      TEXT    NOT NULL DEFAULT '',
    created_by         TEXT    NOT NULL,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
) STRICT;
