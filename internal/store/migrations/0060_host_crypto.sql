-- A host's cryptographic inventory, from the collector's X-Heimdall-Crypto
-- header (collector 0.5.52 on): its SSH host keys, the algorithms sshd
-- offers, the key types people log in with (from the login watch), what
-- nginx serves on 443 for each site name (protocol, cipher, key-exchange
-- group, certificate key and signature) and nginx's TLS settings. state
-- is a JSON object (store.HostCrypto). No row means an older collector.
CREATE TABLE host_crypto (
    host_id INTEGER PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    state   TEXT    NOT NULL CHECK (json_valid(state)),
    seen_at TEXT    NOT NULL
) STRICT;
