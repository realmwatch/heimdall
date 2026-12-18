# Apt repository keys

When a vendor rotates the key that signs its apt repository (or loses it), every server that still trusts only the old key fails `apt-get update` for that repository: `NO_PUBKEY` from gpgv (Ubuntu, Debian 12 and older), `Missing key` from sqv (Debian 13 on). Updates from that repository stop, and a failing refresh can hold up the rest of a patch run. If the old key was compromised, a server that still trusts it would install packages whoever has it signs.

Heimdall finds both, fleet-wide, and drafts the fix in your change-management tool. **Apt keys** (`/apt-keys`) lists the key rotations it knows and the hosts each needs applying on; the host page's **Apt repository keys** card shows the host's own.

## What it sees

- **Which keys apt trusts for which source** (collector 0.5.59 on, `X-Heimdall-Apt-Trust`; see [the collector](collector.md#apt-trust)): every keyring apt trusts (`trusted.gpg`, `trusted.gpg.d`, `/etc/apt/keyrings`, and every file a source's `signed-by` names, plus deb822 inline keys) with each primary key's full fingerprint and expiry, and every enabled source (`sources.list`, `*.list` and deb822 `*.sources`) with its URI, suite, components and `signed-by`. Public keys only; a keyring the collector can't read (or a server with no `gpg`) is *unreadable*, never "missing keys".
- **What apt couldn't authenticate** on each host's last refresh, as your change-management tool reports it (see [apt_auth](integrations.md#apt-authentication-failures)). This also catches a rotation Heimdall doesn't know yet.

## Issues

Each is in the MCP `host` tool's `apt_trust.issues[]` with a stable `kind`:

| Kind | Verdict | When | Fix |
| --- | --- | --- | --- |
| `apt_repo_key_missing` | failing | A source under a rotation's repository doesn't trust its new key | `apt.repo_key` |
| `apt_key_compromised` | compromised | A rotation's compromised key is in any keyring | `apt.repo_key` |
| `apt_repo_auth_failed` | failing | The last refresh failed to authenticate a repository | `apt.repo_key` when a rotation matches (same repository, and the key apt named is the rotation's) |
| `apt_key_expired` | expired | A key a source uses has expired | none: the vendor's advisory has the new key |
| `apt_source_unscoped` | info | A third-party source has no `signed-by`, so any key in apt's global keyrings can sign for it | none |

`apt_repo_key_missing`, `apt_key_compromised` and a matched `apt_repo_auth_failed` carry `rotation_id`, and a host with any of them is held back from automatic patching: `patch_candidates` gives it `blocked_reason` `apt_key: …` and `apt_key_rotations` (the ids to apply first).

## Key rotations

Each rotation says: the repository (`repo_uri_prefix`: sources under it are the repository's, whatever their scheme), where the new public key is (`key_url`, https), its full fingerprint (`fpr`), the compromised fingerprints to stop trusting anywhere (`compromised_fprs`), where the key goes (`keyring_path`, in `/usr/share/keyrings/` or `/etc/apt/keyrings/`), the advisories and the incident date. Its `registrable_domain` is the repository host's; the key URL must be on it too.

**Built in:** `redis-2026-12`, Redis's rotation after its December 2026 incident: `https://packages.redis.io/deb`, new key `7D18B3118601AE8E7164060C1DAFBC586C45B649` from `https://packages.redis.io/keys/deb` into `/usr/share/keyrings/redis-archive-keyring.gpg`, compromised key `54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C` ([Redis's apt instructions](https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/), [the incident](https://redis.io/blog/security-incident-redis-development-systems-122026/)).

**Adding one.** When a vendor rotates, a hub admin adds it on **Apt keys** from the vendor's own advisory: https URLs on the repository's domain, the key's full 40-hex fingerprint (never a short key ID), a keyring file name. No release needed. Every edit makes a new revision (`rev`), audited with the whole definition; built-in rotations can't be edited or removed.

## The fix: `apt.repo_key`

Operators propose it per host, or for an org's hosts at once when `bulk_actions` lists `apt.repo_key`. The link carries only `id` and `rev`, never a URL or fingerprint: your change-management tool fetches the definition with the MCP `apt_key_rotation` tool and refuses a link whose `rev` isn't current. A person approves it there; then the tool's agent downloads the key over HTTPS, trusts it only if the file holds exactly one primary key with that full fingerprint, installs it atomically, points just the repository's sources at it (keeping suite, components and options), removes the compromised key wherever it's trusted (from shared keyrings too, leaving their other keys), and checks that refreshing that repository alone authenticates. It installs, upgrades and restarts nothing, and its rollback never puts a compromised key back.

It's done when the host's next report has no `apt_repo_key_missing` or `apt_key_compromised` for that rotation.
