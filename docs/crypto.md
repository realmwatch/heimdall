# Cryptographic inventory

Heimdall records which algorithms each server's SSH and TLS use, by exact name, and classes each one. When an advisory names an algorithm, or a timeline retires one, **Crypto** answers "which hosts use it, and where?" in one query. That's crypto agility: you can't move off something you can't find.

The collector sends it (collector 0.5.52 and later; see [the collector](collector.md#cryptographic-inventory) for what it reads):

- **SSH host keys**, by type and size.
- **What sshd offers:** key exchanges, ciphers, MACs, host key algorithms and the login key algorithms it accepts.
- **The key types people log in with**, from the [login watch](failed-logins.md). The collector can't read `authorized_keys`, so these stand in for them.
- **What nginx serves for each site name:** protocol, cipher, key-exchange group, certificate key and size, signature algorithm and expiry, from a TLS handshake with `127.0.0.1:443`.
- **nginx's settings:** `ssl_protocols`, `ssl_ecdh_curve` and `ssl_ciphers`.
- **What nginx really accepts** (0.5.53): four extra handshakes with the first site name, each offering only TLS 1.0, only TLS 1.1, only a 3DES suite or only RSA key-exchange suites. A config can list TLS 1.0 while OpenSSL's security level refuses it; the probes tell the two apart.
- **OpenSSH's and OpenSSL's versions, and the `HostKey` files sshd_config names** (0.5.53), so Heimdall can work out what sshd offers without root (below).

## What each algorithm is

Every name goes through Heimdall's catalog (`internal/cryptoinv`), which says:

- **Family:** `rsa`, `dsa`, `ecdsa`, `eddsa`, `dh` (finite-field Diffie-Hellman), `ecdh`, `lattice-cyclotomic` (ML-KEM/Kyber and ML-DSA/Dilithium, module lattices), `lattice-ntru-prime` (sntrup761, a different lattice construction), `hash-based` (SLH-DSA), `symmetric`, `mac`, `hash` or `protocol`; `unknown` for a name the catalog doesn't know yet.
- **Post-quantum hybrid:** a post-quantum algorithm combined with a classical one, such as `mlkem768x25519-sha256` and `sntrup761x25519-sha512` in OpenSSH, or `X25519MLKEM768` in TLS. A hybrid stays as strong as its classical half if the post-quantum half is ever broken, so it's what to deploy. A pure post-quantum key exchange (`MLKEM768` alone) is listed with a note that nothing classical backs it up.
- **Quantum-vulnerable:** RSA, DSA, elliptic curves and Diffie-Hellman, which Shor's algorithm on a large enough quantum computer would break. Symmetric ciphers, MACs and hashes aren't: Grover's algorithm only halves their strength.

Keeping the exact name, not a yes/no, matters: two post-quantum key exchanges from different families (`sntrup761x25519` and `mlkem768x25519`) can be affected differently by the same research result, and the inventory can tell them apart.

## Status: ok, legacy, weak

| Status | Meaning | Examples |
|---|---|---|
| **weak** | Broken or disallowed now. Raises a medium finding on the host. | RSA keys under 2048 bits, DSA (`ssh-dss`), SHA-1 signatures (`ssh-rsa` as a signature algorithm, `sha1WithRSAEncryption`), TLS 1.0 and 1.1, RC4, 3DES, CBC-mode SSH ciphers, MD5 and SHA-1 MACs, SHA-1 key exchanges (`diffie-hellman-group1-sha1`, `-group14-sha1`) |
| **legacy** | Still allowed, on the way out. No finding. | RSA-2048 keys and certificates, 2048-bit Diffie-Hellman (`diffie-hellman-group14-sha256`, `ffdhe2048`): 112-bit security, which NIST deprecates after 2030. TLS ciphers with RSA key exchange (no forward secrecy), 64-bit-tag MACs. |
| **ok** | Fine today. | Ed25519, ECDSA P-256 and up, RSA-3072 and up, X25519, AES-GCM, ChaCha20-Poly1305, TLS 1.2 and 1.3, the post-quantum hybrids. |

The timeline is NIST's (NIST IR 8547): 112-bit security is deprecated after 2030, and every quantum-vulnerable algorithm (RSA and elliptic curves of any size) is disallowed after 2035. The post-quantum key exchange is tracked separately, because it's what protects traffic recorded today from being decrypted later.

## What sshd offers without root

`sshd -G` prints every list sshd uses, but most systems only let root run it, and the collector doesn't run as root. Then Heimdall takes the lists `sshd_config` sets itself and, for the rest, **OpenSSH's defaults for its version** (from the collector, or the `openssh-server` package). These are marked as inferred: "OpenSSH 9.6p1's defaults". With neither the lists nor the version, SSH is **unknown**, and unknown is never counted as fine.

Host keys work the same way: sshd loads the files `HostKey` names, or by default the RSA, ECDSA and Ed25519 ones. A host key file sshd doesn't load (typically an old `ssh_host_dsa_key` from before OpenSSH 7.0) is a **leftover file**: nothing uses it, so it's not weak cryptography, but it's worth deleting.

## What to fix: issues and verdicts

The top of the Crypto page, and of a host's Cryptography card, is a short list of issues, one per problem rather than one per algorithm, each with why it matters, which hosts have it and a fix to copy:

| Issue | Typically |
|---|---|
| nginx still allows old TLS protocols or ciphers | An old compatibility `ssl_ciphers`/`ssl_protocols` profile, or no `ssl_protocols` at all on nginx before 1.23.4, whose default includes TLS 1.0 and 1.1; the fix is Mozilla's "intermediate" one |
| A site negotiates weak TLS | A real handshake used a weak protocol, cipher, key or signature |
| sshd offers weak algorithms | `ssh-rsa`, SHA-1 key exchange, CBC ciphers; the fix is `sshd_config` lines removing exactly those |
| Old SSH host key files nothing uses | A leftover DSA key file |
| What sshd offers is unknown | No `sshd -G`, no OpenSSH version: update the collector |
| RSA-2048 keys | Certificates and host keys to switch to ECDSA/Ed25519 at the next renewal; a certificate certbot renews gets its own issue |
| No post-quantum TLS / SSH | See below |
| This OS can't do post-quantum key exchange | OpenSSL older than 3.5 or OpenSSH older than 8.5: the next LTS, one step at a time |
| VPN key exchange isn't post-quantum | Tailscale, WireGuard without preshared keys, IKE or OpenVPN without ML-KEM |
| A mail, database or LDAP service negotiates weak TLS / isn't post-quantum | Postfix, Dovecot, PostgreSQL, MySQL or LDAP, by a handshake on its port |
| A signing key is breakable now | A DSA or short RSA apt repository key, or app public key |
| Post-quantum, but short of CNSA 2.0 | Under the CNSA 2.0 policy only: ML-KEM-768 instead of ML-KEM-1024, AES-128 instead of AES-256 |
| People log in with weak SSH keys | DSA or short RSA login keys, from the login watch |

Each issue's **verdict** comes from what the server really does, worst first:

| Verdict | Meaning |
|---|---|
| **Accepted now** | A client gets it today: sshd offers it, a handshake used it, or a probe was accepted |
| **Can fix now** | Nothing weak is used, but a setting would fix it today (for example, OpenSSL 3.5 is there and `ssl_ecdh_curve` leaves out ML-KEM) |
| **Configured, not tested** | The config lists it and no probe could say whether it's accepted |
| **Unknown** | Heimdall can't tell |
| **Leftover file** | A file nothing loads |
| **Configured but refused** | The config lists it, but OpenSSL refuses it: tidying, not a hole |
| **Plan for it** | Fine today; plan the change (RSA-2048, post-quantum) |

Only weak algorithms that are really in use raise the host's medium finding: a leftover file or a refused setting doesn't.

### Proposing a fix

With a [change-management tool](integrations.md) linked (`[change_link] action_url`), operators get a button that drafts the fix in the tool, which runs it, checks it and rolls it back if the check fails:

| Issue | Action and `{params}` | What the tool does | Several hosts at once |
|---|---|---|---|
| nginx still allows old TLS protocols or ciphers | `nginx.tls_profile`, `profile=intermediate` | Rewrites the old `ssl_protocols`/`ssl_ciphers` wherever they're set (adding `ssl_protocols` where nginx uses its old default) to Mozilla's intermediate profile, reloads, and checks that TLS 1.0, 1.1 and 3DES are refused. Very old clients lose access. | Yes |
| Old SSH host key files nothing uses (DSA) | `ssh.hostkey_remove`, `type=dsa` | Checks sshd doesn't load the DSA key, then moves its files to a backup folder | Yes |
| sshd offers weak algorithms (set in `sshd_config`) | `ssh.crypto_defaults`, none | Drops the `sshd_config` lines that turn on algorithms outside OpenSSH's defaults, checks the config and reloads sshd | No: one host at a time |
| No post-quantum TLS (OpenSSL 3.5 or later, nginx) | `nginx.tls_pq`, `policy=practical` or `cnsa2` | Turns on ML-KEM key exchange in nginx (`practical` goes back to OpenSSL's defaults, which lead with `X25519MLKEM768`; `cnsa2` puts `SecP384r1MLKEM1024` first), checks the config and reloads | Yes |
| No post-quantum SSH (OpenSSH 8.5 or later) | `ssh.pq_kex`, none | Puts a post-quantum hybrid back at the front of `sshd_config`'s `KexAlgorithms`, keeping the rest, checks the config and reloads sshd | No: one host at a time |
| This OS can't do post-quantum key exchange (Ubuntu, Debian) | `os.release_upgrade`, `from` and `to` (the next LTS) | **Open the upgrade runbook:** a preview of the release upgrade with a snapshot, checks and rollback notes, worked through by hand. Never automatic | No: one host at a time |
| RSA-2048 certificate certbot renews | `certbot.key_type`, `cert` (the lineage), `key_type=ecdsa`, `curve=secp256r1` (`secp384r1` under CNSA 2.0) | Reissues that certificate with an ECDSA key, checks nginx's config and reloads | No: one certificate at a time |
| What TLS visitors really get isn't logged | `nginx.tls_log`, none | Adds the `heimdall_tls` log format and an `access_log` for it to each TLS server, plus a daily logrotate rule, checks nginx's config and reloads it (see [TLS as negotiated](#tls-as-negotiated)) | Yes |

A host gets the button only when the action would change something there: `ssh.crypto_defaults` only when `sshd_config` itself sets a weak algorithm (OpenSSH's own defaults are nothing to drop), and `ssh.hostkey_remove` only for a leftover DSA key. When `sshd_config` turns `ssh-rsa` or `ssh-dss` back on, the issue warns that an old client (a deploy tool, a CI runner, an old SSH library) probably needs it: check before proposing. Heimdall can't see which signature algorithm clients use.

The host page's card has one button per issue. On the Crypto page, each host in **Which hosts** has its own, and an action listed in `bulk_actions` also gets **Propose fix for N hosts**: one link per org, `{host}` empty and `{params}` `hosts=web-01,web-02` plus the action's own. Viewers, and hubs without `action_url`, see no buttons.

Each issue has a stable `kind` in the MCP `host` tool's `crypto.issues`, so the tool can check after its next report that a fix cleared it: `tls_old_protocols`, `tls_weak_negotiated`, `ssh_weak_algs`, `ssh_dsa_hostkey`, `ssh_leftover_hostkey` (another weak key file, not DSA), `ssh_unknown`, `rsa_2048`, `tls_no_pq`, `ssh_no_pq`, `ssh_weak_login_keys`, `pq_os_too_old`, `vpn_no_pq`, `service_tls_weak`, `service_tls_no_pq`, `signing_key_weak`, `cnsa2_gap`, `tls_traffic_unlogged` (nginx serves TLS, 1.21.5 or later, and nothing logs what it negotiates) and `tls_traffic_unreadable` (the log is there, but the collector can't read it). An issue a button fixes also has its `action` and `params`, and a `warning` when there's something to check first. An `rsa_2048` issue about a certificate certbot renews has `certbot_cert`, its lineage: there's one such issue per certificate, so the check after a fix is that no `rsa_2048` issue names that lineage any more.

`ssh_no_pq` means OpenSSH is 8.5 or later (which offers a hybrid by default) and `sshd_config`'s `KexAlgorithms` leaves it out; older OpenSSH is `pq_os_too_old` instead. `tls_no_pq` is **can fix now** (with `nginx.tls_pq`) only where OpenSSL is 3.5 or later; with an older one it's **plan for it**, behind `pq_os_too_old`.

With the [Cloudflare integration](cloudflare.md), an issue about site names that Cloudflare proxies says so: visitors see Cloudflare's certificate and get post-quantum TLS at Cloudflare's edge, so what's left is the hop from Cloudflare to the server.

## Post-quantum key exchange

The host page's **Cryptography** card says whether sshd offers a post-quantum key exchange (and which one), and whether each site name negotiated a post-quantum TLS group.

- **SSH:** OpenSSH 8.5 and later offer `sntrup761x25519-sha512` by default (9.0 and later prefer it), and 9.9 and later `mlkem768x25519-sha256`. Ubuntu 22.04 (8.9) and 24.04 (9.6) have it; Ubuntu 20.04's OpenSSH 8.2 doesn't, so those hosts need an OS upgrade.
- **TLS:** nginx offers `X25519MLKEM768` when it's built against OpenSSL 3.5 or later and `ssl_ecdh_curve` lists it (`ssl_ecdh_curve X25519MLKEM768:X25519;`). Most distros' current releases ship an older OpenSSL, so for many hosts this also comes with an OS upgrade.

Post-quantum signatures (ML-DSA certificates) aren't something public certificate authorities issue yet, so certificates are judged by today's statuses only.

### Policy: practical or CNSA 2.0

Each org has a post-quantum policy, set on the Crypto page by an org admin:

- **Practical** (the default): hybrid key exchange with ML-KEM-768 (`X25519MLKEM768`, `mlkem768x25519-sha256`) or NTRU Prime (`sntrup761x25519-sha512`) counts as done. This is what browsers, Cloudflare and OpenSSH use.
- **CNSA 2.0:** NSA's suite for national security systems: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or better. Post-quantum key exchange that isn't ML-KEM-1024, and TLS 1.3 negotiating AES-128, raise **Post-quantum, but short of CNSA 2.0** (plan for it), and the fix actions ask for the stronger settings (`nginx.tls_pq policy=cnsa2`, `certbot.key_type curve=secp384r1`). OpenSSH has no ML-KEM-1024 key exchange yet.

### Readiness and the OS upgrade path

Each host is **ready** (every key exchange it uses is post-quantum), **needs a config change** (its software can; a setting is in the way), **needs an OS upgrade**, **short of CNSA 2.0** or **unknown**. The Crypto page counts hosts in each state; `/crypto?pq=os_upgrade` (or `config`, `plan`, `unknown`, `ready`) lists them, with the upgrade path.

The OS upgrade is one LTS at a time. OpenSSH 8.5 comes with Ubuntu 22.04 and Debian 12; OpenSSL 3.5 with Ubuntu 26.04 and Debian 13. So Ubuntu 22.04 goes to 24.04 and then 26.04 (24.04 still has OpenSSL 3.0, so TLS waits for the second step), 24.04 goes straight to 26.04, and Debian 12 to 13. The runbook's `to` is always the next step.

### VPNs, other TLS services and signing keys

From collector 0.5.57:

- **Other TLS services:** a handshake with each of SMTP (25, 587), IMAP (143), POP3 (110), LDAP (389), PostgreSQL (5432) and MySQL (3306) through STARTTLS, and SMTPS, IMAPS, POP3S, LDAPS and 8443 directly, when something listens there. Same details as nginx's.
- **VPNs:** WireGuard interfaces (how many: their keys and preshared keys are root's, so whether it's post-quantum is unknown), Tailscale (its version; WireGuard without preshared keys, so not post-quantum), strongSwan's IKE and ESP proposals and OpenVPN's ciphers and TLS settings, from the configs the collector can read. Recorded VPN traffic is the plainest "harvest now, decrypt later" target, so its issue ranks above certificates.
- **Signing keys:** each apt keyring's primary key (`trusted.gpg`, `trusted.gpg.d`, `/etc/apt/keyrings` and any keyring a source names with `signed-by`, read with `gpg --show-keys`), and each site's Laravel Passport public key (`storage/oauth-public.key`). Their algorithm and size only; private keys are never opened. Breakable ones (DSA, RSA under 2048 bits) raise an issue; the rest are inventory, quantum-vulnerable like every signature in use today.
- **certbot's certificates:** each lineage in `/etc/letsencrypt/renewal/` (which is readable; the keys aren't), its `key_type` and its webroot domains, so an RSA-2048 certificate certbot renews can be reissued as ECDSA from its issue.

### CBOM export

**Download the CBOM** on the Crypto page (`/crypto/cbom.json`, for the org filtered or every host you can see) and **CBOM** on a host's Cryptography card (`/hosts/{org}/{host}/cbom.json`) export a CycloneDX 1.6 cryptography bill of materials: one `cryptographic-asset` component per algorithm and protocol in use (with its primitive, NIST quantum security level where known, and every host and place it's used as an occurrence), one per certificate served (subject, expiry, key and signature algorithm) and one per public key found (host keys, apt and app keys). Names, sizes and dates only, never a key or certificate.
## TLS as negotiated

The collector's handshakes say what nginx *can* do. What visitors (or Cloudflare, in front of it) actually negotiate comes from a log, which the change-management action `nginx.tls_log` adds (or by hand, from the fix on the issue): one line per TLS request with nothing but the time, the site name, the protocol, the cipher and the key exchange group.

```nginx
# http {}  (nginx 1.21.5 or later: $ssl_curve)
log_format heimdall_tls '$time_iso8601 $server_name $ssl_protocol $ssl_cipher $ssl_curve';
# each TLS server {}: access_log in http {} doesn't reach servers that set their own
access_log /var/log/heimdall-tls/tls.log heimdall_tls;
```

The directory is `root:heimdall` 0750 and the files 0640, so the collector's unprivileged user reads them. From collector 0.5.57 on it reads `tls.log` and `tls.log.1`, keeps the last 24 hours, and sends the hub counts only (`X-Heimdall-TLS-Traffic`): by protocol, cipher and group, at most 12 each, and the site names still asked for with TLS 1.0 or 1.1. Never an address, a path or a user agent. Groups OpenSSL can't name come as hex and the hub names them (`0x11ec` is `X25519MLKEM768`, `0x11eb` `SecP256r1MLKEM768`, `0x11ed` `SecP384r1MLKEM1024`, `0x6399` the obsolete `X25519Kyber768Draft00`; others count as `other`).

What it adds:

- The host card's **TLS as negotiated, last day**: requests, the post-quantum share, and the groups, protocols and ciphers with their shares.
- **Clients still on TLS 1.0 or 1.1** make the old-protocols issue *accepted now* (whatever the probes said) and add a warning: those clients stop connecting once it's off, so check who they are first.
- **The no-post-quantum TLS issue** says what the log saw ("the TLS log agrees: none of 3,200 TLS requests…"); a host whose own handshake didn't run but whose log shows 100 or more requests and almost none post-quantum gets the issue from the log alone.
- On the Crypto page, a **TLS as visitors get it** line in post-quantum readiness: the fleet's share, the TLS 1.0/1.1 requests, and how many hosts aren't counted.

A host behind Cloudflare whose log shows little post-quantum while its own handshake does: Cloudflare's [post-quantum to origin](#edge-cloudflare) is probably `supported` (only when the server asks) rather than `preferred`.

## Edge (Cloudflare)

With the [Cloudflare integration](cloudflare.md), the Crypto page's **Edge (Cloudflare)** section shows each zone whose names lead to your hosts: SSL/TLS mode (how Cloudflare reaches the server), minimum TLS version, TLS 1.3, post-quantum key agreement to the server, DNSSEC and the edge certificates' key types. The sync reads them with the read-only token's existing permissions (Zone Settings Read; DNSSEC with Zone or DNS Read; certificates with SSL and Certificates Read); a setting the token can't read shows `?` and raises nothing.

| Kind | When | Fix (in Cloudflare) |
|---|---|---|
| `cf_ssl_flexible` | SSL/TLS mode is Off or Flexible: Cloudflare reaches the server in plain HTTP | SSL/TLS, Overview: Full (strict) |
| `cf_min_tls_old` | Minimum TLS version is 1.0 or 1.1 | Edge Certificates, Minimum TLS Version: 1.2 |
| `cf_tls13_off` | TLS 1.3 is off, so browsers get no post-quantum key agreement from the edge | Edge Certificates, TLS 1.3: On |
| `cf_origin_no_pq` | Post-quantum to origin (`origin_post_quantum_encryption`) is off | `preferred` (Cloudflare opens with a post-quantum key share; `supported` waits for the server to ask) |
| `cf_no_dnssec` | DNSSEC is disabled | DNS, Settings, DNSSEC, then the DS record at the registrar |

Post-quantum readiness gets a **Cloudflare to your servers** line: how many zones prefer post-quantum key agreement with the origin. Heimdall only reads these settings; it never changes them.

## The Crypto page

**Crypto** in the sidebar shows, for the hosts you can see:

- **What to fix:** the issues above, worst first, each with its hosts (folded) and its fix.
- **Post-quantum readiness by host:** how many hosts are ready, need a config change, need an OS upgrade, fall short of CNSA 2.0 or are unknown (each a link to the list), and the org's policy.
- **Post-quantum readiness,** once: SSH key exchange, TLS key exchange, VPN key exchange (when any host has a VPN), and certificates and signing keys, each ready, not yet, unknown or nothing to do.
- **Search** by exact algorithm (`/crypto?alg=RSA-2048`, case-insensitive) or family (`/crypto?family=lattice-cyclotomic`): every host using it, and where (`SSH host key`, `TLS certificate key · example.com`, and whether it's a leftover file, refused or an OpenSSH default). `/crypto?nopq=ssh` and `/crypto?nopq=tls` list the hosts without post-quantum key exchange (hosts whose SSH is unknown aren't in the first).
- **Every algorithm in use,** folded, grouped by where it's used (SSH keys, what sshd offers, TLS certificates, TLS as negotiated, nginx's settings, VPNs, signing keys), weak first, with what it is (a TLS suite's key exchange and cipher, say) and on how many hosts. Filter by status (`/crypto?status=weak`). A **Q** marks quantum-vulnerable algorithms.
- **In the news:** with [threat news](threat-news.md) on, an algorithm whose name or family a live incident mentions (for example "ML-KEM", "Kyber", "RSA-2048" or "SHA-1") gets an **in the news** pill linking to the incident. Bare "RSA" and "DSA" don't count: they'd match every RSA Conference story and every Debian Security Advisory (DSA-1234-1).

The MCP `host` tool returns the same inventory as `crypto`, each item with its area, where it's used, family, status and flags, and `crypto.traffic` (what the TLS log counted). The `crypto_fleet` tool returns the fleet's: `crypto.edge` (each zone's settings and `cf_*` issues) and `crypto.traffic` (totals and per host).

## Limits

- **What's covered:** SSH, what nginx serves on 443, the well-known mail, database and LDAP ports, VPNs, apt signing keys and Laravel Passport keys. DKIM keys, other application keys (JWT secrets, custom signing keys) and other ports aren't inventoried. Older collectors report only SSH and nginx.
- **The header is capped** at about 6 KB: on a host with many site names, the later parts (other services, VPNs, certbot, apt and app keys) are left out first.
- **Behind a CDN or load balancer,** visitors see the edge's certificate and key exchange, not the origin's. The inventory is the origin's, from the server itself; for Cloudflare, the [edge section](#edge-cloudflare) covers the other side.
- **SSH lists without `sshd -G`** are worked out from `sshd_config` and OpenSSH's defaults for its version, which a distro's patches could change. `Match` blocks are skipped.
- **The acceptance probes** test the first site name only, and only what this server's openssl can offer: a probe it can't run is "not tested".
- **Login key types need the login watch,** and cover today and yesterday.
- **RSA-2048 certificates** have a fix button only when certbot renews them and one of its lineages names the site (its own name or its webroot map); others (Cloudflare's Origin CA, a bought certificate) are reissued by hand.
