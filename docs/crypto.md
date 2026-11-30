# Cryptographic inventory

Heimdall records which algorithms each server's SSH and TLS use, by exact name, and classes each one. When an advisory names an algorithm, or a timeline retires one, **Crypto** answers "which hosts use it, and where?" in one query. That's crypto agility: you can't move off something you can't find.

The collector sends it (collector 0.5.52 and later; see [the collector](collector.md#cryptographic-inventory) for what it reads):

- **SSH host keys**, by type and size.
- **What sshd offers:** key exchanges, ciphers, MACs, host key algorithms and the login key algorithms it accepts.
- **The key types people log in with**, from the [login watch](failed-logins.md). The collector can't read `authorized_keys`, so these stand in for them.
- **What nginx serves for each site name:** protocol, cipher, key-exchange group, certificate key and size, signature algorithm and expiry, from a TLS handshake with `127.0.0.1:443`.
- **nginx's settings:** `ssl_protocols`, `ssl_ecdh_curve` and `ssl_ciphers`.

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

## Post-quantum key exchange

The host page's **Cryptography** card says whether sshd offers a post-quantum key exchange (and which one), and whether each site name negotiated a post-quantum TLS group.

- **SSH:** OpenSSH 9.0 and later offer `sntrup761x25519-sha512` by default, and 9.9 and later `mlkem768x25519-sha256`. Ubuntu 24.04 and Debian 12 have it; Ubuntu 22.04's OpenSSH 8.9 doesn't, so those hosts need an OS upgrade.
- **TLS:** nginx offers `X25519MLKEM768` when it's built against OpenSSL 3.5 or later and `ssl_ecdh_curve` lists it (`ssl_ecdh_curve X25519MLKEM768:X25519;`). Most distros' current releases ship an older OpenSSL, so for many hosts this also comes with an OS upgrade.

Post-quantum signatures (ML-DSA certificates) aren't something public certificate authorities issue yet, so certificates are judged by today's statuses only.

## The Crypto page

**Crypto** in the sidebar shows, for the hosts you can see:

- **Tiles:** hosts reporting, hosts with weak cryptography, hosts with an RSA-2048 host key or certificate, and hosts without post-quantum key exchange for SSH and for TLS. Each one opens its list.
- **Every algorithm in use**, weak first, with its family, where it's used and on how many hosts. Filter by status.
- **Search** by exact algorithm (`/crypto?alg=RSA-2048`, case-insensitive) or family (`/crypto?family=lattice-cyclotomic`): every host using it, and where (`SSH host key`, `TLS certificate key · example.com`, ...). `/crypto?nopq=ssh` and `/crypto?nopq=tls` list the hosts without post-quantum key exchange.
- **In the news:** with [threat news](threat-news.md) on, an algorithm whose name or family a live incident mentions (for example "ML-KEM", "Kyber", "RSA-2048" or "SHA-1") gets an **in the news** pill linking to the incident.

The MCP `host` tool returns the same inventory as `crypto`, each item with its area, where it's used, family, status and flags.

## Limits

- **Only SSH and what nginx serves on 443.** Other TLS servers (mail, databases, other ports), DKIM keys, apt repository signing keys and application keys (JWT, Laravel Passport) aren't inventoried yet.
- **Behind a CDN or load balancer,** visitors see the edge's certificate and key exchange, not the origin's. The inventory is the origin's, from the server itself.
- **SSH lists from `sshd_config` alone** (older OpenSSH without `sshd -G`) are only what the file sets explicitly; OpenSSH's built-in defaults add to them.
- **Login key types need the login watch,** and cover today and yesterday.
- There are no fix buttons yet: the inventory comes first.
