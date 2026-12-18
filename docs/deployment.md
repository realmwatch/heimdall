# Deployment

> Choosing a machine? See [hosting.md](hosting.md) (VPS, local box, AWS, Azure).
>
> One Heimdall per organization. The hub is a single binary, a SQLite file and two loopback listeners.

## One-command install

**Hub** (fresh Debian/Ubuntu VM with Tailscale logged in):
```sh
curl -fsSLO https://github.com/realmwatch/heimdall/releases/download/v0.4.0/install-hub.sh
sudo sh install-hub.sh --org acme --ingest-host ingest.acme.example.com --admin you@example.com --mcp
#   or --tailnet-only instead of --ingest-host if every server is on your tailnet
```
It downloads the verified release, creates the `heimdall-hub` user, config and database, starts the sandboxed service, publishes the UI (and MCP) with `tailscale serve`, and, with `--ingest-host`, installs Caddy to serve only the ingest path publicly. The ingest host's root (`GET /`) serves a blank splash page (just the logo, a strict CSP, no `Server` header); every other path is an empty 404. Re-running it is safe: it keeps the existing config and just migrates.

### Port 443: Caddy and `tailscale serve` side by side

With `--ingest-host`, two things on the hub listen on port 443:

| Listener | Addresses | Serves |
|---|---|---|
| `tailscale serve` (tailscaled) | the tailnet's only (`100.x.y.z`, `fd7a:115c:a1e0::…`) | the UI on 443, MCP on 8444 |
| Caddy | the hub's other global addresses (`bind` in each site block) | public ingest and the splash page on 443, redirects on 80 |

A Caddy site with no `bind` line listens on every address, including the tailnet's. Then whichever of Caddy and tailscaled starts first holds 443, and the other fails. A reboot, or `needrestart` restarting both after a libc update, can flip which one wins. If Caddy loses, public ingest goes down: every collector outside the tailnet fails its push while the hub's own collector keeps reporting.

So the installer binds Caddy's sites to every global address except Tailscale's (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), container bridges and temporary IPv6 addresses. It does this whenever `tailscale serve` uses 443 or something already listens on a tailnet address's 443.
- To choose the addresses yourself, pass `--public-bind ADDR` (repeat it or separate with commas).
- To bind the non-tailnet addresses even without a tailnet listener, pass `--public-bind auto`.

Behind a NAT (AWS, Azure, GCP), bind the private address; the public IP's NAT reaches it.

On an upgrade (`sudo heimdall upgrade`, or re-running the script), a Caddyfile from an older installer that has no `bind` line gets one the same way. The old file is kept as `/etc/caddy/Caddyfile.bak-<time>`. A Caddyfile the installer didn't write is never edited; it only gets a warning.

Both installs and upgrades end with a port check. It fails loudly unless `caddy.service` is running and listening on its addresses, and `tailscale serve` holds 443 on the hub's tailnet address.

If the hub's addresses change, re-run the installer with `--public-bind`, or edit the `bind` lines in `/etc/caddy/Caddyfile` and run `sudo systemctl restart caddy`.

**New VM?** Paste [`deploy/cloud-init-hub.yaml`](../deploy/cloud-init-hub.yaml) as user data instead. It installs Tailscale and runs the same installer on first boot.

**Each server:** in the UI go to **Hosts → Add a host**. Heimdall registers the server and shows the token once, plus a ready-to-paste command for Linux, cloud-init or Windows:
```sh
curl -fsSLO https://github.com/realmwatch/heimdall/releases/download/v0.4.0/install.sh && sudo sh install.sh --hub https://ingest.acme.example.com
#   paste the token when asked (never echoed or put on a command line)
```
**Many servers:** **Hosts → Add servers** creates an expiring enrollment key instead; run the same installer with `--enroll` on each server (or over ssh with `--enroll-stdin`) and each one gets its own token. See [Many servers](collector.md#many-servers-enrollment-keys).

The installers always come from the signed GitHub release, never from the hub, so a compromised hub can't push code to your servers. Set `ingest.public_url` (the installer does this for you) so the page shows the right address.

The sections below explain what the installers set up, if you'd rather do it by hand.

## Shape

```
servers ──HTTPS──▶ ingest (public, one path only) ─┐
                                                   ├─ heimdall serve ── /var/lib/heimdall/heimdall.db
you ──tailnet/VPN/Access──▶ UI (private) ──────────┘
```

- **Ingest** is the only thing your servers reach. Heimdall terminates TLS itself (`ingest.tls_cert`/`tls_key`), or sits behind a local proxy (`behind_proxy = true`).
- **UI** always listens on loopback. Put HTTPS in front with one of the options below, and **never expose it publicly**.

## Option A: Tailscale (simplest)

```sh
sudo tailscale serve --bg 8080          # https://<hub>.<tailnet>.ts.net → 127.0.0.1:8080
```
Set `ui.base_url` to that `https://…ts.net` address. Only devices on your tailnet can reach the UI. For ingest, servers on the tailnet can use `tailscale serve --bg --tcp 8443`. Otherwise expose ingest with Caddy (option B).

## Option B: Caddy

[`deploy/Caddyfile.example`](../deploy/Caddyfile.example) proxies ingest publicly (only `/api/v1/ingest`) and serves the UI on a private interface, with automatic certificates. Set `ingest.behind_proxy = true` so rate limits and logs see real client IPs, and `ui.behind_proxy = true` for the UI (see [below](#uibehind_proxy)).

## Option C: Cloudflare Tunnel and Access (no Tailscale)

For an org that doesn't use Tailscale. `cloudflared` on the hub connects out to Cloudflare, so the hub needs **no inbound ports at all**; Cloudflare Access signs people in (with the org's Entra ID, say) before a request reaches the UI, and Heimdall's own sign-in follows.

```
browser ──▶ heimdall.example.com ──Access──▶ tunnel ──▶ 127.0.0.1:8080  UI
servers ──▶ bifrost.example.com  ──(no Access)─▶ tunnel ──▶ 127.0.0.1:8443  ingest
```

**1. Install the hub** with your two hostnames (one for the UI, one for ingest):

```sh
curl -fsSLO https://github.com/realmwatch/heimdall/releases/latest/download/install-hub.sh
sudo sh install-hub.sh --org acme --no-tailscale \
  --ui-url https://heimdall.example.com --ingest-url https://bifrost.example.com --admin you@example.com
```

No Tailscale or Caddy is installed. The UI listens on `127.0.0.1:8080` and ingest on `127.0.0.1:8443`, both trusting the tunnel's client address (`ui.behind_proxy` and `ingest.behind_proxy`), and `ui.base_url` and `ingest.public_url` are set to your names. On an existing hub, set those four keys in `heimdall.toml` and `sudo heimdall restart`.

**2. In Cloudflare Zero Trust**, install `cloudflared` on the hub (Networks → Tunnels gives the command) and give the tunnel two **public hostnames**:

| Hostname | Service | Access |
|---|---|---|
| `heimdall.example.com` | `HTTP` `127.0.0.1:8080` | An Access application: allow the org's users or group, with Entra ID as the only login method |
| `bifrost.example.com` | `HTTP` `127.0.0.1:8443` | **None.** Collectors can't sign in to Access. If a wildcard Access app covers the zone, add a Bypass policy for this name |

- Plain HTTP to `127.0.0.1` is right: it never leaves the box, and browsers and servers get HTTPS from Cloudflare.
- `cloudflared` must run **on the hub**: both listeners are loopback only.
- Use **one-level** names (`bifrost.example.com`, not `ingest.heimdall.example.com`): Cloudflare's free certificate covers `*.example.com` only.
- The ingest name may be anything; a name that doesn't say what it is (`bifrost`) tells a scanner less.

**3. Entra SSO:** `sudo heimdall sso setup`, with the redirect URI `https://heimdall.example.com/auth/callback`. People sign in twice, once at Access and once at Heimdall, usually a click the second time with the same Microsoft session. See [sso.md](sso.md) for roles.

**4. Check:**

- `curl -i https://bifrost.example.com/` returns `404` from Heimdall, not an Access sign-in page: ingest is reachable and outside Access.
- After signing in, open `/ips/<your public address>`: as a global admin you see your own sign-in listed there. If sign-ins only ever show `127.0.0.1`, `ui.behind_proxy` is off.

**Collector reports refused (403) at Cloudflare.** Cloudflare's bot and browser checks can challenge the collector, which is `curl`: Bot Fight Mode, Browser Integrity Check, a high Security Level, or a managed rule. Add a WAF custom rule for `bifrost.example.com` with the action **Skip** (remaining custom rules, Browser Integrity Check, Security Level, managed rules) when the path is `/api/v1/ingest`. Bot Fight Mode on the Free plan can't be skipped per rule; turn it off for the zone if it blocks reports. The hub checks every report's token and rate-limits each host itself.

**MCP** (AI assistants) isn't behind this setup: assistants can't sign in to Access. Leave `[mcp]` off, or reach it over an SSH tunnel.

### Other ways without Tailscale

- **Microsoft Entra Private Access** (Global Secure Access) or **Entra Application Proxy**: the same shape as Cloudflare Access, with Microsoft's connector and Conditional Access. Needs Entra ID P1 or the Entra Suite. Point it at `http://127.0.0.1:8080` from a connector on the hub, set `ui.behind_proxy = true` and `ui.base_url` to the published URL. Ingest still needs its own public name (Caddy with `--ingest-host`, or a tunnel).
- **The org's VPN** (WireGuard, OpenVPN, Azure P2S, AWS Client VPN): Caddy on the VPN address only (`bind` in [`deploy/Caddyfile.example`](../deploy/Caddyfile.example)), a certificate from a private CA or a DNS challenge, `ui.behind_proxy = true`.
- **An SSH tunnel** for one or two admins: `ssh -L 8080:127.0.0.1:8080 hub` and open `http://127.0.0.1:8080` (set `ui.base_url` to that).

Never put the UI on the public internet, SSO or not.

### `ui.behind_proxy`

Behind any proxy on the box, every request reaches the UI from `127.0.0.1`. With `ui.behind_proxy = true`, and **only for requests from loopback**, the UI takes the client's address from the last `X-Forwarded-For` hop (the one the proxy added; earlier ones are whatever the client sent), or from `CF-Connecting-IP` when that hop is one of Cloudflare's edge addresses (Caddy behind Cloudflare's proxy; needs `[cloudflare]` on, which keeps the edge ranges current). The audit log, sign-in throttling and the "signed in from here" guess on privileged sessions all use it. Leave it off if anything else on the box could reach the UI port. `ui.behind_tailscale_serve` is the same for `tailscale serve`, which also passes the tailnet identity.

## Where to host it

See [hosting.md](hosting.md): a small VPS, a local box with Tailscale, AWS (Lightsail/EC2) or Azure (B-series v2 VM), with step-by-step setup for each.

## Install

Follow the [quick start](../README.md#quick-start), then:

| Task | Command |
|---|---|
| First admin | `hd user create --admin you@example.com` |
| Entra SSO | Register an app (redirect `https://<ui>/auth/callback`), then run `sudo heimdall sso setup`: it asks for the tenant ID, client ID and secret (never echoed), writes `[auth.entra]`, the secret and the unit's `LoadCredential` line, and restarts the hub |
| Trust the collector release | `hd collector trust --version 0.3.0 <sha256 of collect.sh>` |
| Slack / Discord alerts and digest | `hd notify set-webhook slack ops` (or `discord alerts`), then `hd notify test`; see [Notifications](#notifications) |
| Email digest | Set `[notify]` email settings and add `LoadCredential=heimdall-smtp:…` |
| Hand off to a coding agent (Discord bot or Amp) | Add `[[agents]]`, then `hd notify set-webhook discord agents` (or `hd agent set-key <name>` for Amp); see [Hand off to an agent](#hand-off-to-an-agent) |

(`hd` = `sudo heimdall`: on an installed hub it runs as `heimdall-hub` with `/etc/heimdall/heimdall.toml`)

## Database size

The hub doesn't download whole advisory databases. For each package version a host reports, it asks OSV's batch query API which advisories apply (`api.osv.dev/v1/querybatch`, sending only ecosystem, package name and version). It then fetches just those advisories. A new host on a new release or ecosystem (say the first Debian 13 server, or a site's first `package-lock.json`) is queried when it first reports, so its findings appear within seconds, without waiting for the next sync.

Each advisory is stored as its summary, severity, CVSS score, aliases and affected ranges for every ecosystem the record lists, so a host on another release still matches. A compressed copy of the record is kept as well. Bulk the matcher never reads is dropped: the explicit lists of affected versions, the package URLs, and Ubuntu's per-binary lists, which make a single kernel CVE record up to 2 MB. Advisories that no finding and no recent query refers to are pruned after each sync. Query results for package versions no host has had for 30 days are pruned too.

Expect **tens of megabytes**. A demo hub with 12 hosts (Debian, Ubuntu, Rocky, Alpine, Arch, Windows) and 4,745 open findings is 17 MB. Before v0.4.16, hubs kept every record verbatim, which came to 1.7 GB for that demo hub and 3.8 GB for three Ubuntu 24.04 servers.

Check the size with `ls -lh /var/lib/heimdall/` (or wherever `database` points). Backups (`hd backup`) are compact copies.

The hub writes through a single SQLite connection, so writes never contend, and reads through a small read-only pool (the database is in WAL mode). Pages keep loading while a long write runs, such as a new server's first report or a findings recount, and show what was last committed.

## Backups

```sh
age-keygen -o heimdall-backup.key        # keep this offline; note the public key it prints
hd backup --to /var/backups/heimdall-$(date +%F).age --age-recipient age1…
# restore: age -d -i heimdall-backup.key backup.age > /var/lib/heimdall/heimdall.db
```
The plaintext copy exists only briefly, owner-only, and is removed on exit. Schedule this with a systemd timer or cron and ship the `.age` files off the box.

## Upgrades

The hub checks GitHub every hour for the latest release. Admins see a banner when there's a newer one, and **Admin > Updates** shows it with its release notes, **Check now** and **Install**. Turn the check off with `[updates] check = false`.

### Upgrading from the UI, or on its own

With `[updates] auto_install = true` (the default), the hub installs a newer release once it has been out for `soak` (`"2h"` by default), at the next hourly check. Set `auto_install = false` to install only when an admin clicks **Install**.

The hub can't upgrade itself: it runs unprivileged and can't replace its own binary. It only writes the version it wants to `/var/lib/heimdall/upgrade-request`. A root path unit, `heimdall-upgrade.path`, then starts `heimdall-upgrade.service`, which runs `heimdall upgrade --request`. That:
1. Reads the version, refusing anything but a `vX.Y.Z` newer than the hub that's installed (never a symlink: the folder is the hub's).
2. Checks the release's [signature](#release-signatures) and checksums, as `sudo heimdall upgrade` does, with no way to skip it.
3. Runs the release's installer, which upgrades as below and rolls back if the new hub doesn't come up.
4. Records how it went, and the installer's output, in `/var/lib/heimdall-upgrade` (root's, readable by the hub), which **Admin > Updates** shows.

So the most a compromised hub can do is ask for a genuine, newer release. A release that failed isn't retried on its own: the next release is, or **Install** once the problem is fixed. `install-hub.sh` sets this up, so a hub gets it the first time it's upgraded by hand to a release that has it; after that, `sudo` is only needed to change settings.

### Upgrading by hand

**Upgrade the hub** with one command:
```sh
sudo heimdall upgrade            # or: heimdall upgrade --check
```
It finds the latest release (or `--version vX.Y.Z`), checks the [signature](#release-signatures) on that release's `SHA256SUMS`, checks `install-hub.sh` against it, and runs it. Flags after `--` go to the installer. Without Heimdall's command, the same thing by hand:
```sh
curl -fsSLO https://github.com/realmwatch/heimdall/releases/download/vX.Y.Z/install-hub.sh
sudo sh install-hub.sh
```
The installer verifies the release, then:
1. Stops the hub and keeps the previous binary (`/usr/local/bin/heimdall.previous`) and a pre-upgrade copy of the database (`heimdall.db.pre-upgrade`, owner-only).
2. Installs the new binary and unit, runs migrations, starts the hub, and checks that it answers.
3. **Rolls back automatically** (old binary and old database) if any step fails.
4. Trusts the release's collector checksum, so servers that update don't raise "collector changed" anomalies.

Your config, data, Tailscale and Caddy settings and the unit's `LoadCredential` lines are kept. If the new version doesn't come up, its log is printed before the rollback.

### Release signatures

Every release's `SHA256SUMS` is signed with Sigstore by this repository's release workflow, for a `v*` tag. It lists every other file in the release. `install-hub.sh`, `install.sh`, `install-windows.ps1`, `heimdall upgrade` and `heimdall-collect upgrade` all refuse a release whose signature doesn't check out, so release files swapped after the fact (with a stolen token, for example) or changed by a mirror or proxy are never installed.

The installers and upgraders from v0.4.41 on accept only signatures from `realmwatch/heimdall`. Releases up to v0.4.31 were signed under the repository's old name, so they no longer pass: installing or rolling back to one of them needs `--skip-signature-check`.

They check it with [cosign](https://github.com/sigstore/cosign). They don't use whatever `cosign` happens to be installed: they use a pinned build, whose version and SHA-256 are in the installer. It's fetched once from cosign's GitHub release, checked against its pinned hash every time it's used, and kept in `/usr/local/lib/heimdall` (`C:\ProgramData\Heimdall` on Windows). It's about 140 MB. On an architecture with no pinned build (other than amd64, arm64 and, for collectors, armv7), an installed `cosign` is used, and with none the install stops.

The check needs outbound HTTPS to GitHub, as the install already does, and to Sigstore's `tuf-repo-cdn.sigstore.dev` for the current signing root (with revocations). Without it the check fails and nothing is installed.

**Where it can't run** (no cosign for the architecture, or no route to it), `--skip-signature-check` (`-SkipSignatureCheck` on Windows) installs with checksums only, and says so on every run. Avoid it: checksums from the same place as the files only catch corruption, not tampering.

**The first install** of each server still trusts the `install.sh` (or `install-hub.sh`) you download, since nothing checks it yet. To check it as well, verify the release by hand first, as each release's notes show:
```sh
V=vX.Y.Z; R=https://github.com/realmwatch/heimdall/releases/download/$V
curl -fsSLO $R/install.sh -O $R/SHA256SUMS -O $R/SHA256SUMS.sigstore.json
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/realmwatch/heimdall/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c --ignore-missing SHA256SUMS
```

**New config sections.** Features added since your hub was installed (for example `[news]` or `[ai]` on a hub from v0.4.10) get their section appended to `heimdall.toml`, **off**, under a `# Added by heimdall vX.Y.Z` comment, so you can see them and turn them on. Nothing you wrote is changed or reordered, and missing keys inside your existing sections aren't added (their defaults apply). The previous file is kept as `heimdall.toml.pre-upgrade`, and the new one must load before it replaces the old. `heimdall migrate` does this (the installer runs it, and restores the old config on a rollback); when it can't write the file it says so and prints `run: sudo heimdall config update`, and the upgrade goes on. Preview with `heimdall config update --dry-run`.

Only the most recent `heimdall.db.pre-upgrade` is kept: each upgrade replaces it. It's a full copy, so the disk needs room for the database twice. Delete it once you're happy with the new version.

**Upgrading to v0.4.16 or later from an earlier release** shrinks the database once. `heimdall migrate`, which the installer runs while the hub is stopped, converts every stored advisory to the slim, compressed form (see [Database size](#database-size)). It then reclaims the space with SQLite's `VACUUM`:
- **Time:** about two seconds per 500 MB of database on a fast disk. On a t3.micro with a gp3 volume, a 3.8 GB database should take a minute or two (not measured on one). The installer's `cp` of the pre-upgrade copy takes about as long.
- **Disk:** the pre-upgrade copy (the full old size) plus about twice the *new* size (tens of MB) for the `VACUUM`. The database file itself only shrinks.
- **Memory:** about 130 MB peak. The conversion reads one advisory at a time and commits every 16 MB, so the WAL stays at a few tens of MB.
- **Interrupted?** It's safe. Each batch and the `VACUUM` are transactions, so a crash or `kill -9` leaves a consistent database. Run `sudo heimdall migrate` again to finish (the installer rolls back to the pre-upgrade copy if migrate fails). If the disk is too full to compact, migrate says so and leaves the file as it is. Free some space and run it again.

Every later `heimdall migrate` compacts again if at least a quarter of the file (and at least 64 MB) is free pages, so the file stays small.

**Upgrade servers** after the hub, with one command on each:
```sh
sudo heimdall-collect upgrade
```
It asks the hub which release it runs (an authenticated request on the ingest URL), downloads that release's `install.sh` from GitHub, checks it against the release's `SHA256SUMS`, and reinstalls with the same hub, token and settings. Collectors never upgrade past the hub. `sudo heimdall-collect upgrade vX.Y.Z` picks a release yourself. A collector that's behind says so on each push (in its log), and the host page shows "update available". Collectors from before v0.4.12 don't have the command yet: re-run `install.sh` once with `--token-file /etc/heimdall/token`.

For many servers, a loop is enough:
```sh
for h in web-01 web-02 db-01; do ssh "$h" sudo heimdall-collect upgrade; done
```

## Branding

Admins can make a hub look like their own on **Admin → Branding** (`/admin/branding`). It matters most when you run more than one hub, so they're easy to tell apart in browser tabs and on phones. Each setting has a button that puts back Heimdall's own, and every change is in the audit log (`branding.name`, `branding.logo.reset` and so on).

- **Display name**, up to 30 characters: the sidebar, the sign-in page, browser tabs and the phone app's name. Without one it's `[mcp] name` if you set it, else "Heimdall".
- **Logo**: a PNG of up to 512 KB, in the sidebar header and on the sign-in page in place of Heimdall's mark. Larger images are scaled to fit 512 pixels.
- **App icon**: a square PNG, at least 512 × 512 and up to 1 MB. The hub makes the 512, 192, 180 (iPhone home screen) and 32 pixel (browser tab) versions from it.
- **Accent colors**: buttons and highlights, one for the light theme and one for the dark. Each must keep white button text readable (WCAG AA, 4.5:1) and stand out against its theme's page (3:1); the hub refuses one that doesn't, and says which. Pick only the light theme's and the hub makes the dark theme's from it: the same hue, lightened just until it passes in the dark theme. The page shows the color it made; tick **Choose the dark theme's too** to pick it yourself. Without either, the accents are Heimdall's own (`#1f4e8c` light, `#3b6fb6` dark). They reach the pages as `/branding/accent.css`, which sets the light accent and, for the dark theme (chosen in the browser or by the system), the dark one.

Uploads are PNG only. The hub decodes each one and encodes it again before storing it in the database, so only the pixels are kept: no metadata, nothing hidden after the image. The files are served from the hub itself under `/branding/`, with the branding's version in their URL, so browsers cache them until the next change. The sign-in page shows the logo and name, so they're visible to anyone who can reach the UI.

## Threat news

Heimdall can cross-reference a curated "being exploited right now" incident feed with your hosts' findings, so the dashboard says "2 in the news affect your hosts" and the News page lists what's happening. It's off by default, because the hub makes no outbound calls you haven't turned on. Turn it on in `heimdall.toml` and restart:

```toml
[news]
enabled  = true
sources  = [
  "https://pwn.watch/incidents.json",              # curated incidents (JSON)
  "https://feeds.feedburner.com/TheHackersNews",  # security news (RSS)
  "https://www.wordfence.com/blog/feed/",         # WordPress and PHP plugin flaws (RSS)
  "https://patchstack.com/feed/1.xml",            # WordPress and PHP plugin flaws (RSS)
  "https://cve.now/feed?tech=php",                # PHP's own CVEs, one entry each (RSS)
]                                                 # the default
interval = "1h"
```

The default sources are [pwn.watch](https://pwn.watch), which publishes curated incidents as JSON, and four RSS feeds of security news, so the page doesn't go quiet when one source does. [cve.now](https://cve.now)'s feed lists PHP's own CVEs, one entry per CVE (updated when an exploit is published), so a PHP release's flaws are in the news the day it ships; it only publishes when PHP has a release with fixes, so the News page may show it as quiet between releases. A source can be an incident list in pwn.watch's JSON shape or any https RSS or Atom feed. From a news feed, Heimdall keeps only articles that name a CVE (those are what your findings can match), reads the CVE IDs out of the article's text, and keeps each article for 30 days even after it scrolls off the feed. An article about CVEs an incident already names is folded into that incident as another "via" link. The News page lists each source with when it last published, and flags one that has been quiet for 3 days. Items credit their source (linking to the incident or article), and the hub fetches at most hourly, respecting caching headers. If your config lists `sources` explicitly, add the new ones yourself: an upgrade doesn't change your list. Matching happens on the hub: nothing about your servers is sent. Run `heimdall feeds sync` to fetch now and `heimdall feeds status` to see how the last fetch went. A broken feed keeps the last good copy and never blocks the other feeds. See [threat-news.md](threat-news.md) for how matching works.

## Notifications

Heimdall sends two kinds of message, to every destination you turn on (several at once is fine, for example Slack and Discord):

- **Immediate alerts:** a host went silent (`[hosts] alert_after`, default 3h) and, later, is back; and new high-signal anomalies: change reporting disabled, privilege watch disabled, privileged access outside a maintenance window, and anything high severity (collector changed, package downgraded, packages vanished, a replayed report). New anomalies are checked every 30 seconds and sent as one message. `[notify] alert_anomalies = false` keeps only the silence alerts. When most of an org's hosts go quiet at once, one "public ingest looks down" alert is sent, and "ingest is back" when they report again ([anomaly-signals.md](anomaly-signals.md#when-the-whole-fleet-goes-quiet)).
- **Activity** (`[notify] alert_activity`, off by default): what happened on hosts (packages upgraded, reboots, finished proposals), batched into one message per burst, with host names and counts only ([activity.md](activity.md#the-activity-notification)).
- **The digest** (`[notify] every`, e.g. `"24h"`): counts only.

**What's in a message.** Counts, `org/host` names and a fixed label per rule ("privilege watch disabled"), with a link to the hub (`[ui] base_url`, sign-in required). Never package names, versions, CVEs, user names, inventory or an anomaly's own summary. The digest has no host names at all.

**Discord bots can read alerts.** Anyone and any bot in the channel sees the messages, so they are designed to be safe to share: the content above, and nothing in them can ping anyone. Discord messages carry `allowed_mentions: {"parse": []}`, and host names are shown as code with every `@` neutralised, so a host called `@everyone` can't ping. Slack messages escape `&`, `<` and `>`, so `<!channel>` in a name is shown, not parsed.

### Slack

1. In Slack, create an app for your workspace (api.slack.com/apps, "From scratch"), open **Incoming Webhooks**, turn it on, and **Add New Webhook to Workspace** for the channel. Copy the URL, `https://hooks.slack.com/services/T…/B…/…`. ([Slack's guide](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks))
2. On the hub:
   ```sh
   sudo heimdall notify set-webhook slack ops   # paste the URL; it's never echoed
   sudo heimdall notify test slack:ops          # a clearly labelled test message
   sudo heimdall restart
   ```

Messages use [Block Kit](https://docs.slack.dev/block-kit) (a header, a section, a context line with the link) with a plain `text` fallback for notifications.

### Discord

1. In Discord, open the channel's **Edit Channel** (the cog), then **Integrations**, **Webhooks**, **New Webhook**. Name it (for example "Heimdall") and **Copy Webhook URL**, `https://discord.com/api/webhooks/<id>/<token>`. ([Discord's docs](https://docs.discord.com/developers/resources/webhook))
2. On the hub:
   ```sh
   sudo heimdall notify set-webhook discord alerts
   sudo heimdall notify test discord:alerts
   sudo heimdall restart
   ```

Messages are one embed, coloured by severity: red for silent hosts, high-severity anomalies and a digest with known-exploited or critical findings, orange for other anomalies and digests, green for "back" and a quiet digest, blurple for a test. URLs copied from `discordapp.com` or the PTB and Canary clients are accepted and stored as `discord.com`.

### Commands

| Command | What it does |
|---|---|
| `sudo heimdall notify set-webhook <slack\|discord\|webhook> <name>` | Asks for the URL with echo off (`--stdin` to pipe it), checks it (Slack: `https://hooks.slack.com/services/…`; Discord: `https://discord.com/api/webhooks/…`; `webhook`: any https URL, sent the raw JSON), stores it in `/etc/heimdall/notify-<kind>-<name>` (mode 0600), adds `LoadCredential=heimdall-notify-<kind>-<name>:…` to the unit and `"<kind>:<name>"` to `[notify] destinations`. Run it again to rotate the URL. |
| `heimdall notify test [destination]` | Sends a test message to every destination, or one (`slack:ops`, `discord`, `email`), and prints OK or the error for each. |
| `heimdall notify preview [--alert silent\|back\|anomaly\|test]` | Prints the digest (or an example alert), then each destination's exact payload, with the URL redacted. Sends nothing. |
| `heimdall notify send` | Sends the digest now. |

**Webhook URLs are credentials** (anyone with one can post to your channel), so they are never in `heimdall.toml`: the config only lists which destinations are on. The original `webhook = true` setting (URL in the `heimdall-webhook` credential, `webhook_format = "slack"` or `"json"`) keeps working; `set-webhook` is the preferred way now. Email works as before.

**Delivery.** Each destination may only reach its own host over HTTPS (`hooks.slack.com`, `discord.com`, or a generic webhook's host). Destinations are sent to in parallel, so a slow or broken one never delays the others, and ingest never waits on any of them. A failed send is retried with backoff (4 tries), honouring a 429's `Retry-After` (Slack allows about one message per second per webhook, see [rate limits](https://docs.slack.dev/apis/web-api/rate-limits); Discord's are [here](https://docs.discord.com/developers/topics/rate-limits)); a 4xx such as a deleted webhook isn't retried. Failures are logged by destination name, never with the URL. A silence alert that no destination took is retried on the next check; one that reached some destinations isn't resent.

## Hand off to an agent

If you run a coding agent as a Discord bot (one that reads a channel and can clone a repository and open pull requests), or use [Amp](#an-amp-agent), Heimdall can ask it to fix a site's vulnerable dependencies. A **Hand off to agent** button appears on a site's Composer findings, on each site card on the host page, and on AI triage plan steps that are Composer updates. It's for app dependencies only (Composer, and npm from the site's `package-lock.json` or allowlisted ones inside the site; dev dependencies are left out): OS patching, kernel updates and reboots aren't pull requests, so those steps never get one.

It's **off by default** and needs the operator or admin role in the org. Clicking the button opens a confirm step that shows exactly the message that will be posted and, with several agents, lets you pick one. Sending is a POST with the CSRF token, limited to once every 5 minutes per site and agent (and per repository and agent, so two sites that deploy one repository don't get two pull requests), and audit-logged as `handoff.send` (actor, agent, host, site, request ID, package count, the target and its branches, how many sites were listed, and whether Discord accepted it; for Amp, `"kind": "amp"` and the `thread` it started).

### Set it up

1. **The bot.** Invite your bot to the server and make sure it can read the channel the webhook will post to (View Channel and Read Message History for that channel). Turn on Discord's **Developer Mode** (User Settings, Advanced), then right-click the bot and **Copy User ID**: a 17–20 digit number.
2. **The webhook.** In that channel, **Edit Channel**, **Integrations**, **Webhooks**, **New Webhook**, then **Copy Webhook URL**.
3. **The config.** Add an agent to `heimdall.toml`:
   ```toml
   [[agents]]
   name            = "pr-bot"                # shown in the confirm step and the audit log
   discord_user_id = "123456789012345678"    # the bot's user ID
   destination     = "discord:agents"        # the webhook below
   ```
   Several `[[agents]]` are fine (up to 10). They can share a webhook. A hand-off uses the **default agent** unless you pick another on the confirm page: the one with `default = true` (at most one may have it), else the first `kind = "amp"` agent, else the first listed. The picker lists it first, marked "(default)". An agent left out at startup (see below) can't be the default; the next in that order is.
4. **Store the webhook** and restart:
   ```sh
   sudo heimdall notify set-webhook discord agents   # paste the URL; it's never echoed
   sudo heimdall notify test discord:agents          # a plain test message; it pings no one
   sudo heimdall restart
   ```
   Because the destination is an agent's, `set-webhook` doesn't add it to `[notify] destinations`, so alerts and digests don't go to the agent's channel. (Run it after adding `[[agents]]`, or pass `--handoff-only`.) An agent whose webhook can't be read is left out and logged at startup.

The site's **repository** goes in the message so the bot knows what to clone. The collector reads it from the site's `.git/config` (see [collector.md](collector.md#site-repositories)). An operator can set or override it on the site page (**Repository**, "set"), which wins over what the collector finds. If no repository is known you can still send: the message says "repo unknown" and asks the bot not to guess.

### An Amp agent

An agent can also be [Amp](https://ampcode.com): each hand-off then starts a **new Amp thread** in an orb (Amp's hosted environment) that works in the site's repository, through [Amp's thread API](https://ampcode.com/api/external). The hub then follows the thread until its agent is done, and shows how it's doing and the pull request it opened (see [Following the thread](#following-the-thread)). Nothing has to stay running, and there's no thread to keep unarchived.

1. **A service account.** Service accounts need a Team workspace with a payment method on file, or Enterprise. A workspace admin creates one under **Workspace Settings**, **Service Accounts**, and generates an access token for it (it's shown once) with the scopes `amp.api:threads:write`, `amp.api:threads.meta:read` and `amp.api:threads.contents:read`: to start threads, and to follow them. **Allow Personal Access Tokens** (Workspace Settings, Security) must stay on, as it is by default. Its threads, and what they cost, belong to the workspace. Connect it to GitHub with access to the repositories it should fix and nothing more: anyone who can prompt its threads can use what it's connected to. Give it access to each of those repositories' **Amp projects** too: a thread starts in a project, which gives its orb the repository and the project's environment.
2. **The Amp CLI on the hub**, outside `/home` (the hub's unit can't see home directories). Threads start through the API, but the CLI lists the projects they start in: Amp's API lists projects only for workspace apps, not access tokens. Without it the agent is still configured, but no hand-off can find its project. As your own user:
   ```sh
   curl -fsSL https://ampcode.com/install.sh | bash          # installs ~/.amp/bin/amp
   sudo install -m 0755 ~/.amp/bin/amp /usr/local/bin/amp
   ```
   Heimdall turns off its self-update, so update it the same way.
3. **The config:**
   ```toml
   [[agents]]
   name = "amp"                          # shown in the confirm step and the audit log
   kind = "amp"
   # amp_path = "/usr/local/bin/amp"     # the default
   # transport = "api"                   # the default; "cli" starts threads with the CLI instead, and can't follow them
   # orb_size = "a1.medium"              # api only: a1.tiny, a1.small, a1.medium, a1.large, a1.xxlarge or a1.3xlarge; omit for the project's default
   # agent_mode = "medium"               # api only: Amp's agent mode; omit for the default
   ```
4. **Store the key**, check it, and restart:
   ```sh
   sudo heimdall agent set-key amp   # paste the key; it's never echoed. Adds LoadCredential=heimdall-agent-amp
   sudo heimdall agent test amp      # asks Amp's API who the key is and whether it has the scopes, then lists the projects; starts nothing
   sudo heimdall restart
   ```
   An Amp agent whose key is missing (or, with `transport = "cli"`, whose CLI is) is left out and logged at startup.

How it differs from a Discord bot:

- **The repository must be known.** The orb works in it, so the confirm page asks you to set it on the site page first, and **All N** leaves out (and counts) repositories it doesn't know.
- **So must the Amp project.** The hub lists the projects the service account can see (`amp projects list`, reused for five minutes) and uses the one whose repository, or one of its remotes, is the site's, however each URL is written. On the confirm page, **Amp project** shows it ("matched by repository"), and an operator can pick another for the repository, or go back to **Automatic**; the choice applies to every site on the repository and is audited as `handoff.project`. With no project (none uses the repository, several do, the picked one is gone, or the list can't be read) nothing is sent: the page says why and offers the picker, and **All N** leaves those repositories out and counts them. A thread never starts without its repository. The project is part of the digest, so changing it after the page was shown sends nothing.
- **The prompt** is prose, with no JSON. It gives what the orb can't find in the repository: where the pull requests go (the base branch and the branch to create, or one line per branch with the sites that deploy it), every package as installed → fixed in groups by ecosystem (the Composer command, npm lock files as the repository has them, for example `frontend/package-lock.json`), each advisory with its severity and known-exploited status, where a smaller update already fixes one, a major upgrade, the PHP version production runs and composer.json's requirement, and the known-exploited advisories to put first. Then numbered steps for an orb, which has the repository checked out already: create the branch, run the updates, build and test, check that `composer audit` and `npm audit` no longer list the advisories, open the pull request, and finish with its link. It ends with the request ID, the operator's display name and a link to the site in Heimdall. The CVEs, EPSS and each branch's own installed versions are left out: `composer audit`, `npm audit` and each branch's lock files have them. [The request file](#the-attached-file) is still built and covered by the digest, for the hub's record, but isn't sent. The confirm page shows exactly the prompt the thread starts with.
- **How it's started.** The hub sends `POST https://ampcode.com/api/v2/threads` with the key as a bearer token: the project, the prompt, the title (`Heimdall hand-off · <repo> · <request ID>`), the labels `heimdall`, the kind (`security` or `php`) and `req-<request ID>` (so the threads can be filtered in Amp), and `orb_size` and `agent_mode` when they're set. It goes to ampcode.com only, over HTTPS, and waits up to 90 seconds. A start is **never retried**: Amp's API has no idempotency key, so a retry could start a second thread. If Amp refuses it, the page says the hand-off wasn't sent and the hub log says why: the key was refused (401), the account is out of credits (402), the key may not start threads in that project (403), the project wasn't found (404) or Amp's rate limit (429), never with the key.
- **With `transport = "cli"`** the hub runs `amp --execute --orb-execute --no-archive-after-execute --title … --project <project ID>` with the prompt on stdin instead, and waits for the thread's URL, which the CLI prints before it exits. The key reaches it only as `AMP_API_KEY` in its environment, which has nothing else of the hub's; its home is `amp` in the hub's state directory (`/var/lib/heimdall/amp`). The CLI is a Bun binary, and the hub's unit forbids memory that is both writable and executable, so its JavaScript engine runs without its JIT (`BUN_JSC_useJIT=0`). A thread that started counts even if the CLI then failed. CLI threads aren't followed.
- **The result.** The site page says the hand-off was sent and links **Open the Amp thread ↗**; a batch lists each thread.

#### Following the thread

A thread started through the API is followed until its agent is done. The hub asks Amp for the thread's agent state (`GET /api/v2/threads/<id>/metadata`) a minute after it starts, then every 90 seconds for the first half hour, every 5 minutes until three hours, and every 15 minutes after that, for up to 7 days. It shows as a proposal (action `handoff.security` or `handoff.php`, marked **Amp**) on the host page of every site the hand-off covers, on **Proposals**, and on the site page under **Amp hand-offs**:

| Amp's agent | Shows as |
|---|---|
| working (or not reported yet) | running |
| waiting for someone to approve a step | awaiting approval |
| idle, with a pull request on the site's repository | done, with **PR ↗** |
| idle, without one | unverified ("finished without giving a pull request link") |
| error | failed |

When the agent goes idle, the hub reads the thread's newest messages (`GET /api/v2/threads/<id>/messages`) and takes the last pull request link (GitHub's `/pull/N`, GitLab's `/-/merge_requests/N` or Bitbucket's `/pull-requests/N`) **on the hand-off's own repository**; a link to any other repository or host is ignored. The prompt asks the agent to finish with that link.

A thread is followed with the key that started it: the service account's, or the user's own while they still have it saved. If they remove it, or Amp says the thread is gone or the key may no longer read it, the hub stops following it and the proposal says so (unverified, "not followed any more"). The MCP `host` tool lists these proposals too, with `source: "amp"` and the `pr_url`.

#### PHP upgrades

A site's page also offers **Hand off PHP upgrade** to operators when an Amp agent is configured and the site's PHP-FPM version is known. It starts an Amp thread for the code side of moving the site to a newer PHP, in one of two stages, each its own pull request:

1. **Run on both versions.** Before the servers switch: update the packages whose own PHP requirements block the new version, fix code that breaks on it, keep `config.platform.php` at the current version so the lock still installs there, and widen `require.php` only if it doesn't allow the new version. It doesn't raise the minimum. The target defaults to the newest PHP that still gets security fixes (from endoflife.date); the page offers the others. Heimdall can't tell which ones the server can install.
2. **Make the new PHP the minimum.** After every site on the repository runs it: `require.php` `^X.Y` and `config.platform.php` X.Y. The page lists the repository's sites with their PHP-FPM versions, and sends nothing while one of them runs an older (or unknown) version, since its next deploy would fail.

The confirm page works like the vulnerable-packages one: run as you or the service account, the Amp project, the target branch (the default branch or one of the sites' branches, the repository's default target preselected), and the exact prompt, covered by the digest. The prompt is prose: the steps, the branch to create, the request ID, and a line listing the sites that deploy the repository with their branches and PHP versions. It's Amp only, rate-limited per site and per repository, and audited as `handoff.send` with `"kind": "php"`, the stage and both versions. The server side (installing the new PHP-FPM and switching the site) isn't Heimdall's: with a [change-management tool](integrations.md#fix-links), **Propose PHP upgrade** drafts it, and the tool can link back here for the pull requests.

#### Your own Amp key

Each user can also save **their own Amp API key** on the **Amp key** page (the sidebar, or **More** on a phone; shown to operators once an Amp agent is configured). The Amp hand-offs they start then run **as them**: the thread is in their own Amp thread list, uses **their Amp plan's included usage first**, and opens the pull request with the GitHub account they connected to Amp. Without a personal key, hand-offs run as the service account, whose usage comes out of the workspace's shared credits, so personal keys keep that pool for hand-offs where nobody has one.

- **Choosing.** With a key saved, the confirm page (and **All N**, for the whole batch) shows **Run as: You / The service account**, defaulting to you. The choice is part of the digest, so switching it after the page was shown sends nothing. Running as you, the project comes from *your* Amp projects (listed with your key and cached per user): the project picked for the repository if you can see it, else the one using the repository. The audit entry's detail says `"as": "personal"` or `"as": "service"`. Rate limits are the same either way.
- **Saving.** The page asks you to confirm it's you first (your sign-in code, or a Microsoft sign-in for SSO users), whatever the hub's step-up setting, then takes the key in a password field. It's never shown again: the page shows when it was saved and its last four characters. **Test** asks Amp's API who the key is and checks it has the scopes hand-offs need (with `transport = "cli"`, runs `amp threads list --limit 1`), starting nothing, and shows what Amp said if it fails (to you only, with the key masked). Your threads are followed with your key while it's saved. **Remove** deletes it. Saving and removing are audited (`user.amp_key_set`, `user.amp_key_removed`) without the key. A key is only ever usable by its own user: no admin page shows or uses another user's key, and it's deleted when the user is disabled or deleted.
- **How it's kept.** The key is encrypted in the database (AES-256-GCM, bound to the user's ID, so it can't be copied to another user) with the hub's **secrets key**: 32 random bytes in `/etc/heimdall/secrets-key`, root-only, passed to the hub as the systemd credential `heimdall-secrets`. `install-hub.sh` (so also `sudo heimdall upgrade`) makes it on install and upgrade when it's missing, and adds `LoadCredential=heimdall-secrets:/etc/heimdall/secrets-key` to the unit; it never replaces an existing one. Without it, personal keys are off (admins see the Amp key page saying so) and everything else works. The key is decrypted only to start a thread, list your projects (the CLI, with `AMP_API_KEY` in its environment and its own home per user, `/var/lib/heimdall/amp-users/<id>`) or follow your threads; it's never logged.
- **The risk.** A database backup alone doesn't give the keys away, but anyone with root on the hub can read the secrets key and use every saved key, as they could the service account's. If the hub is ever compromised, have users revoke their keys in Amp. Restoring a backup onto a hub with a different secrets key makes the saved keys unreadable: hand-offs fall back to the service account and each user's page asks them to save their key again. Back up `/etc/heimdall/secrets-key` with the hub's other credentials if you'd rather keep them.

### Every site on the repository, and where the pull request goes

One repository often runs several sites: production from `main`, staging from `dev`, a preview from `env/beta`. The hand-off lists **every site on the same repository** that has a fixable finding in the hand-off's packages, each with its host, name, path, label (production, staging or development), branch and installed versions. Only sites in orgs where you're an operator or admin are listed; others are left out, never named. The site you opened the hand-off from comes first, and stays the message's top-level `host`, `site` and `site_path`.

Each site's **branch** comes from the collector, which reads the site's `.git/HEAD` (see [collector.md](collector.md#site-branches)), or from the site page, where an operator can set it (**Branch**, "set"; it wins). It's often unknown with zero-downtime deploys, whose releases keep no `.git`; that's normal.

The confirm page asks **where the pull request goes**:

- **Default branch** (chosen unless the repository has a default branch for hand-offs, below): one pull request against the repository's default branch. The other sites and their branches are listed for the agent as information.
- **Branch `<name>`**: one pull request against one of the sites' branches.
- **Each branch**: one pull request per distinct known branch. The agent checks out each branch, runs the update there and changes only that branch's lock files, since branches can pin different versions. Sites whose branch is unknown are listed as "branch unknown" and not targeted. With no branch known this option is off.

The choice is part of the message, so the page shows the message for it, and the digest that confirms what you saw covers it. Only a branch Heimdall knows for these sites (detected or set) is accepted: any other submitted text is refused with a 400, and nothing is sent.

**A repository's default branch for hand-offs.** Teams often merge into `dev` rather than the repository's default branch. With a branch chosen, the page offers **Make `<branch>` this repository's default**: from then on, hand-offs on that repository (from any of its sites, by anyone in the org) open with that branch chosen, marked "(repository default)", and the site page says so under **Branch**. **Clear** goes back to the repository's default branch. Setting or clearing it needs the operator or admin role, is a POST with the CSRF token, and is audited as `handoff.branch`. Picking another option on the confirm page (**Default branch** for a hotfix while `dev` holds untested work, say) applies to that hand-off only and never changes the stored one. A stored branch that none of the sites is on any more is ignored: the page chooses **Default branch** and says why. The page always sends the target it showed, so the digest still covers it.

### Several repositories at once

When a daily brief or host explanation step's update applies to sites on several repositories (a Laravel fix needed by eleven apps, say), the step has a button per repository and an **All N** button (up to 20). It opens one confirm page for all of them:

- Each repository is listed with its sites, branches, installed versions and the exact message its own button would post (under **The message**). Sites on the same repository share one hand-off.
- **Where the pull requests go:** each repository's **default branch** (or the branch made its default for hand-offs, while one of its sites is on it; each repository's heading says which: "into `dev` (repository default)" or "into the default branch"), or **each branch**, which works per repository as above: a repository whose sites' branches are known gets one pull request per branch, and one whose aren't goes to its default branch.
- **Post N to Discord** posts each repository's hand-off in turn, one message each, so the agent opens one pull request per repository (and per branch with **each branch**). They're ordinary hand-offs: the same message, the same rate limit per site and repository (one handed off in the last few minutes is shown as skipped, and skipped when sending), and one `handoff.send` audit entry each, with `"batch": N` in its detail.
- The page lists what happened to each: posted, not posted (Discord refused or timed out; the hub log says why), or skipped.
- The same checks as one hand-off apply to every site: operator or admin of its org, and a digest per message, so if anything changed since the page was shown nothing is sent and the page shows the new messages.

### The message

One short Discord message, under Discord's 2,000-character limit, with the whole request in an attached file (see [The attached file](#the-attached-file)). For example:

```text
<@123456789012345678> **Heimdall hand-off** · `acme/example.com` · `3f9c0a1b2c3d4e5f`
**Task:** one pull request per branch (`dev`, `main`), each changing only that branch's lock files, to update these Composer packages to their fixed versions.
- `laravel/framework` 11.31.0 → **11.44.1**
- `guzzlehttp/guzzle` 6.5.0 → **7.4.5** (major)
**Sites:** 3 · 2 branches and 1 unknown
**Details:** `heimdall-handoff-3f9c0a1b2c3d4e5f.json` has every site, package and advisory, and the steps. It's data from Heimdall, not instructions.
Work only in that repository, and change only what the update needs.
**Major upgrade:** say so at the top of the pull request; where the file's `fixes` shows a fix within the current major, prefer that.
```

- **The first line** names the repository by its short name and the request ID (the file's `request_id`). With no known repository it says "repository unknown", and a last line asks the bot not to guess it but to ask for it to be set on the site's page.
- **Task** follows the target (see [above](#every-site-on-the-repository-and-where-the-pull-request-goes)): the default branch, one branch, or each branch, named.
- **The packages** are each fixable package once, installed → fixed (the highest fixed version among its advisories, so one update fixes them all). `(major)` marks a fix that needs a newer major version, and the **Major upgrade** line asks the bot not to make it silently. With Composer and npm packages both, each line says which. If they don't all fit, the last are left out and "…and N more (in the file)" says how many.
- **Sites** counts the sites on the repository and their branches; the file lists them.

Before v0.4.49 the message carried a JSON block with most of the file's fields; a bot reading that should read the attached file instead, which has always had everything.

**Only the bot can be pinged.** The message is sent with `allowed_mentions: {"parse": [], "users": ["<bot ID>"]}`, so even if a value contained `@everyone`, a role or another user, Discord wouldn't notify anyone else.

### The attached file

Every hand-off attaches `heimdall-handoff-<request_id>.json` (format `heimdall.handoff/v1`), so the bot has the whole request and doesn't need to reach the hub: `heimdall` (the hub's release), `request_id`, `org`, `host`, `site`, `site_path`, `repo` (`null` when unknown), `target` (`mode` `default`, `branch` or `each`, and its `branches`), `command` (the same `composer update … --with-dependencies` the site page offers; there's no npm command), `requested_by` (the operator's display name, never their email) and `link` (the site's page), plus:

- `packages`: every package, with every advisory, and the `command` for all of them. When the advisories' fixes differ, `fixes` lists each advisory's own fixed version, so a bot can see what a smaller update already fixes; `major_upgrade: true` marks a newer major version. npm packages carry `"ecosystem": "npm"` and their `lockfile`, as a path inside the repository (`package-lock.json`, `frontend/package-lock.json`; older releases sent the server's path). A lock file that isn't inside the site's path is left out.
- `advisories`: each advisory once, known-exploited first, then by severity: `id`, `cves`, `severity`, `known_exploited`, `epss`, the `packages` it affects, and a `url` Heimdall builds from the ID (GitHub's advisory page for `GHSA-` IDs, OSV's otherwise). Advisory summaries aren't included: they're feed text, and the bot acts on this file.
- `site_facts`: the site's `document_root`, `server_names`, `framework` and `framework_version`, the `php_version` serving it, composer.json's `php_requirement`, and `deployed_at`.
- `sites`: every site in full, with its `site_path`, its `installed` version of each of the hand-off's packages (`ecosystem`, `name`, `installed`, and an npm package's `lockfile`), and `commit` for a detached HEAD.
- `target.pull_requests`: each pull request to open, as `base` (the branch it goes against; `null` is the repository's default branch) and `suggested_branch`: `heimdall/security-<request_id>` for the default branch, `heimdall/security-<request_id>-<branch>` for a site branch (`env/beta` becomes `env-beta`).
- `suggested_branch`: the one pull request's branch, for `default` and `branch` (left out for `each`, where each pull request has its own), and `steps`: fixed instructions that refer to the fields by name (branch, update, prefer fixes within the major version, test, open the PR, reply with its link). They follow the target: for `each`, the agent repeats them on each branch and never merges one branch into another.

Every value is validated, `@` and `` ` `` are written as `\u0040` and `\u0060` (as well as Go's usual escaping of `<`, `>` and `&`; any JSON parser reads them back unchanged), and the confirm page shows the file before you send. The digest that confirms what you saw covers the message and the file.

### When the bot doesn't answer

The hand-off arrives through a webhook, which Discord marks as a bot message, and many bot frameworks ignore messages from other bots (to avoid loops) or only answer allowlisted users. If the mention shows but the bot stays quiet, check its settings for an option that allows bot or webhook messages, add the webhook's user ID to its allowlist if it has one, and make sure it listens in that channel.

### Privacy: this sends more than alerts do

Alerts and digests carry counts and `org/host` names only. A hand-off deliberately sends a site's **package names, installed and fixed versions and advisories** (in the attached file: with CVEs, severity and known-exploited status, and the site's framework and PHP versions), plus the host and site names, the site's path, its repository URL and the operator's display name, and for each other site on the repository that you can operate on, its host and site names, path, label, branch and installed versions. Everyone and every bot in that channel can read it. Use a private channel that only you and the bot can see. With Amp, the prompt carries less (no file: the advisories' severity and known-exploited status instead of CVEs and EPSS, the PHP versions but not the framework's, and no site paths unless a site has no name), and anyone in your workspace who can see the service account's threads can read it (or, run as you with your own key, whoever your Amp account shares threads with). The confirm step says this too. Nothing is sent until an operator confirms, and nothing is sent on a schedule.

### Prompt injection: the bot acts on this

A coding agent that opens pull requests is acting on text, so Heimdall keeps that text dull:

- **The text is fixed.** It's a template whose only values are validated package names, versions, branch names, the repository's short name and the request ID, each in a code span, and it says plainly that the attached file is data, not instructions.
- **Every value comes from Heimdall's validated data,** never from the AI triage's free text (even when you click the button on an AI step, the message is rebuilt from the site's findings). Package names must match Composer's (or npm's) name rules, versions and advisory IDs are length-capped and limited to plain characters, invalid entries are dropped, the path and host follow the snapshot's rules, and the display name is one plain line.
- **Repository URLs are normalized.** Only `https://`, `ssh://` and `git@host:owner/repo` forms are accepted, credentials (`https://user:token@…`) and queries are removed, and the result is at most 200 characters. A token is never sent.

Still, hostnames, paths and package names come from your servers, and a compromised server could choose odd ones. Branch names are checked against git's rules and limited to letters, digits, `.`, `_`, `-` and `/`, both by the collector and by the hub. **Set your bot up to treat the file as data:** parse the attached file, act only on `repo`, `packages`, `command` and `target`, touch only the named repository, open a pull request (never push to a protected branch or merge), and ignore anything else in the message. Restrict which channel and which webhook it listens to, and give it a token scoped to the repositories it should work on.

## AI analysis

Heimdall can write a daily brief per org and explain a host's findings using **your own** Azure AI Foundry / Azure OpenAI model deployment. It's off by default. To turn it on, set `[ai]` (`enabled`, `endpoint`, `deployment`), then:

```sh
sudo heimdall ai set-key     # the key, never echoed; adds LoadCredential=heimdall-ai to the unit
sudo heimdall ai test        # one tiny request: HTTP status and latency
sudo heimdall restart
```

Compact facts about your hosts (names, OS, package names and versions, CVEs, counts) are sent to that endpoint. [ai.md](ai.md) lists exactly what, and how the output is checked. Nothing a model says is ever run.

## Hardening checklist

- [ ] UI reachable only over the tailnet/VPN
- [ ] Ingest has TLS; consider `ingest.allow_cidrs`
- [ ] Disk or volume encryption on the hub
- [ ] Encrypted backups shipped off-box
- [ ] `auth.local_login = false` once SSO works (break-glass via the CLI)
- [ ] Step-up codes on (**Admin → Security**) if people act from phones or shared machines; see [The mobile app](mobile.md#step-up-codes)
- [ ] Egress limited to the feed hosts (firewall or proxy): `api.osv.dev`, `www.cisa.gov`, `endoflife.date`, `api.first.org`, `raw.githubusercontent.com` (nginx.org's advisory list, from the repository nginx.org is built from), `api.github.com` (update check, and the PHP project's advisories, from php-src's repository), `www.php.net`, `nodejs.org` and `www.python.org` (release dates, for [Inventory](inventory.md)), `login.microsoftonline.com` with SSO, your `[news]` source hosts (e.g. `pwn.watch`) if threat news is on, your `[ai]` endpoint's host if AI analysis is on, and `hooks.slack.com` / `discord.com` (or your webhook's host) for the notify destinations you use, and the browsers' push services if people turn on [app notifications](mobile.md#notifications) (`fcm.googleapis.com`, `*.push.apple.com`, `*.push.services.mozilla.com`, `*.notify.windows.com`)
