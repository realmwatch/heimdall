# Activity

**Activity** (`/activity`, under Fleet) lists what happened on the hosts you can see over the last 30 days, newest first. You can also follow it in a feed reader as an [Atom feed](#the-atom-feed), or have it sent to your chat or email as a [notification](#the-activity-notification).

## What's recorded

| Kind | When | What it says |
|---|---|---|
| **updates** | A host's packages differ from its previous report | How many were upgraded, added, removed or downgraded, and how many upgrades installed a pending security update. Each package's old and new version is listed, the kernel, OpenSSL, OpenSSH, PHP, nginx, Apache, Node.js, Python, Redis, MySQL, MariaDB, PostgreSQL, Docker and sudo first (at most 200 per event; the counts are always complete) |
| **reboot** | A host booted since its previous report | When it booted, how long it had been up, the new kernel if it changed, and whether a pending reboot is no longer required |
| **collector** | The collector's version changed | The old and new version |
| **change** | A proposal in your change-management tool reached a final state: applied, applied but not matching, applied but not verified, failed or rolled back ([integrations](integrations.md)) | The action, its hosts, the tool's detail and a link to the proposal |
| **offline** | A host stopped reporting for longer than `[hosts] alert_after` (default 3h) | When it last reported |
| **back** | It reports again | When it had gone quiet |

Each report is compared with the host's previous one as it arrives, so activity starts with each host's next report after the hub is upgraded. Nothing is filled in for the past. A reboot is spotted from the boot time each report implies (its time minus its uptime), so a reboot is caught even when a host was off for days. Offline and back need `[hosts] alert_after` set, which it is by default. Events are kept for 90 days.

Filter by org, host (a change matches every host it covers) or kind. The page shows at most 300 events.

## The Atom feed

```
https://hub.example.com/feeds/activity.atom?token=hmd_activity_…
```

The feed holds the newest 100 events from the last 30 days, with the same filters as the page:

| Parameter | Example | Default |
|---|---|---|
| `org` | `org=acme` | every org you can see |
| `host` | `host=web-01` | every host |
| `kind` | `kind=updates,reboot,change` (comma-separated) | every kind |

Each entry links to the host's page (for updates, its Changes page) and has the details as HTML. The feed sends an `ETag`, so a reader that sends it back gets `304 Not Modified` until something new happens.

### Feed tokens

Feed readers can't sign in, so the feed takes a personal **feed token** in its URL. To make one, go to **Activity**, set the filters you want, then use **Subscribe in a feed reader**. Heimdall shows the full feed address with the token once; copy it into your reader. It keeps only a hash of the token.

- A feed token reads only `/feeds/activity.atom`. It doesn't work for `/mcp`, the threat list, or anything else, and other tokens don't work for the feed.
- It shows what its user can see when the feed is read: a role removed in an org takes that org out of the feed.
- Revoke it on the Activity page. An admin can revoke anyone's on **Users**. A disabled or deleted user's tokens stop working.
- Each user can have 10. The page shows when each was last used.
- `sudo heimdall user mcp-token create --purpose activity <email>` makes one from the command line.
- Readers that can send headers can use `Authorization: Bearer <token>` instead of `?token=`.
- A missing or wrong token gets `401` with no detail. After 30 bad tokens in 10 minutes, an address gets `429` for a while.

### Privacy

**Anyone with the feed address can read the feed**: host names, packages and their versions, and what your change-management tool did. The address is the secret, so:

- prefer a feed reader that runs on your computer or your own network. A cloud reader keeps the address, token included, on its servers and fetches it from there;
- give each reader its own token, so you can revoke one without the others;
- don't paste the address anywhere shared.

Heimdall never logs the query string, so the token isn't in its logs. A reverse proxy in front of the hub may log full URLs; turn that off for `/feeds/`, or use the `Authorization` header.

### Behind a proxy or access gateway

A feed reader has to reach the hub's UI address. If the hub sits behind an access gateway that asks people to sign in (a zero-trust proxy, an identity-aware proxy, SSO at the load balancer), the reader can't get past it. Add a rule that lets **only the path `/feeds/`** through without the gateway's own sign-in. The feed token still protects it, and every other path keeps the gateway. If the hub is on a private network or tailnet, the reader has to be on it too.

## The activity notification

The same events can go to the destinations that get Heimdall's alerts (email, Slack, Discord, webhooks; see [deployment](deployment.md#notifications)). It's off by default. List the kinds you want in `/etc/heimdall/heimdall.toml`, then `sudo heimdall restart`:

```toml
[notify]
alert_activity = ["updates", "reboot", "change"]
```

Any of `updates`, `reboot`, `collector`, `change`, `offline` and `back`. Offline and back already have their own immediate alert, so you may not want them twice.

Events are batched: a message goes out once no new event has come for 5 minutes, or 30 minutes after the first unsent one, whichever is sooner. A fleet-wide upgrade is one message, with a line per host:

```
Heimdall: activity on 3 hosts

Up to 2026-12-18 22:40 UTC:

  acme/web-01: 14 packages upgraded (2 security); rebooted after 43 days up, new kernel
  acme/web-02: 12 packages upgraded (2 security)
  acme/web-01,web-02: apt.repo_key applied
```

Like Heimdall's other alerts, it names hosts and gives counts, never package names or versions; those are on the Activity page and in the feed. What happened before the hub started isn't sent. If no destination takes a message, it's retried 3 times and then dropped; the page and the feed still have it.

## In MCP

The [`activity` tool](mcp.md) returns the same events, with `org`, `host`, `kind`, `since` (default 7 days) and `limit` (default 50, at most 200).
