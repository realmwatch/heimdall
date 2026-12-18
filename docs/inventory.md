# Inventory

**Inventory** (`/inventory`, under Fleet) lists every host you can see with its OS, running kernel, runtimes and collector, one row each: PHP (every installed version), Node.js, Python, nginx and Apache. A runtime column shows only when some host has it. It's built from what hosts already report, so no collector upgrade is needed.

## How new is each version

Hover over a version, or tap it on a phone, to see:

- when that exact version came out;
- the newest release in its branch and when it came out ("2 releases behind: latest 8.3 is 8.3.14, Nov 21, 2024"), or that it is the newest;
- when its branch's support ends, if known.

The OS shows when the release came out and its newest point release. Point releases only refresh the install images; packages update on their own, so the OS is never marked behind.

A small marker flags what to look at:

| Marker | Means |
|---|---|
| **new** | The newest release in its branch, out less than 14 days ago |
| **behind** | A newer release in its branch is out |

A runtime the distro builds itself (Debian's or Ubuntu's PHP, Apache, nginx or Python) gets neither marker. The distro backports security fixes without changing the upstream version, so `8.1.2-1ubuntu2.20` can be fully patched while upstream is at 8.1.33; its pending updates are what say whether it's patched. Third-party builds are judged by their version: Ondřej Surý's PHP, NodeSource's and nginx.org's packages, anything from a repository other than the distro's, and Node.js installed outside the package manager (`/opt/node`, nvm).

The host page shows the same tooltip on its OS and on each version in its Runtimes card.

## Filtering and sorting

- **Show only:** hosts with a new release, or with something behind.
- **Branch chips:** one per OS and per runtime branch, with how many hosts have it. `?php=8.3` keeps hosts with PHP 8.3 installed; `?os=` takes an OS name as shown.
- **Sort:** click a column heading. A runtime column sorts by each host's newest installed version, oldest first, so what's furthest behind comes to the top; hosts without it go last.
- **Org:** like the host list, on multi-org hubs.

## Where the dates come from

The hub's `releases` feed (`[feeds] releases`, on by default) fetches each project's own release list, for the runtimes your hosts run, on the feed schedule:

| Runtime | Source | Dates |
|---|---|---|
| PHP | `www.php.net` releases API (majors 5, 7 and 8) | every release |
| Node.js | `nodejs.org/dist/index.json` | every release |
| Python | `www.python.org` downloads API | every release (not pre-releases) |
| OS, nginx, Apache | endoflife.date (already synced for end-of-life dates) | each branch's first and latest release |

Where only endoflife.date's latest release is known, a version that isn't it is marked behind without a count, and its own release date shows only when it is the latest. endoflife.date can lag a project's own list by a few days; the newer of the two wins. With no data (a hub that can't reach these hosts, or before the first sync), the tooltip leaves the dates out. `heimdall feeds status` shows the `releases` feed's last sync, and `heimdall feeds sync` runs it now.

Each list is a few hundred kilobytes, and nothing about your hosts is sent: the hub downloads the whole list.

## API

The MCP `host` tool carries the same data: `host.os_release_dates`, and `release` on each runtime (`branch`, `released`, `latest`, `latest_date`, `behind` (`-1` when a newer release is out but can't be counted), `newest`, `new`, `distro_build`).
