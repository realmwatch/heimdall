#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# heimdall-collect: report this host's OS and package inventory to Heimdall.
#
#   heimdall-collect --print     write a snapshot (JSON) to stdout
#   heimdall-collect --push      send a snapshot to the hub
#
# Read-only and unprivileged: it refuses to run as root (except `upgrade`
# and `set-hub`, which change only the collector itself), never changes the
# system (it only deletes tripwire reports the hub has stored), makes one
# HTTPS request in --push mode (two when tripwire reports are waiting), and
# ignores everything in the hub's response except the status code.
#
# Environment (push mode):
#   HEIMDALL_URL         hub base URL, e.g. https://heimdall.example.com:8443
#   HEIMDALL_TOKEN_FILE  ingest token file (default /etc/heimdall/token)
#   HEIMDALL_CA_FILE     optional CA bundle to pin the hub's certificate
#
# Environment (both modes):
#   HEIMDALL_SITES           extra app roots to inventory, space-separated
#   HEIMDALL_DISCOVER_SITES  set to 0 to skip reading nginx/Apache vhosts
#
# Format: heimdall.snapshot/v4 (docs/snapshot-format.md). POSIX sh; tested
# with dash, busybox ash and bash.

set -eu
umask 077
export LC_ALL=C
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

VERSION=0.5.61
FORMAT=heimdall.snapshot/v4

die() { printf 'heimdall-collect: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

UNAVAILABLE=
unavailable() { UNAVAILABLE="$UNAVAILABLE $1"; }

# Make a value safe inside a JSON string. Control characters, backslashes
# and quotes are dropped rather than escaped: the hub rejects them in every
# field anyway, and dropping keeps this portable across awk/sed variants.
clean() { printf '%s' "$1" | tr -d '\000-\037\177\\"'; }

# Same for tab-separated streams: keep tabs and newlines as delimiters.
clean_tsv() { tr -d '\000-\010\013-\037\177\\"'; }

# Emit TSV rows (fields in the given order) as a JSON array of objects.
# Usage: ... | tsv_to_json name version arch
tsv_to_json() {
	clean_tsv | awk -v keys="$*" '
		BEGIN { FS = "\t"; n = split(keys, k, " "); rows = 0 }
		NF == 0 { next }
		{
			printf "%s\n    {", (rows++ ? "," : "")
			for (i = 1; i <= n; i++) {
				v = $i
				if (k[i] == "security") {
					printf "%s\"%s\": %s", (i > 1 ? ", " : ""), k[i], (v == "" ? "null" : v)
				} else {
					printf "%s\"%s\": \"%s\"", (i > 1 ? ", " : ""), k[i], v
				}
			}
			printf "}"
		}
		END { if (rows) printf "\n  " }'
}

# ── OS ──────────────────────────────────────────────────────────────────────

OS_RELEASE=${HEIMDALL_OS_RELEASE:-/etc/os-release} # another file (tests)
[ -r "$OS_RELEASE" ] || OS_RELEASE=/usr/lib/os-release

# Parse, never source: os-release is data, not code.
os_value() {
	[ -r "$OS_RELEASE" ] || return 0
	sed -n "s/^$1=//p" "$OS_RELEASE" | head -n 1 | tr -d "\"'"
}

# ── Packages ────────────────────────────────────────────────────────────────

detect_package_manager() {
	if [ -r /lib/apk/db/installed ]; then
		echo apk
	elif have dpkg-query; then
		echo dpkg
	elif have rpm; then
		echo rpm
	elif have pacman; then
		echo pacman
	else
		echo none
	fi
}

# Output: name, version, arch, source_name, source_version (TSV)

# Arch Linux: inventory and pending updates from the local sync database
# (OSV has no Arch ecosystem, so findings aren't computed for it).
packages_pacman() {
	pacman -Q 2>/dev/null | awk 'BEGIN { OFS = "\t" } NF == 2 { print $1, $2, "", "", "" }'
}

updates_pacman() {
	out=$(pacman -Qu 2>/dev/null) || [ -z "$out" ] || return 1
	printf '%s\n' "$out" | awk 'BEGIN { OFS = "\t" } $3 == "->" { print $1, "", $4, "" }'
}

reboot_pacman() { return 1; }

# ── Containers (v3, opt-in) ─────────────────────────────────────────────────
# Reading the Docker socket is root-equivalent, so it's off unless
# HEIMDALL_DOCKER=1 (and the collector user can reach the socket).
containers_json() {
	[ "${HEIMDALL_DOCKER:-0}" = 1 ] && have docker || return 1
	out=$(docker ps -a --no-trunc --format '{{.Names}}\t{{.Image}}\t{{.State}}' 2>/dev/null) || return 1
	printf '%s\n' "$out" | clean_tsv | awk -F '\t' '
		NF >= 2 && $1 ~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ {
			img = $2; tag = ""; digest = ""
			if (index(img, "@sha256:")) { digest = substr(img, index(img, "@") + 1); img = substr(img, 1, index(img, "@") - 1) }
			n = split(img, parts, "/"); last = parts[n]
			if (index(last, ":")) { tag = substr(last, index(last, ":") + 1); img = substr(img, 1, length(img) - length(tag) - 1) }
			if (img !~ /^[a-z0-9][a-z0-9._\/:-]*$/) next
			if (tag !~ /^([A-Za-z0-9_][A-Za-z0-9_.-]*)?$/) tag = ""
			if (digest !~ /^(sha256:[0-9a-f]{64})?$/) digest = ""
			state = tolower($3); if (state !~ /^[a-z]*$/) state = ""
			printf "%s\n    {\"name\": \"%s\", \"image\": \"%s\", \"tag\": \"%s\", \"digest\": \"%s\", \"state\": \"%s\"}", (n2++ ? "," : ""), $1, img, tag, digest, state
		}
		END { if (n2) printf "\n  " }'
}

# ── Application lockfiles (v3, allowlisted) ─────────────────────────────────
# HEIMDALL_LOCKFILES lists absolute paths: package-lock.json (npm, lockfile
# v1-v3) and requirements.txt (PyPI, pinned name==version lines).

# "name<TAB>version<TAB>dev" for every installed package in a
# package-lock.json, lockfileVersion 1, 2 or 3. npm writes it with
# two-space indents, and nesting is read from them: v2/v3 key packages by
# node_modules path under "packages" (an alias's real name is its "name"),
# v1 nests them under "dependencies". v2 carries both; "packages" wins.
# dev is true only when every copy of that name and version is marked
# "dev": true ("devOptional" ones can be installed without dev deps, so
# they count as runtime). Quotes are structure here, so only control
# characters are dropped; every name and version is then checked against a
# strict pattern before it's printed, and at most 5000 are.
npm_lock_packages() {
	tr -d '\000-\010\013-\037\177' <"$1" | awk '
		function value(s) { sub(/^ *"[^"]*": *"?/, "", s); sub(/"?,? *$/, "", s); return s }
		function flush(i,   k) {
			if (nm[i] != "" && vr[i] != "") {
				if (real[i] != "") nm[i] = real[i]
				if (nm[i] ~ /^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/ && length(nm[i]) <= 214 &&
					vr[i] ~ /^[A-Za-z0-9][A-Za-z0-9._+!-]*$/ && length(vr[i]) <= 100) {
					k = sect[i] "\t" nm[i] "\t" vr[i]
					if (!(k in dev)) { order[++n] = k; dev[k] = 1 }
					if (!dv[i]) dev[k] = 0
				}
			}
			nm[i] = ""; vr[i] = ""; real[i] = ""; dv[i] = 0
		}
		{
			match($0, /^ */); ind = RLENGTH
			for (i = deepest; i >= ind; i -= 2) flush(i)
		}
		/^ *"[^"]*": *\{ *$/ {
			key = $0; sub(/^ *"/, "", key); sub(/".*$/, "", key)
			at[ind] = key
			if (ind == 4 && at[2] == "packages" && key ~ /(^|\/)node_modules\//) {
				c = split(key, part, "node_modules/"); nm[ind] = part[c]; sect[ind] = "p"
			} else if (ind >= 4 && ind % 4 == 0 && at[2] == "dependencies" && at[ind - 2] == "dependencies") {
				nm[ind] = key; sect[ind] = "d"
			}
			if (nm[ind] != "" && ind > deepest) deepest = ind
			next
		}
		nm[ind - 2] != "" && /^ *"version": *"[^"]*",? *$/ { vr[ind - 2] = value($0) }
		nm[ind - 2] != "" && /^ *"name": *"[^"]*",? *$/ { real[ind - 2] = value($0) }
		nm[ind - 2] != "" && /^ *"dev": *true/ { dv[ind - 2] = 1 }
		END {
			for (i = deepest; i >= 0; i -= 2) flush(i)
			want = "d"
			for (j = 1; j <= n; j++) if (substr(order[j], 1, 1) == "p") want = "p"
			for (j = 1; j <= n && out < 5000; j++) {
				split(order[j], f, "\t")
				if (f[1] == want) { print f[2] "\t" f[3] "\t" (dev[order[j]] ? "true" : "false"); out++ }
			}
		}'
}

lockfile_packages() {
	case $1 in
	*/package-lock.json) npm_lock_packages "$1" | cut -f 1,2 ;;
	*/requirements*.txt)
		clean_tsv <"$1" | awk '
			{ sub(/#.*/, ""); gsub(/[ \t]/, "") }
			/^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9._+!-]*$/ { split($0, p, "=="); print p[1] "\t" p[2] }' ;;
	esac
}

lockfiles_json() {
	first=1
	for f in ${HEIMDALL_LOCKFILES:-}; do
		case $f in /*) ;; *) continue ;; esac
		case $f in */../* | */./*) continue ;; esac
		case $f in */package-lock.json) eco=npm ;; */requirements*.txt) eco=PyPI ;; *) continue ;; esac
		[ -r "$f" ] || continue
		pkgs=$(lockfile_packages "$f" | awk -F '\t' '!seen[$0]++ && NF == 2 && n++ < 5000 {
			printf "%s{\"name\": \"%s\", \"version\": \"%s\"}", (n > 1 ? ", " : ""), $1, $2 }')
		[ "$first" = 1 ] || printf ','
		first=0
		printf '\n    {"path": "%s", "ecosystem": "%s", "packages": [%s]}' "$(clean "$f")" "$eco" "$pkgs"
	done
	[ "$first" = 1 ] || printf '\n  '
}
packages_dpkg() {
	dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' 2>/dev/null |
		awk -F '\t' 'BEGIN { OFS = "\t" } substr($1, 2, 1) == "i" { print $2, $3, $4, $5, $6 }'
}

packages_rpm() {
	rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' 2>/dev/null |
		awk -F '\t' 'BEGIN { OFS = "\t" }
			$1 == "gpg-pubkey" { next }
			{
				ver = $3 "-" $4
				if ($2 != "(none)" && $2 != "0") ver = $2 ":" ver
				arch = ($5 == "(none)") ? "" : $5
				# foo-1.2-3.el9.src.rpm -> source name foo, version 1.2-3.el9
				src = $6; sname = ""; sver = ""
				if (src != "(none)" && sub(/\.src\.rpm$/, "", src)) {
					n = split(src, p, "-")
					if (n >= 3) {
						sver = p[n - 1] "-" p[n]
						sname = p[1]
						for (i = 2; i <= n - 2; i++) sname = sname "-" p[i]
					}
				}
				print $1, ver, arch, sname, sver
			}'
}

# Read apk's database directly: P=name, V=version, A=arch, o=origin.
packages_apk() {
	awk 'BEGIN { OFS = "\t" }
		/^P:/ { name = substr($0, 3) }
		/^V:/ { ver = substr($0, 3) }
		/^A:/ { arch = substr($0, 3) }
		/^o:/ { origin = substr($0, 3) }
		/^$/ { if (name != "") print name, ver, arch, origin, ""; name = ver = arch = origin = "" }
		END { if (name != "") print name, ver, arch, origin, "" }' /lib/apk/db/installed
}

# ── Pending updates ─────────────────────────────────────────────────────────
# Uses the package manager's existing metadata cache (kept fresh by
# apt-daily, dnf-makecache or a cron job); it never refreshes it.
# Output: name, arch, version, security (true/false/empty) as TSV.

updates_dpkg() {
	have apt-get || return 1
	out=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null) || return 1
	printf '%s\n' "$out" | awk 'BEGIN { OFS = "\t" }
		/^Inst / {
			# Inst NAME [OLD] (NEW ORIGIN[, ORIGIN...] [ARCH])
			rest = substr($0, index($0, "(") + 1)
			split(rest, f, " ")
			arch = $NF; gsub(/\(|\)|\[|\]/, "", arch)
			sec = (rest ~ /-security/ || rest ~ /Debian-Security/) ? "true" : "false"
			print $2, arch, f[1], sec
		}'
}

updates_rpm() {
	have dnf || return 1
	rc=0
	list=$(dnf -q -C check-update 2>/dev/null) || rc=$?
	# check-update exits 100 when updates exist, 0 when none.
	[ "$rc" -eq 0 ] || [ "$rc" -eq 100 ] || return 1
	security=$(dnf -q -C updateinfo list --security 2>/dev/null | awk 'NF >= 3 { print $3 }') || security=
	printf '%s\n' "$list" | SECURITY=$security awk 'BEGIN {
			OFS = "\t"; n = split(ENVIRON["SECURITY"], s, "\n"); for (i = 1; i <= n; i++) sec[s[i]] = 1
		}
		/^Obsoleting/ { exit }
		# Long names wrap: "name.arch" alone, then "version repo".
		NF == 1 && held == "" { held = $1; next }
		{
			if (held != "") { $0 = held " " $0; held = "" }
			if (NF < 3) next
			dot = 0
			for (i = length($1); i > 0; i--) if (substr($1, i, 1) == ".") { dot = i; break }
			if (!dot) next
			name = substr($1, 1, dot - 1); arch = substr($1, dot + 1)
			print name, arch, $2, ((name "-" $2 "." arch) in sec) ? "true" : "false"
		}'
}

updates_apk() {
	have apk || return 1
	out=$(apk version -l '<' 2>/dev/null) || return 1
	# busybox-1.36.1-r29  < 1.36.1-r30   (Alpine can't tell security updates)
	printf '%s\n' "$out" | awk 'BEGIN { OFS = "\t" }
		$2 == "<" { name = $1; sub(/-[^-]+-r[0-9]+$/, "", name); print name, "", $3, "" }'
}

# ── Reboot required ─────────────────────────────────────────────────────────
# Prints true/false, or returns 1 if it can't tell.

reboot_dpkg() {
	if [ -e /var/run/reboot-required ]; then
		echo true
		return 0
	fi
	# Debian kernel packages embed the release: linux-image-6.1.0-26-amd64.
	newest=$(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-[0-9]*' 2>/dev/null |
		awk 'substr($1, 2, 1) == "i" && $2 !~ /-(unsigned|dbg)$/ { sub(/^linux-image-/, "", $2); print $2 }' |
		sort -V | tail -n 1) || true
	if [ -n "$newest" ]; then
		if [ "$newest" = "$(uname -r)" ]; then echo false; else echo true; fi
	elif [ -x /usr/share/update-notifier/notify-reboot-required ]; then
		echo false # Ubuntu's notifier would have created the flag file
	else
		return 1 # no kernel package and no notifier, e.g. a container
	fi
}

reboot_rpm() {
	if have needs-restarting; then
		if needs-restarting -r >/dev/null 2>&1; then echo false; else echo true; fi
		return 0
	fi
	# Fall back to comparing the running kernel with the newest installed one.
	newest=$(rpm -q --last kernel-core kernel 2>/dev/null | awk '/^kernel/ { print $1; exit }') || true
	[ -n "$newest" ] || return 1
	newest=${newest#kernel-core-}
	newest=${newest#kernel-}
	if [ "$newest" = "$(uname -r)" ]; then echo false; else echo true; fi
}

reboot_apk() {
	running=$(uname -r)
	for flavor in lts virt edge rpi; do
		ver=$(awk -v p="linux-$flavor" '/^P:/ { hit = (substr($0, 3) == p) } hit && /^V:/ { print substr($0, 3); exit }' /lib/apk/db/installed)
		[ -n "$ver" ] || continue
		# linux-lts 6.6.52-r0 runs as 6.6.52-0-lts
		expected="${ver%-r*}-${ver##*-r}-$flavor"
		if [ "$expected" = "$running" ]; then echo false; else echo true; fi
		return 0
	done
	return 1 # no kernel package, e.g. a container
}

# ── Sites (format v2) ───────────────────────────────────────────────────────
# Web apps the host serves: enabled nginx/Apache vhosts plus any roots in
# HEIMDALL_SITES. Reads only vhost files and each app's composer.json,
# composer.lock and package-lock.json. Never reads .env, never runs php,
# composer, npm or artisan.

NGINX_DIR=${HEIMDALL_NGINX_DIR:-/etc/nginx} # a test hook
NGINX_VHOSTS="$NGINX_DIR/sites-enabled/* $NGINX_DIR/conf.d/*.conf $NGINX_DIR/http.d/*.conf"
APACHE_VHOSTS='/etc/apache2/sites-enabled/* /etc/httpd/conf.d/*.conf'

# awk helpers shared by the parsers. They mirror the hub's validation, so a
# value the hub would reject is dropped here instead of failing the snapshot.
# shellcheck disable=SC2016 # awk program, not shell
AWK_SITE_LIB='
function validpath(p,   n, parts, i) {
	if (length(p) > 512 || p !~ /^\/[A-Za-z0-9._@+-]+(\/[A-Za-z0-9._@+-]+)*$/) return 0
	n = split(p, parts, "/")
	for (i = 2; i <= n; i++) if (parts[i] == "." || parts[i] == "..") return 0
	return 1
}
function validname(s,   n, l, i) {
	if (s == "_" || s == "localhost") return 1
	if (length(s) > 253) return 0
	if (substr(s, 1, 2) == "*.") s = substr(s, 3)
	n = split(s, l, ".")
	if (n < 1) return 0
	for (i = 1; i <= n; i++)
		if (length(l[i]) < 1 || length(l[i]) > 63 || l[i] !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) return 0
	return 1
}
# php8.3-fpm.sock -> 8.3; php-fpm83 / php83-fpm (Alpine) -> 8.3
function phpver(s,   v) {
	v = ""
	if (match(s, /php[0-9]\.[0-9]+/)) v = substr(s, RSTART + 3, RLENGTH - 3)
	else if (match(s, /php-?fpm-?[0-9][0-9]+/) || match(s, /php[0-9][0-9]+/)) {
		v = substr(s, RSTART, RLENGTH); gsub(/[^0-9]/, "", v)
		v = substr(v, 1, 1) "." substr(v, 2)
	}
	return (v ~ /^[0-9]\.[0-9][0-9]?$/) ? v : ""
}
function addname(v) {
	v = tolower(v); gsub(/"/, "", v); sub(/:[0-9]+$/, "", v); sub(/\.$/, "", v)
	if (validname(v)) names = names " " v
}
'

# Prints "nginx|docroot|php|names" per server block.
nginx_vhosts() {
	# shellcheck disable=SC2086 # word splitting is intended
	nginx_parse $NGINX_VHOSTS | cut -d '|' -f 2-
}

# nginx_parse FILE...: "file|nginx|docroot|php|names" per server block in
# the given vhost files (file is "-" when its path isn't a plain one).
nginx_parse() {
	for f in "$@"; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		case $f in *[!A-Za-z0-9._@+/-]*) echo ' __FILE__ - ' ;; *) echo " __FILE__ $f " ;; esac
		sed -e 's/#.*$//' -e 's/[{};]/ & /g' "$f"
		echo ' __EOF__ '
	done | awk "$AWK_SITE_LIB"'
		{ for (i = 1; i <= NF; i++) tok[++n] = $i }
		END {
			for (i = 1; i <= n; i++) {
				t = tok[i]
				if (t == "__FILE__") { file = tok[++i]; if (!validpath(file)) file = "-"; continue }
				if (t == "__EOF__") { if (insrv) emit(); depth = 0; insrv = 0; nst = 0; continue }
				if (t == "{") {
					if (!insrv && nst == 1 && st[1] == "server") {
						insrv = 1; sdepth = depth + 1; names = ""; root = ""; php = ""
					}
					depth++; nst = 0; continue
				}
				if (t == "}") {
					depth--; nst = 0
					if (insrv && depth < sdepth) { emit(); insrv = 0 }
					continue
				}
				if (t == ";") { if (insrv) stmt(); nst = 0; continue }
				st[++nst] = t
			}
		}
		function stmt(   k, v) {
			if (st[1] == "server_name") {
				for (k = 2; k <= nst; k++) if (st[k] !~ /^~/) addname(st[k])
			} else if (st[1] == "root" && (root == "" || depth == sdepth)) {
				# The server-level root wins over one inside a location block.
				v = st[2]; gsub(/["\047]/, "", v); sub(/\/+$/, "", v)
				if (validpath(v)) root = v
			} else if (st[1] == "fastcgi_pass" && php == "") {
				php = phpver(st[2])
			}
		}
		function emit() { if (root != "") printf "%s|nginx|%s|%s|%s\n", file, root, php, names }'
}

# Prints "apache|docroot|php|names" per VirtualHost.
apache_vhosts() {
	for f in $APACHE_VHOSTS; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		cat "$f"
		echo '__EOF__'
	done | awk "$AWK_SITE_LIB"'
		{ sub(/#.*/, ""); d = tolower($1) }
		d == "__eof__" { if (invh) emit(); invh = 0; next }
		d ~ /^<virtualhost/ { invh = 1; names = ""; root = ""; php = ""; next }
		d == "</virtualhost>" { if (invh) emit(); invh = 0; next }
		!invh { next }
		d == "servername" || d == "serveralias" { for (k = 2; k <= NF; k++) addname($k) }
		d == "documentroot" && root == "" {
			v = $2; gsub(/"/, "", v); sub(/\/+$/, "", v)
			if (validpath(v)) root = v
		}
		(d == "sethandler" || d == "proxypassmatch") && php == "" && /php/ { php = phpver($0) }
		function emit() { if (root != "") printf "apache|%s|%s|%s\n", root, php, names }'
}

# Every candidate as "web_server|document_root|php|names", validated.
site_candidates() {
	if [ "${HEIMDALL_DISCOVER_SITES:-1}" != 0 ]; then
		nginx_vhosts
		apache_vhosts
	fi
	set -f # HEIMDALL_SITES is a list of paths, not globs
	# shellcheck disable=SC2086 # word splitting is intended
	printf '%s\n' ${HEIMDALL_SITES:-} | awk "$AWK_SITE_LIB"'
		{ p = $0; sub(/\/+$/, "", p); if (validpath(p)) printf "|%s||\n", p }'
	set +f
}

# A Laravel docroot is <app>/public; the app root holds composer.json.
resolve_root() {
	case $1 in
	*/public)
		if [ -e "${1%/public}/composer.json" ]; then
			echo "${1%/public}"
			return
		fi
		;;
	esac
	echo "$1"
}

# "name<TAB>version" for every package in a pretty-printed composer.lock
# (packages and packages-dev). Authors' "name" fields don't look like
# vendor/package and are skipped.
composer_packages() {
	awk 'BEGIN { OFS = "\t" }
		/^[ \t]*"name"[ \t]*:/ {
			v = $0; sub(/^[^:]*:[ \t]*"/, "", v); sub(/".*$/, "", v)
			if (v ~ /^[a-z0-9]([_.-]?[a-z0-9]+)*\/[a-z0-9](([_.]|-|--)?[a-z0-9]+)*$/) pending = v
			next
		}
		/^[ \t]*"version"[ \t]*:/ && pending != "" {
			v = $0; sub(/^[^:]*:[ \t]*"/, "", v); sub(/".*$/, "", v)
			if (v ~ /^v[0-9]/) v = substr(v, 2)
			if (length(v) <= 100 && v ~ /^[A-Za-z0-9][A-Za-z0-9._+-]*$/ && !seen[pending]++ && n < 3000) {
				print pending, v; n++
			}
			pending = ""
		}' "$1"
}

# composer.json require.php, e.g. "^8.2".
composer_php_requirement() {
	awk '/"require"[ \t]*:[ \t]*\{[ \t]*\}/ { exit }
		/"require"[ \t]*:[ \t]*\{/ { inreq = 1; next }
		inreq && /^[ \t]*\}/ { exit }
		inreq && /^[ \t]*"php"[ \t]*:/ {
			v = $0; sub(/^[^:]*:[ \t]*"/, "", v); sub(/".*$/, "", v)
			if (length(v) <= 100 && v ~ /^[0-9A-Za-z .,|<>=^~*@-]*$/) print v
			exit
		}' "$1"
}

# A site's package-lock.json as the body of npm_packages (v4): read only
# when it's a readable regular file of at most 32 MiB.
site_npm_json() {
	f=$1/package-lock.json
	if [ ! -f "$f" ] || [ ! -r "$f" ]; then return 0; fi
	size=$(wc -c <"$f" 2>/dev/null) || return 0
	[ "$size" -le 33554432 ] || return 0
	npm_lock_packages "$f" | awk -F '\t' 'NF == 3 {
		printf "%s\n      {\"name\": \"%s\", \"version\": \"%s\", \"dev\": %s}", (n++ ? "," : ""), $1, $2, $3 }
		END { if (n) printf "\n    " }'
}

# One site as JSON. Composer data is only read when the app directory and
# its composer files are readable by this (unprivileged) user; npm data
# when package-lock.json is, too.
site_json() {
	root=$1 ws=$2 docroot=$3 php=$4 names=$5
	readable=false
	if [ -d "$root" ] && [ -x "$root" ]; then
		readable=true
		for f in "$root/composer.json" "$root/composer.lock"; do
			if [ -e "$f" ] && [ ! -r "$f" ]; then readable=false; fi
		done
	fi
	framework='' fwver='' phpreq='' deployed=null pkgs='' npm=''
	if [ "$readable" = true ]; then
		[ ! -f "$root/composer.json" ] || phpreq=$(composer_php_requirement "$root/composer.json")
		npm=$(site_npm_json "$root")
		if [ -f "$root/composer.lock" ]; then
			tsv=$(composer_packages "$root/composer.lock")
			pkgs=$(printf '%s\n' "$tsv" | tsv_to_json name version)
			fwver=$(printf '%s\n' "$tsv" | awk -F '\t' '$1 == "laravel/framework" { print $2; exit }')
			[ -z "$fwver" ] || framework=laravel
			if ts=$(stat -c %Y "$root/composer.lock" 2>/dev/null) &&
				d=$(date -u -d "@$ts" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null); then
				deployed="\"$d\""
			fi
		fi
	fi
	# shellcheck disable=SC2086 # word splitting is intended
	server_names=$(printf '%s\n' $names | awk 'NF { printf "%s\"%s\"", (n++ ? ", " : ""), $0 }')
	printf '{"root": "%s", "document_root": "%s", "server_names": [%s], "web_server": "%s", "php_fpm_version": "%s", "readable": %s, "framework": "%s", "framework_version": "%s", "php_requirement": "%s", "deployed_at": %s, "composer_packages": [%s], "npm_packages": [%s]}' \
		"$(clean "$root")" "$(clean "$docroot")" "$server_names" "$ws" "$php" "$readable" \
		"$framework" "$(clean "$fwver")" "$(clean "$phpreq")" "$deployed" "$pkgs" "$npm"
}

# Every site as "root|web_server|document_root|php|names", de-duplicated by
# app root (server names are merged; the first web server and PHP version
# found win). At most 200.
site_list() {
	site_candidates | while IFS='|' read -r ws docroot php names; do
		[ -n "$docroot" ] || continue
		printf '%s|%s|%s|%s|%s\n' "$(resolve_root "$docroot")" "$ws" "$docroot" "$php" "$names"
	done | awk -F '|' "$AWK_SITE_LIB"'
		!validpath($1) { next }
		!($1 in ws) {
			if (count >= 200) next
			order[++count] = $1; ws[$1] = $2; doc[$1] = $3
		}
		{
			if (php[$1] == "") php[$1] = $4
			n = split($5, nm, " ")
			for (i = 1; i <= n; i++)
				if (!seen[$1 SUBSEP nm[i]]++ && nnames[$1]++ < 50) all[$1] = all[$1] " " nm[i]
		}
		END { for (i = 1; i <= count; i++) { r = order[i]; printf "%s|%s|%s|%s|%s\n", r, ws[r], doc[r], php[r], all[r] } }'
}

# All sites as the body of a JSON array.
sites_json() {
	site_list | {
		n=0
		while IFS='|' read -r root ws docroot php names; do
			[ "$n" -eq 0 ] || printf ','
			printf '\n    '
			site_json "$root" "$ws" "$docroot" "$php" "$names"
			n=$((n + 1))
		done
		[ "$n" -eq 0 ] || printf '\n  '
	}
}

# ── Site vhosts (sent as X-Heimdall-Sites) ─────────────────────────────────
# The nginx file that serves each site, and the sites whose vhost is there
# but not enabled: in sites-available with nothing in sites-enabled
# pointing at it, or set aside by the change-management tool's
# site.disable in a folder whose name ends in -disabled
# (/etc/nginx/<tool>-disabled/, where a vhost that was a regular file in
# sites-enabled or conf.d goes). A disabled site drops out of the
# snapshot (no packages, no findings, no PHP in use), so this is how the
# hub still knows it's there:
#
#	v1 on <root> <file>;off <root> <file> <name>,<name>
#
# <file> is "-" when its path isn't a plain one. nginx only. Reads vhost
# files and, to find the app root, whether composer.json exists; nothing
# else in the site. The stock default (/var/www/html) is never listed as a
# disabled site.
sites_state() {
	if [ "${HEIMDALL_DISCOVER_SITES:-1}" = 0 ]; then
		printf v1
		return
	fi
	# The real path of every enabled vhost, to tell which others aren't.
	# shellcheck disable=SC2086 # word splitting is intended
	enabled=$(for f in $NGINX_VHOSTS; do [ ! -e "$f" ] || readlink -f "$f"; done 2>/dev/null)
	{
		# shellcheck disable=SC2086
		nginx_parse $NGINX_VHOSTS | sed 's/^/on|/'
		set --
		for f in "$NGINX_DIR"/sites-available/* "$NGINX_DIR"/*-disabled/*; do
			[ -f "$f" ] || continue
			real=$(readlink -f "$f" 2>/dev/null) || continue
			if printf '%s\n' "$enabled" | grep -qxF "$real"; then continue; fi
			set -- "$@" "$f"
		done
		[ $# -eq 0 ] || nginx_parse "$@" | sed 's/^/off|/'
	} | while IFS='|' read -r state file _ docroot _ names; do
		[ -n "$docroot" ] || continue
		printf '%s|%s|%s|%s\n' "$state" "$(resolve_root "$docroot")" "$file" "$names"
	done | awk -F '|' "$AWK_SITE_LIB"'
		!validpath($2) { next }
		$1 == "on" { if (!($2 in on) && non < 200) { on[$2] = $3; ord[++non] = $2 }; next }
		{
			if (!($2 in off) && noff < 100) { off[$2] = $3; ordoff[++noff] = $2 }
			k = split($4, nm, " ")
			for (i = 1; i <= k; i++)
				if (!seen[$2 SUBSEP nm[i]]++ && cnt[$2]++ < 20) nms[$2] = nms[$2] (nms[$2] == "" ? "" : ",") nm[i]
		}
		END {
			out = "v1"; sep = " "
			for (i = 1; i <= non; i++) add("on " ord[i] " " on[ord[i]])
			for (i = 1; i <= noff; i++) {
				r = ordoff[i]
				if ((r in on) || r == "/var/www/html") continue
				add("off " r " " off[r] (nms[r] == "" ? "" : " " nms[r]))
			}
			printf "%s", out
		}
		function add(e) { if (length(out) + length(e) + 1 <= 7900) { out = out sep e; sep = ";" } }'
}

# ── Deploys ─────────────────────────────────────────────────────────────────
# A report about a minute after a deploy (docs/collector.md, "Reporting
# after deploys"). install.sh adds two kinds of watch to
# heimdall-collect-changes.path: each site's deploy markers (deploy_watches),
# and DEPLOY_TRIGGER, which `heimdall-collect deployed` touches.

# A world-writable (0666) file in a root-owned directory. Its content is
# never read: only the change counts.
DEPLOY_TRIGGER=/var/lib/heimdall-collect/deployed

# deploy_watches: print the paths that change when a site is deployed, one a
# line, for the first 50 sites (install.sh runs this as root). systemd's
# PathChanged= on a symlink (or on a file under one) follows the symlink's
# target and doesn't fire when the symlink is swapped, but a watch on the
# directory holding the symlink does. So:
# - zero-downtime (Forge, Ploi, Envoyer, Deployer): the app root, or its
#   parent, is a symlink into a sibling folder (current -> releases/N);
#   watch the folder holding it.
# - in place: composer.lock (changes when packages do) and
#   vendor/composer/installed.php (Composer rewrites it when the deployed
#   commit changes; it leaves vendor/autoload.php alone).
#
# deploy_sites prints "root<TAB>path"; deploy_watches only the paths.
deploy_sites() {
	site_list | cut -d '|' -f 1 | head -n 50 | while IFS= read -r root; do
		zdt=
		for link in "$root" "${root%/*}"; do
			[ -L "$link" ] || continue
			base=${link%/*}
			if [ -z "$base" ] || [ ! -d "$base" ]; then continue; fi
			# It points into a folder next to it (releases/N), even when a
			# folder above is a symlink too (/home -> /var/home).
			target=$(readlink -f "$link" 2>/dev/null) || continue
			real=$(readlink -f "$base" 2>/dev/null) || continue
			case $target in "$real"/?*) zdt=$base; break ;; esac
		done
		if [ -n "$zdt" ]; then
			# The folder holding current: the swap, .env and new top-level
			# entries change it; what's inside releases/ and storage/ doesn't.
			printf '%s\t%s\n' "$root" "$zdt"
			continue
		fi
		for f in "$root/composer.lock" "$root/vendor/composer/installed.php"; do
			[ ! -f "$f" ] || printf '%s\t%s\n' "$root" "$f"
		done
	done | awk -F '\t' '!seen[$2]++'
}

deploy_watches() {
	deploy_sites | cut -f 2
	n=$(site_list | wc -l)
	[ "$n" -le 50 ] || echo "heimdall-collect: watching deploys of the first 50 of $n sites" >&2
}

# deploy_unit FILE: print the path unit FILE with its site deploy lines
# replaced by the current ones, as a block before [Install] that starts
# with "# Site deploys: <watched> of <found> sites".
deploy_unit() {
	pairs=$(deploy_sites)
	n=$(printf '%s\n' "$pairs" | awk -F '\t' 'NF && !seen[$1]++ { n++ } END { print n + 0 }')
	found=$(site_list | wc -l | tr -d ' ')
	block=
	if [ "$n" -gt 0 ]; then
		block="# Site deploys: $n of $found sites (heimdall-collect --deploy-watches; install.sh and upgrade refresh it)
$(printf '%s\n' "$pairs" | cut -f 2 | sed 's/^/PathChanged=/')
"
	fi
	BLOCK=$block awk '
		/^# Site deploys:/ { skip = 1; next }
		skip { if ($0 == "") skip = 0; next }
		$0 == "[Install]" && ENVIRON["BLOCK"] != "" { print ENVIRON["BLOCK"] }
		{ print }' "$1"
}

# deploy_count FILE: how many sites a path unit watches for deploys.
deploy_count() {
	n=$(sed -n 's/^# Site deploys: \([0-9][0-9]*\) of .*/\1/p' "$1" 2>/dev/null | head -n 1)
	echo "${n:-0}"
}

# refresh_deploy_watches: as root, bring the installed path unit's site
# lines up to date (for `upgrade` when there's nothing newer to install).
# Quiet unless the list changed.
refresh_deploy_watches() {
	unit=/etc/systemd/system/heimdall-collect-changes.path
	if [ ! -f "$unit" ] || [ ! -d /run/systemd/system ]; then return 0; fi
	new=$unit.new
	if deploy_unit "$unit" >"$new" 2>/dev/null && [ "$(cat "$new")" != "$(cat "$unit")" ]; then
		was=$(deploy_count "$unit")
		now=$(deploy_count "$new")
		chmod 0644 "$new"
		mv -f "$new" "$unit"
		systemctl daemon-reload && systemctl restart heimdall-collect-changes.path ||
			echo "heimdall-collect: couldn't restart heimdall-collect-changes.path" >&2
		echo "heimdall-collect: watching $now sites for deploys (was $was)" >&2
	fi
	rm -f "$new"
}

# ── Event reports ───────────────────────────────────────────────────────────
# heimdall-collect-soon.service runs `event-allowed` (as root) before it
# starts a report for a package change, deploy or privileged login. Anyone
# on the box can set off a deploy report, so at most EVENT_CAP of them go
# out per rolling hour, well under the hub's 30 per hour per host: the
# hourly report (heimdall-collect.timer starts it directly) always gets
# through. The state is one Unix time a line, for the last hour.
EVENT_CAP=12
EVENT_STATE=${HEIMDALL_EVENT_STATE:-/var/lib/heimdall-collect/events}

# event_allowed: exit 0 and record the time if fewer than EVENT_CAP event
# reports started in the last hour; else say so and exit 1 (ExecCondition=
# then skips the start without failing).
event_allowed() {
	now=${HEIMDALL_NOW:-}
	case $now in '' | *[!0-9]*) now=$(date +%s) ;; esac
	kept=$(awk -v now="$now" '$1 ~ /^[0-9]+$/ && $1 > now - 3600 && $1 <= now { print $1 }' "$EVENT_STATE" 2>/dev/null) || kept=
	n=$(printf '%s' "$kept" | awk 'END { print NR }')
	if [ "$n" -ge "$EVENT_CAP" ]; then
		echo "heimdall-collect: skipping this event report: $n already in the last hour (the limit is $EVENT_CAP); the next hourly report includes the change" >&2
		return 1
	fi
	# A count we can't save never stops a report.
	if { [ -z "$kept" ] || printf '%s\n' "$kept"; echo "$now"; } >"$EVENT_STATE.tmp" 2>/dev/null; then
		mv -f "$EVENT_STATE.tmp" "$EVENT_STATE" 2>/dev/null || true
	fi
	rm -f "$EVENT_STATE.tmp" 2>/dev/null || true
	return 0
}

# deployed: tell the collector a deploy just finished, from a deploy script
# as any user. It touches DEPLOY_TRIGGER, and the path unit sends a report a
# minute later. Always exits 0, so it can never fail a deploy.
deployed() {
	if [ ! -f "$DEPLOY_TRIGGER" ]; then
		if [ -d /run/systemd/system ]; then
			echo "heimdall-collect: $DEPLOY_TRIGGER is missing; re-run the installer (sudo heimdall-collect upgrade) to report after deploys. The next hourly report will include this deploy." >&2
		else
			echo "heimdall-collect: without systemd nothing watches deploys; the next hourly report will include this deploy." >&2
		fi
		return 0
	fi
	touch -c "$DEPLOY_TRIGGER" 2>/dev/null ||
		echo "heimdall-collect: couldn't touch $DEPLOY_TRIGGER; the next hourly report will include this deploy." >&2
	return 0
}

# ── Site repositories (sent as X-Heimdall-Site-Repos) ──────────────────────
# Each site's git remote "origin", for the hub's "Hand off to agent". Read
# straight from .git/config: git is never run, so no network and no
# privileges, and a file this user can't read is skipped. Credentials in
# the URL (https://user:token@host/...) are stripped here, before anything
# leaves the host. A header, not a snapshot field, so hubs of every
# version accept the push. HEIMDALL_DETECT_REPOS=0 turns it off.

# The URL of [remote "origin"] in a git config file.
git_origin_url() {
	awk '
		/^[ \t]*\[/ { sec = $0; gsub(/[ \t]/, "", sec); origin = (sec == "[remote\"origin\"]"); next }
		origin && /^[ \t]*url[ \t]*=/ {
			v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); print v; exit
		}' "$1" 2>/dev/null
}

# normalize_repo: a remote URL on stdin, printed in canonical form with
# credentials removed, or nothing. Accepts https://, ssh:// and
# user@host:path only; mirrors the hub's handoff.NormalizeRepo, which
# checks it again.
normalize_repo() {
	awk '
		function okhost(h) { return length(h) <= 253 && h ~ /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/ }
		function okpath(p,   n, parts, i) {
			sub(/^\/+/, "", p); sub(/\/+$/, "", p); sub(/\.git$/, "", p); sub(/\/+$/, "", p)
			if (p == "" || p !~ /^[A-Za-z0-9._~-]+(\/[A-Za-z0-9._~-]+)*$/) return ""
			n = split(p, parts, "/")
			for (i = 1; i <= n; i++) if (parts[i] == "." || parts[i] == "..") return ""
			return p
		}
		function okuser(u) { return u == "git" || u == "gitea" || u == "forgejo" || u == "gogs" || u == "gitlab" }
		NR > 1 { exit }
		{
			u = $0; out = ""
			if (u == "" || length(u) > 1024 || u ~ /[^A-Za-z0-9._~:\/?#@!$&()*+,;=%\[\]-]/) next
			if (u ~ /^(https|ssh):\/\//) {
				scheme = substr(u, 1, index(u, ":") - 1); rest = substr(u, length(scheme) + 4)
				sub(/[?#].*$/, "", rest)
				slash = index(rest, "/"); if (slash == 0) next
				hp = substr(rest, 1, slash - 1); path = substr(rest, slash); user = ""
				if (index(hp, "@")) {
					ui = hp; sub(/@[^@]*$/, "", ui); hp = substr(hp, length(ui) + 2)
					if (ui !~ /:/ && okuser(ui)) user = ui "@"  # never a password or token
				}
				port = ""
				if (match(hp, /:[0-9][0-9]*$/)) { port = substr(hp, RSTART); hp = substr(hp, 1, RSTART - 1) }
				hp = tolower(hp); if (!okhost(hp) || length(port) > 6) next
				p = okpath(path); if (p == "") next
				out = (scheme == "https") ? "https://" hp port "/" p : "ssh://" user hp port "/" p
			} else if (u ~ /^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:/) {
				user = substr(u, 1, index(u, "@") - 1); rest = substr(u, index(u, "@") + 1)
				hp = tolower(substr(rest, 1, index(rest, ":") - 1)); path = substr(rest, index(rest, ":") + 1)
				if (!okhost(hp) || path ~ /^\/\//) next
				lead = (substr(path, 1, 1) == "/") ? "/" : ""
				p = okpath(path); if (p == "") next
				out = okuser(user) ? user "@" hp ":" lead p : "ssh://" hp "/" p
			}
			if (out != "" && length(out) <= 200) print out
		}'
}

# site_repo ROOT: the site's normalized origin URL, or nothing. Looks in
# the app root's .git/config (a plain checkout, or a release that kept its
# .git), then, for a release layout (<base>/current or
# <base>/releases/<n>, as Forge's zero-downtime deployments, Envoyer and
# Deployer use), in <base>/.git/config and the repository caches
# <base>/repo/config (Capistrano-style) and <base>/.dep/repo/config
# (Deployer).
site_repo() {
	base=
	case $1 in
	*/current) base=${1%/current} ;;
	*/releases/*) base=${1%/releases/*} ;;
	esac
	set -- "$1/.git/config"
	[ -z "$base" ] || set -- "$@" "$base/.git/config" "$base/repo/config" "$base/.dep/repo/config"
	for f in "$@"; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		[ "$(wc -c <"$f" 2>/dev/null || echo 99999)" -le 65536 ] || continue
		u=$(git_origin_url "$f" | normalize_repo)
		if [ -n "$u" ]; then
			printf '%s' "$u"
			return 0
		fi
	done
	return 1
}

# site_repos: the X-Heimdall-Site-Repos value for the sites in a snapshot
# on stdin, "v1 <root> <url>,..." (just "v1" when none are known), at most
# about 4 KB so it fits next to the other headers on any hub.
site_repos() {
	out=v1
	if [ "${HEIMDALL_DETECT_REPOS:-1}" = 0 ]; then
		printf '%s' "$out"
		return
	fi
	sed -n 's/^ *{"root": "\([^"]*\)", "document_root".*/\1/p' | {
		while IFS= read -r root; do
			repo=$(site_repo "$root") || continue
			entry="$root $repo"
			[ $((${#out} + ${#entry} + 1)) -le 4000 ] || break
			if [ "$out" = v1 ]; then out="v1 $entry"; else out="$out,$entry"; fi
		done
		printf '%s' "$out"
	}
}

# ── Cryptographic inventory (sent as X-Heimdall-Crypto) ────────────────────
# What the server's SSH and TLS use, by exact algorithm name, for the
# hub's catalog (internal/cryptoinv): the SSH host keys' types and sizes,
# the algorithms sshd offers, the key types people logged in with (from
# the login watch, which reads sshd's log as root; the collector can't
# read anyone's authorized_keys), and what nginx serves on 443 for each
# site name, from a TLS handshake with 127.0.0.1. Only names, sizes and
# dates are sent: never a key, fingerprint, certificate or username.

# crypto_hostkeys: "hostkey=<TYPE>:<bits>" for each readable SSH host
# public key. HEIMDALL_SSH_DIR and HEIMDALL_SSH_KEYGEN are for tests.
crypto_hostkeys() {
	for f in "${HEIMDALL_SSH_DIR:-/etc/ssh}"/ssh_host_*_key.pub; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		t='' b=-
		kg=${HEIMDALL_SSH_KEYGEN:-ssh-keygen}
		if have "$kg" && l=$("$kg" -lf "$f" 2>/dev/null); then
			b=${l%% *} t=${l##*(}
			t=${t%)}
		fi
		case $t in '' | *[!A-Z0-9-]*)
			case $(cut -d ' ' -f1 "$f" 2>/dev/null) in
			ssh-ed25519) t=ED25519 b=256 ;;
			ssh-ed448) t=ED448 b=456 ;;
			ssh-rsa) t=RSA b=- ;;
			ssh-dss) t=DSA b=1024 ;;
			ecdsa-sha2-nistp256) t=ECDSA b=256 ;;
			ecdsa-sha2-nistp384) t=ECDSA b=384 ;;
			ecdsa-sha2-nistp521) t=ECDSA b=521 ;;
			*) continue ;;
			esac
			;;
		esac
		case $b in '' | *[!0-9]*) b=- ;; esac
		printf 'hostkey=%s:%s\n' "$t" "$b"
	done
}

# crypto_ssh: "sshsrc=<g|files> kex=<list> ciphers=... macs=...
# hostkeyalgs=... pubkeyalgs=..." from `sshd -G` (every effective list)
# or, failing that, the lines sshd_config sets itself ("-" when it
# doesn't: OpenSSH's defaults apply). Nothing when neither is readable.
crypto_ssh() {
	cfg=${HEIMDALL_SSHD_CONFIG:-/etc/ssh/sshd_config}
	sshd=${HEIMDALL_SSHD:-$(command -v sshd 2>/dev/null || true)}
	if [ -n "$sshd" ] && [ -x "$sshd" ] &&
		conf=$("$sshd" -G -f "$cfg" 2>/dev/null) && printf '%s\n' "$conf" | grep -q '^port '; then
		src=g
	elif [ -r "$cfg" ]; then
		src=files conf=$(ssh_config_files "$cfg")
	else
		return 0
	fi
	printf '%s\n' "$conf" | awk -v src="$src" '
		$1 == "#end" { inmatch = 0; next }
		{ sub(/#.*/, ""); sub(/=/, " "); if (NF < 2) next; k = tolower($1); n = "" }
		k == "match" { inmatch = (tolower($2) != "all"); next }
		inmatch { next }
		k == "kexalgorithms" { n = "kex" }
		k == "ciphers" { n = "ciphers" }
		k == "macs" { n = "macs" }
		k == "hostkeyalgorithms" { n = "hostkeyalgs" }
		k == "pubkeyacceptedalgorithms" || k == "pubkeyacceptedkeytypes" { n = "pubkeyalgs" }
		n != "" && !(n in val) { val[n] = $2 }
		k == "hostkey" && nk < 10 { f = $2; sub(/.*\//, "", f); keys = keys (keys == "" ? "" : ",") f; nk++ }
		END {
			printf "sshsrc=%s", src
			split("kex ciphers macs hostkeyalgs pubkeyalgs", names, " ")
			for (i = 1; i <= 5; i++) printf " %s=%s", names[i], (names[i] in val ? substr(val[names[i]], 1, 1200) : "-")
			printf " sshhostkeys=%s", (keys == "" ? "-" : keys)
			print ""
		}'
	# The version decides OpenSSH's defaults when sshd -G can't run.
	v=$("${HEIMDALL_SSH:-ssh}" -V 2>&1 | sed -n 's/^OpenSSH_\([0-9][0-9.]*p\{0,1\}[0-9]*\).*/\1/p' | head -n 1) || true
	if [ -n "$v" ]; then printf 'sshver=%s\n' "$v"; fi
}

# crypto_logins: "loginkeys=<TYPE>:<n>,..." (or "loginkeys=-" for none),
# successful public-key logins by key type over the login watch's window,
# when its counts are readable. HEIMDALL_LOGIN_COUNTS is for tests.
crypto_logins() {
	c=${HEIMDALL_LOGIN_COUNTS:-/var/lib/heimdall-logins/counts}
	[ -r "$c" ] || return 0
	awk '$1 == "K" && NF == 4 && $3 ~ /^[A-Z0-9-]+$/ && $4 ~ /^[0-9]+$/ { n[$3] += $4 }
		END { for (t in n) s = s (s == "" ? "" : ",") t ":" n[t]; print "loginkeys=" (s == "" ? "-" : s) }' "$c"
}

# crypto_nginx: "nginxtls=protocols:<a>,<b>;curves:<a>,<b>;ciphers:<a>,<b>",
# every value of ssl_protocols, ssl_ecdh_curve and ssl_ciphers in nginx's
# config and the files it includes. Nothing without nginx or any of them.
crypto_nginx() {
	conf=${HEIMDALL_NGINX_CONF:-/etc/nginx/nginx.conf}
	[ -r "$conf" ] || return 0
	awk -v dir="$(dirname "$conf")" -v main="$conf" '
		function expand(file, depth,   line, t, n, i) {
			if (depth > 8 || nfiles >= 300 || (file in opened)) return
			opened[file] = 1; nfiles++
			while ((getline line < file) > 0) {
				sub(/#.*/, "", line)
				gsub(/;/, " ; ", line); gsub(/[{}]/, " ; ", line)
				n = split(line, t, /[ \t\r]+/)
				for (i = 1; i <= n; i++) if (t[i] != "") tok(t[i], depth)
			}
			close(file); delete opened[file]
		}
		function include(pat, depth,   cmd, f, files, n, i) {
			gsub(/["\047]/, "", pat)
			if (pat !~ /^[A-Za-z0-9._\/*?@+-]+$/) return
			if (pat !~ /^\//) pat = dir "/" pat
			cmd = "for f in " pat "; do [ -f \"$f\" ] && [ -r \"$f\" ] && printf \"%s\\n\" \"$f\"; done"
			n = 0
			while ((cmd | getline f) > 0) files[++n] = f
			close(cmd)
			for (i = 1; i <= n; i++) expand(files[i], depth + 1)
		}
		function add(kind, v,   parts, n, i) {
			gsub(/["\047]/, "", v)
			n = split(v, parts, ":")
			for (i = 1; i <= n; i++) {
				if (parts[i] == "" || parts[i] == "auto" || parts[i] !~ /^[A-Za-z0-9.@_!+^-]+$/ || ((kind, parts[i]) in seen) || cnt[kind] >= 30) continue
				seen[kind, parts[i]] = 1; cnt[kind]++
				list[kind] = list[kind] (list[kind] == "" ? "" : ",") parts[i]
			}
		}
		function tok(x, depth,   i, pat) {
			if (x != ";") { st[++ns] = x; return }
			if (ns >= 2 && st[1] == "include") { pat = st[2]; ns = 0; include(pat, depth); return }
			if (st[1] == "ssl_protocols") for (i = 2; i <= ns; i++) add("protocols", st[i])
			if (st[1] == "ssl_ecdh_curve") for (i = 2; i <= ns; i++) add("curves", st[i])
			if (st[1] == "ssl_ciphers") for (i = 2; i <= ns; i++) add("ciphers", st[i])
			ns = 0
		}
		BEGIN {
			expand(main, 0)
			if (list["protocols"] list["curves"] list["ciphers"] == "") exit
			printf "nginxtls=protocols:%s;curves:%s;ciphers:%s\n", list["protocols"], list["curves"], list["ciphers"]
		}'
}

# crypto_listening PORT: whether something listens on PORT (any address).
crypto_listening() {
	net=${HEIMDALL_PROC_NET:-/proc/net}
	hex=$(printf '%04X' "$1")
	cat "$net/tcp" "$net/tcp6" 2>/dev/null | awk -v p="$hex" '
		$4 == "0A" { n = split($2, a, ":"); if (toupper(a[n]) == p) { found = 1; exit } }
		END { exit !found }'
}

# crypto_tls NAME [PORT [STARTTLS]]: "<proto>|<cipher>|<group>|<TYPE>:<bits>|<sigalg>|<notAfter>"
# for a TLS handshake with 127.0.0.1:443 (or PORT, upgrading with
# s_client's -starttls STARTTLS) naming NAME (SNI), "-" for each part
# unknown; nothing when the handshake fails. HEIMDALL_OPENSSL is for
# tests.
crypto_tls() {
	ossl=${HEIMDALL_OPENSSL:-openssl}
	if [ -n "${3:-}" ]; then
		o=$(timeout 5 "$ossl" s_client -connect "127.0.0.1:$2" -servername "$1" -starttls "$3" </dev/null 2>&1) || true
	else
		o=$(timeout 5 "$ossl" s_client -connect "127.0.0.1:${2:-${HEIMDALL_TLS_PORT:-443}}" -servername "$1" </dev/null 2>&1) || true
	fi
	s=$(printf '%s\n' "$o" | awk '
		/^New, / { p = $2; c = $5; sub(/,$/, "", p) }
		/^ *Protocol *: / { if (p == "" || p == "(NONE)") p = $3 }
		/^Negotiated TLS1\.3 group: / { g = $4 }
		/^Server Temp Key: / {
			sub(/^Server Temp Key: /, ""); n = split($0, f, /, */)
			if (f[1] == "DH") t = "DH-" f[2] + 0
			else if (f[1] == "ECDH" && n >= 3) t = f[2]
			else t = f[1]
		}
		END {
			if (p == "" || p == "(NONE)" || c == "" || c == "(NONE)") exit 1
			if (g == "") g = t
			printf "%s|%s|%s", p, c, (g == "" ? "-" : g)
		}') || return 1
	cert=$(printf '%s\n' "$o" | awk '/-----BEGIN CERTIFICATE-----/ { on = 1 } on { print } /-----END CERTIFICATE-----/ { if (on) exit }')
	key=- sig=- end=-
	if [ -n "$cert" ] && x=$(printf '%s\n' "$cert" | "$ossl" x509 -noout -text -enddate 2>/dev/null); then
		k=$(printf '%s\n' "$x" | awk '
			/Public Key Algorithm:/ && t == "" { a = $NF
				t = (a == "rsaEncryption" || a == "rsassaPss") ? "RSA" : a == "id-ecPublicKey" ? "ECDSA" : a == "dsaEncryption" ? "DSA" : toupper(a) }
			/Public-Key: \(/ && b == "" { b = $0; sub(/.*\(/, "", b); sub(/ bit.*/, "", b) }
			/Signature Algorithm:/ && s == "" { s = $NF }
			END { if (b !~ /^[0-9]+$/) b = "-"; printf "%s:%s %s", (t == "" ? "-" : t), b, (s == "" ? "-" : s) }')
		key=${k%% *} sig=${k#* }
		case $key in -:*) key=- ;; esac
		d=$(printf '%s\n' "$x" | sed -n 's/^notAfter=//p' | head -n 1)
		if [ -n "$d" ]; then
			end=$(date -u -d "$d" +%s 2>/dev/null) || end=-
		fi
	fi
	case $end in '' | *[!0-9]*) end=- ;; esac
	printf '%s|%s|%s|%s\n' "$s" "$key" "$sig" "$end"
}

# crypto_accept NAME: "tlsaccept=tls1:<1|0|->,tls1_1:..,3des:..,rsakex:.."
# whether nginx on 127.0.0.1:443 accepts a handshake with TLS 1.0, TLS
# 1.1, a 3DES suite and an RSA key-exchange suite (no forward secrecy):
# what its config lists isn't what OpenSSL lets through. "-" when this
# openssl can't offer it. 3 seconds each.
crypto_accept() {
	ossl=${HEIMDALL_OPENSSL:-openssl}
	out=
	for p in 'tls1 -tls1 -cipher DEFAULT:@SECLEVEL=0' 'tls1_1 -tls1_1 -cipher DEFAULT:@SECLEVEL=0' \
		'3des -tls1_2 -cipher DES-CBC3-SHA:@SECLEVEL=0' 'rsakex -tls1_2 -cipher AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA:@SECLEVEL=0'; do
		k=${p%% *}
		# shellcheck disable=SC2086 # the options are words
		o=$(timeout 3 "$ossl" s_client -connect "127.0.0.1:${HEIMDALL_TLS_PORT:-443}" -servername "$1" ${p#* } </dev/null 2>&1) || true
		r=$(printf '%s\n' "$o" | awk '
			/^New, / && $5 != "" && $5 != "(NONE)" { ok = 1 }
			/no protocols available|no ciphers available|no cipher match|unknown option|[Uu]nsupported/ { na = 1 }
			END { print (ok ? 1 : na ? "-" : 0) }')
		out="$out${out:+,}$k:$r"
	done
	printf 'tlsaccept=%s\n' "$out"
}

# crypto_services NAME: "svc=<port>|<kind>|<proto>|<cipher>|<group>|<TYPE>:<bits>|<sigalg>|<notAfter>"
# for each TLS service other than nginx's 443 listening here: mail,
# databases and LDAP through STARTTLS, and the ports that speak TLS from
# the start. NAME is the SNI name to send. 5 seconds each.
crypto_services() {
	for s in 25:smtp:smtp 587:submission:smtp 110:pop3:pop3 143:imap:imap 389:ldap:ldap 5432:postgres:postgres \
		3306:mysql:mysql 465:smtps: 636:ldaps: 993:imaps: 995:pop3s: 8443:https-alt:; do
		port=${s%%:*} rest=${s#*:}
		kind=${rest%%:*} st=${rest#*:}
		crypto_listening "$port" || continue
		r=$(crypto_tls "$1" "$port" "$st" | tr -cd 'A-Za-z0-9._@+=:,|-') || continue
		[ -n "$r" ] || continue
		printf 'svc=%s|%s|%s\n' "$port" "$kind" "$r"
	done
}

# crypto_aptkeys: "aptkey=<file>|<TYPE>:<bits>" for each primary key in
# apt's keyrings: trusted.gpg, trusted.gpg.d, /etc/apt/keyrings and any
# keyring a source names with signed-by. Public keys only, through gpg
# --show-keys in a throwaway home. HEIMDALL_APT_DIR and HEIMDALL_GPG are
# for tests.
crypto_aptkeys() {
	apt=${HEIMDALL_APT_DIR:-/etc/apt}
	gpg=${HEIMDALL_GPG:-gpg}
	have "$gpg" || return 0
	home=$(mktemp -d 2>/dev/null) || return 0
	{
		for f in "$apt/trusted.gpg" "$apt"/trusted.gpg.d/* "$apt"/keyrings/*; do
			printf '%s\n' "$f"
		done
		cat "$apt/sources.list" "$apt"/sources.list.d/*.list "$apt"/sources.list.d/*.sources 2>/dev/null |
			sed -n 's/.*[Ss]igned-[Bb]y[=:] *\(\/[^] ,]*\).*/\1/p'
	} | awk '!seen[$0]++' | while IFS= read -r f; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		b=${f##*/}
		case $b in *[!A-Za-z0-9._@+-]*) continue ;; esac
		"$gpg" --homedir "$home" --batch --no-autostart --show-keys --with-colons "$f" 2>/dev/null |
			awk -F: -v b="$b" '$1 == "pub" {
				a = $4; t = (a == 1 || a == 2 || a == 3) ? "RSA" : a == 17 ? "DSA" : a == 19 ? "ECDSA" : a == 22 ? "EDDSA" : (a == 16 || a == 20) ? "ELGAMAL" : "-"
				if (t == "EDDSA") t = (tolower($17) ~ /448/) ? "ED448" : "ED25519"
				n = ($3 ~ /^[0-9]+$/) ? $3 : "-"
				if (t != "-") printf "aptkey=%s|%s:%s\n", b, t, n
			}'
	done | head -n 25
	rm -rf "$home"
}

# ── apt trust (sent as X-Heimdall-Apt-Trust) ────────────────────────────────

# apt_trust: which keys apt trusts for which source, so the hub can tell
# a repository whose vendor rotated (or lost) its signing key: "v1", then
# "k=<path>|<FPR>:<expiry>;..." for each keyring (trusted.gpg,
# trusted.gpg.d, /etc/apt/keyrings and every file a source's signed-by
# names; "inline:<file>" for a deb822 source's inline key; "?" when it
# can't be read, or there's no gpg to read it) with each primary key's
# full fingerprint and expiry (epoch, "-" for none), and
# "s=<file>|<uri>|<suite>|<comps>|<signed-by>" for each enabled source in
# sources.list, *.list and deb822 *.sources (signed-by: paths, "inline",
# "fpr:<FPR>,..." or "-" for none). Public keys only, through gpg
# --show-keys in a throwaway home. At most 60 third-party sources and 40
# of the distro's; within ~7500 bytes, keyrings no source names are
# dropped first, then the distro's sources, then third-party ones.
# HEIMDALL_APT_ROOT and HEIMDALL_GPG are for tests.
apt_trust() {
	root=${HEIMDALL_APT_ROOT:-}
	apt=$root/etc/apt
	gpg=${HEIMDALL_GPG:-gpg}
	[ -d "$apt" ] || return 0
	at=$(mktemp -d 2>/dev/null) || return 0
	mkdir -m 700 "$at/home" "$at/inline"
	# Sources, one-line format.
	for f in "$apt/sources.list" "$apt"/sources.list.d/*.list; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		sed 's/#.*//' "$f" | awk -v f="${f#"$apt"/}" '
			$1 != "deb" { next }
			{
				rest = $0; sub(/^[ \t]*deb[ \t]+/, "", rest); sb = "-"
				if (substr(rest, 1, 1) == "[") {
					e = index(rest, "]"); if (e == 0) next
					no = split(substr(rest, 2, e - 2), o, /[ \t]+/); rest = substr(rest, e + 1)
					for (i = 1; i <= no; i++) if (tolower(o[i]) ~ /^signed-by=/) sb = substr(o[i], 11)
				}
				n = split(rest, w); if (n < 2) next
				c = ""; for (i = 3; i <= n; i++) c = c (c == "" ? "" : ",") w[i]
				print "s=" f "|" w[1] "|" w[2] "|" (c == "" ? "-" : c) "|" sb
			}'
	done >"$at/src"
	# Sources, deb822: an inline Signed-By key goes to a file of its own.
	n=0
	for f in "$apt"/sources.list.d/*.sources; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		n=$((n + 1))
		awk -v f="${f#"$apt"/}" -v key="$at/inline/$n" '
			function flush(   i, j, nu, ns, sb, nv, v, fp) {
				if (types ~ /(^| )deb( |$)/ && tolower(enabled) != "no" && uris != "") {
					sb = "-"
					if (inl != "") { sb = "inline"; printf "%s", inl >>key; close(key) }
					else if (sby != "") {
						nv = split(sby, v, /[ ,]+/); fp = 1; sb = ""
						for (i = 1; i <= nv; i++) { if (v[i] !~ /^[0-9A-Fa-f]+$/ || length(v[i]) != 40) fp = 0; sb = sb (sb == "" ? "" : ",") v[i] }
						if (fp) sb = "fpr:" toupper(sb)
					}
					nu = split(uris, u, " "); ns = split(suites, s, " ")
					for (i = 1; i <= nu; i++) for (j = 1; j <= ns; j++) print "s=" f "|" u[i] "|" s[j] "|" (comps == "" ? "-" : comps) "|" sb
				}
				types = uris = suites = comps = enabled = sby = inl = last = ""
			}
			/^[ \t]*$/ { flush(); next }
			/^#/ { next }
			/^[ \t]/ {
				if (last == "signed-by" && sby == "") { l = $0; sub(/^[ \t]/, "", l); if (l == ".") l = ""; inl = inl l "\n" }
				next
			}
			/^[A-Za-z-]+:/ {
				k = tolower(substr($0, 1, index($0, ":") - 1)); v = substr($0, index($0, ":") + 1); last = k
				gsub(/^[ \t]+|[ \t]+$/, "", v); gsub(/[ \t]+/, " ", v)
				if (k == "types") types = v; else if (k == "uris") uris = v; else if (k == "suites") suites = v
				else if (k == "enabled") enabled = v; else if (k == "signed-by") sby = v
				else if (k == "components") { comps = v; gsub(/ /, ",", comps) }
			}
			END { flush() }' "$f"
	done >>"$at/src"
	# Keep what the hub can take: safe characters only, each line once.
	awk -F'|' 'NF == 5 && $1 ~ /^s=[A-Za-z0-9._\/@+-]+$/ && $2 ~ /^[A-Za-z0-9._~:\/@%+=-]+$/ &&
		$3 ~ /^[A-Za-z0-9._~\/+-]+$/ && $4 ~ /^[A-Za-z0-9._,~\/+-]+$/ && $5 ~ /^[A-Za-z0-9._,\/@+:-]+$/ && !seen[$0]++' \
		"$at/src" >"$at/s"
	# Distro mirrors' sources (sent last), and everyone else's.
	awk -F'|' -v d="$at/sd" '{ h = $2; sub(/^[A-Za-z+]+:\/\//, "", h); sub(/[\/:].*/, "", h); h = tolower(h)
		if (h ~ /(^|\.)(ubuntu\.com|debian\.org|canonical\.com)$/ && h !~ /^(ppa|esm)\./) { if (nd++ < 40) print >d }
		else if (nt++ < 60) print }' "$at/s" >"$at/s3"
	[ -f "$at/sd" ] || : >"$at/sd"
	# Keyrings: apt's global ones, those sources name, then the rest.
	{
		for f in "$apt/trusted.gpg" "$apt"/trusted.gpg.d/*; do
			[ -e "$f" ] && printf 'g %s\n' "/etc/apt${f#"$apt"}"
		done
		awk -F'|' '$5 != "-" && $5 != "inline" && $5 !~ /^fpr:/ { n = split($5, p, ","); for (i = 1; i <= n; i++) if (p[i] ~ /^\//) print "r " p[i] }' "$at/s"
		for f in "$apt"/keyrings/*; do
			[ -e "$f" ] && printf 'o %s\n' "/etc/apt${f#"$apt"}"
		done
	} | awk '!seen[$2]++' | head -n 40 >"$at/kl"
	# apt_keys FILE: "<FPR>:<expiry>;..." of its primary keys, "?" for none.
	apt_keys() {
		if ! have "$gpg"; then
			echo '?'
			return 0
		fi
		"$gpg" --homedir "$at/home" --batch --no-autostart --show-keys --with-colons "$1" 2>/dev/null |
			awk -F: '$1 == "pub" { e = ($7 ~ /^[0-9]+$/) ? $7 : "-"; want = 1; next }
				$1 == "fpr" && want { if ($10 ~ /^[0-9A-F]+$/ && length($10) == 40 && n < 25) { o = o (o == "" ? "" : ";") $10 ":" e; n++ } want = 0 }
				$1 == "sub" { want = 0 }
				END { print (o == "" ? "?" : o) }'
	}
	while read -r kind p; do
		case $p in *[!A-Za-z0-9._/@+-]*) continue ;; esac
		f=$root$p
		if [ -f "$f" ] && [ -r "$f" ]; then k=$(apt_keys "$f"); else k='?'; fi
		printf '%s k=%s|%s\n' "$kind" "$p" "$k"
	done <"$at/kl" >"$at/k"
	n=0
	for f in "$apt"/sources.list.d/*.sources; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		n=$((n + 1))
		[ -s "$at/inline/$n" ] || continue
		p="inline:${f#"$apt"/}"
		case $p in *[!A-Za-z0-9._/@+:-]*) continue ;; esac
		printf 'r k=%s|%s\n' "$p" "$(apt_keys "$at/inline/$n")"
	done >>"$at/k"
	{
		sed -n 's/^[gr] //p' "$at/k"
		cat "$at/s3" "$at/sd"
		sed -n 's/^o //p' "$at/k"
	} | awk 'BEGIN { n = 2 } { if (n + length($0) + 1 > 7500) next; out = out " " $0; n += length($0) + 1 } END { print "v1" out }'
	rm -rf "$at"
}

# crypto_appkeys: "appkey=<root>|passport|<TYPE>:<bits>" for each site in
# a snapshot on stdin with a readable Laravel Passport public key
# (storage/oauth-public.key). The private key is never opened.
crypto_appkeys() {
	ossl=${HEIMDALL_OPENSSL:-openssl}
	if ! have "$ossl"; then
		cat >/dev/null
		return 0
	fi
	sed -n 's/^ *{"root": "\([^"]*\)", "document_root".*/\1/p' | head -n 50 | while IFS= read -r root; do
		case $root in /*) ;; *) continue ;; esac
		case $root in *[!A-Za-z0-9._/@+-]*) continue ;; esac
		f=$root/storage/oauth-public.key
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		k=$("$ossl" pkey -pubin -in "$f" -noout -text 2>/dev/null | awk '
			/Modulus/ { t = "RSA" } /ASN1 OID/ { t = "ECDSA" } /ED25519/ { t = "ED25519"; b = 256 } /ED448/ { t = "ED448"; b = 456 }
			/Public-Key: \(/ && b == "" { b = $0; sub(/.*\(/, "", b); sub(/ bit.*/, "", b) }
			END { if (t == "") exit 1; if (b !~ /^[0-9]+$/) b = "-"; printf "%s:%s", t, b }') || continue
		printf 'appkey=%s|passport|%s\n' "$root" "$k"
	done | head -n 10
}

# crypto_certbot: "certbot=<name>|<key type>|<domain>,..." for each
# certificate lineage certbot renews, from its renewal/<name>.conf (which
# is readable; the keys under live/ and archive/ aren't): its key_type
# ("-" when unset: RSA, certbot's default before 2.0) and the domains its
# webroot map names ("-" for none). HEIMDALL_LE_DIR is for tests.
crypto_certbot() {
	for f in "${HEIMDALL_LE_DIR:-/etc/letsencrypt}"/renewal/*.conf; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		n=${f##*/}
		n=${n%.conf}
		case $n in '' | *[!A-Za-z0-9._-]*) continue ;; esac
		awk -v n="$n" '
			{ sub(/#.*/, "") }
			/^\[/ { sec = $1; next }
			sec == "" && $1 == "key_type" && $2 == "=" { kt = $3 }
			sec == "[[webroot_map]]" && $2 == "=" && $1 ~ /^[A-Za-z0-9*.-]+$/ && nd < 10 { d = d (d == "" ? "" : ",") $1; nd++ }
			END { printf "certbot=%s|%s|%s\n", n, (kt ~ /^[a-z0-9]+$/ ? kt : "-"), (d == "" ? "-" : d) }' "$f"
	done | head -n 25
}

# crypto_vpn: "vpn=<kind>|<version>|<count>|<algorithm>,..." for each VPN
# on the server, "-" for what's unknown: WireGuard interfaces (their keys
# are root's, so only how many), Tailscale's version, strongSwan's IKE and
# ESP proposals, and OpenVPN's ciphers and TLS settings, from the configs
# the collector can read. HEIMDALL_IP, HEIMDALL_TAILSCALE and
# HEIMDALL_VPN_ETC are for tests.
crypto_vpn() {
	etc=${HEIMDALL_VPN_ETC:-/etc}
	ip=${HEIMDALL_IP:-ip}
	if have "$ip"; then
		n=$("$ip" -o link show type wireguard 2>/dev/null | grep -c . || true)
		if [ "${n:-0}" -gt 0 ]; then printf 'vpn=wireguard|-|%s|-\n' "$n"; fi
	fi
	ts=${HEIMDALL_TAILSCALE:-tailscale}
	if have "$ts"; then
		v=$("$ts" version 2>/dev/null | head -n 1 | tr -cd '0-9.')
		printf 'vpn=tailscale|%s|1|-\n' "${v:--}"
	fi
	p=$(cat "$etc/ipsec.conf" "$etc/swanctl/swanctl.conf" "$etc"/swanctl/conf.d/*.conf 2>/dev/null | awk '
		{ sub(/#.*/, ""); gsub(/[ \t]/, "") }
		/^(ike|esp|ah|proposals|esp_proposals|ah_proposals)=/ {
			sub(/^[^=]*=/, ""); n = split($0, a, ",")
			for (i = 1; i <= n; i++) { v = a[i]; sub(/!$/, "", v); if (v != "" && v != "default" && !(v in seen) && c < 20) { seen[v] = 1; c++; s = s (s == "" ? "" : ",") v } }
		}
		/^conn/ && $0 != "conn%default" { conns++ }
		END { if (s != "" || conns > 0) printf "%s|%s", (conns ? conns : "-"), (s == "" ? "-" : s) }')
	if [ -n "$p" ]; then printf 'vpn=ipsec|-|%s\n' "$p"; fi
	n=0
	for f in "$etc"/openvpn/*.conf "$etc"/openvpn/server/*.conf "$etc"/openvpn/client/*.conf; do
		if [ -f "$f" ] && [ -r "$f" ]; then n=$((n + 1)); fi
	done
	if [ "$n" -gt 0 ]; then
		o=$(cat "$etc"/openvpn/*.conf "$etc"/openvpn/server/*.conf "$etc"/openvpn/client/*.conf 2>/dev/null | awk '
			function add(v) { if (v != "" && !(v in seen) && c < 20) { seen[v] = 1; c++; s = s (s == "" ? "" : ",") v } }
			{ sub(/[#;].*/, "") }
			$1 == "cipher" || $1 == "auth" { add($2) }
			$1 == "data-ciphers" || $1 == "ncp-ciphers" || $1 == "tls-groups" { k = split($2, a, ":"); for (i = 1; i <= k; i++) add(a[i]) }
			$1 == "tls-version-min" { add("TLSv" $2) }
			END { printf "%s", (s == "" ? "-" : s) }')
		printf 'vpn=openvpn|-|%s|%s\n' "$n" "$o"
	fi
}

# crypto_state: the X-Heimdall-Crypto value for the sites in a snapshot on
# stdin (for their server names), at most about 6 KB:
#
#   v1 hostkey=<TYPE>:<bits> ... sshsrc=<g|files> kex=<a>,<b> ciphers=...
#      macs=... hostkeyalgs=... pubkeyalgs=... sshhostkeys=<file>,...
#      sshver=<9.6p1> openssl=<3.0.13> loginkeys=<TYPE>:<n>,...
#      nginxtls=protocols:...;curves:...;ciphers:...
#      tls=<name>|<proto>|<cipher>|<group>|<TYPE>:<bits>|<sigalg>|<notAfter> ...
#      tlsaccept=tls1:<1|0|->,tls1_1:...,3des:...,rsakex:...
#      svc=<port>|<kind>|<proto>|<cipher>|<group>|<TYPE>:<bits>|<sigalg>|<notAfter> ...
#      vpn=<kind>|<version>|<count>|<alg>,... certbot=<name>|<key type>|<domain>,...
#      aptkey=<file>|<TYPE>:<bits> ... appkey=<root>|passport|<TYPE>:<bits> ...
#
# The TLS handshakes need openssl and timeout, and something listening on
# 443; at most 25 names, 5 seconds each, then four 3-second probes of the
# first name that answered (crypto_accept). The rest (0.5.57 on) fill
# what room is left.
crypto_state() {
	out=v1
	snap=$(cat)
	parts=$({
		crypto_hostkeys
		crypto_ssh
		crypto_logins
		crypto_nginx
		v=$("${HEIMDALL_OPENSSL:-openssl}" version 2>/dev/null | sed -n 's/^OpenSSL \([0-9][0-9.]*[a-z]\{0,1\}\).*/\1/p') || true
		if [ -n "$v" ]; then printf 'openssl=%s\n' "$v"; fi
	} | tr -cd 'A-Za-z0-9._@+=:,;!^ \n-')
	set -f # the parts are words, not globs
	for e in $parts; do
		[ $((${#out} + ${#e} + 1)) -le 6000 ] || continue
		out="$out $e"
	done
	set +f
	first=
	if have "${HEIMDALL_OPENSSL:-openssl}" && have timeout && crypto_listening "${HEIMDALL_TLS_PORT:-443}"; then
		names=$(printf '%s\n' "$snap" | sed -n 's/.*"server_names": \[\([^]]*\)\].*/\1/p' | tr ',' '\n' | tr -d ' "' |
			grep -E '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' |
			grep -vE '^[0-9.]+$' | awk '!seen[tolower($0)]++' | head -n 25)
		for n in $names; do
			r=$(crypto_tls "$n" | tr -cd 'A-Za-z0-9._@+=:,|-') || continue
			[ -n "$r" ] || continue
			first=${first:-$n}
			e="tls=$n|$r"
			[ $((${#out} + ${#e} + 1)) -le 5100 ] || break
			out="$out $e"
		done
		if [ -n "$first" ]; then
			out="$out $(crypto_accept "$first" | tr -cd 'A-Za-z0-9_=:,-')"
		fi
	fi
	# Then, as room allows: other TLS services, VPNs, certbot's
	# certificates, apt's signing keys and apps' public keys.
	extra=$({
		if have "${HEIMDALL_OPENSSL:-openssl}" && have timeout; then
			crypto_services "${first:-localhost}"
		fi
		crypto_vpn
		crypto_certbot
		crypto_aptkeys
		printf '%s\n' "$snap" | crypto_appkeys
	} | tr -cd 'A-Za-z0-9._@+=:,;|/!^ \n-')
	set -f # the parts are words, not globs
	for e in $extra; do
		[ $((${#out} + ${#e} + 1)) -le 5990 ] || continue
		out="$out $e"
	done
	set +f
	printf '%s' "$out"
}

# ── TLS as negotiated (sent as X-Heimdall-TLS-Traffic) ─────────────────────
# What nginx's TLS connections really negotiated over the last 24 hours,
# from the log a change-management tool's nginx.tls_log action adds to
# each TLS server (docs/crypto.md), one line per request:
#
#   $time_iso8601 $server_name $ssl_protocol $ssl_cipher $ssl_curve
#
# in /var/log/heimdall-tls/tls.log (root:heimdall, 0640) and the rotated
# tls.log.1. Only counts go to the hub: by protocol, cipher and key
# exchange group, and the site names still getting TLS 1.0 or 1.1. Never
# an address, a path or a user agent.
#
#   v1 log=ok n=<TLS requests> proto=<name>:<n>,... cipher=<name>:<n>,...
#      group=<name>:<n>,... old=<site name>:<n>,...
#   v1 log=none         nginx, but no log (nginx.tls_log isn't applied)
#   v1 log=unreadable   the log is there, but not for this user
#
# Nothing without nginx. Groups OpenSSL can't name come as hex ("0x11ec");
# the hub names them. At most 12 of each, the most used first; at most
# 500000 lines are read. HEIMDALL_TLS_LOG and HEIMDALL_NOW are for tests.
tls_traffic() {
	f=${HEIMDALL_TLS_LOG:-/var/log/heimdall-tls/tls.log}
	d=$(dirname "$f")
	if [ -d "$d" ] && { [ ! -x "$d" ] || [ ! -r "$d" ]; }; then
		printf 'v1 log=unreadable'
		return 0
	fi
	if [ ! -e "$f" ] && [ ! -e "$f.1" ]; then
		[ -r "${HEIMDALL_NGINX_CONF:-/etc/nginx/nginx.conf}" ] || return 0
		printf 'v1 log=none'
		return 0
	fi
	for x in "$f" "$f.1"; do
		if [ -e "$x" ] && [ ! -r "$x" ]; then
			printf 'v1 log=unreadable'
			return 0
		fi
	done
	now=${HEIMDALL_NOW:-}
	case $now in '' | *[!0-9]*) now=$(date +%s) ;; esac
	# The log's times are local, like date's: compared as text.
	cut=$(date -d "@$((now - 86400))" +%Y-%m-%dT%H:%M:%S 2>/dev/null) || cut=
	{
		if [ -r "$f.1" ]; then cat "$f.1"; fi
		if [ -r "$f" ]; then cat "$f"; fi
	} | tail -n 500000 | awk -v cut="$cut" '
		function clean(v) { return (v ~ /^[A-Za-z0-9._-]+$/ && length(v) <= 100) ? v : "other" }
		NF >= 5 && substr($1, 1, 19) >= cut && $3 != "-" && $3 != "" {
			n++
			c["proto " clean($3)]++
			c["cipher " clean($4)]++
			c["group " ($5 == "" || $5 == "-" ? "unknown" : clean($5))]++
			if ($3 == "TLSv1" || $3 == "TLSv1.1") c["old " clean($2)]++
		}
		END {
			print "n", "-", n + 0
			for (k in c) print k, c[k]
		}' | sort -k1,1 -k3,3nr | awk '
		$1 == "n" { total = $3; next }
		cnt[$1] < 12 { cnt[$1]++; list[$1] = list[$1] (list[$1] == "" ? "" : ",") $2 ":" $3 }
		END {
			printf "v1 log=ok n=%d", total
			split("proto cipher group old", ks, " ")
			for (i = 1; i <= 4; i++) if (list[ks[i]] != "") printf " %s=%s", ks[i], list[ks[i]]
		}'
}

# ── Site branches (sent as X-Heimdall-Site-Branches) ───────────────────────
# Each site's checked-out branch, for the hand-off's choice of where a pull
# request goes. Read from the site's .git/HEAD and nothing else: git is
# never run, and no other file in .git is opened. Only paths inside the
# site's own tree are followed: the app root, or for a release layout
# (<base>/current, <base>/releases/<n>) the base directory. A site with no
# readable HEAD, as is common with zero-downtime deploys whose releases
# keep no .git, is simply left out. HEIMDALL_DETECT_REPOS=0 turns this off
# too.

# phys_dir DIR: DIR's physical path (every symlink resolved), or nothing.
phys_dir() { (cd -P "$1" 2>/dev/null && pwd -P); }

# within PATH TREE: PATH is TREE or inside it (both physical).
within() {
	case $1 in
	"$2" | "$2"/*) return 0 ;;
	esac
	return 1
}

# valid_branch NAME: a branch name of refname-safe characters only, the
# same rule as the hub's handoff.ValidBranch.
valid_branch() {
	[ ${#1} -ge 1 ] && [ ${#1} -le 200 ] || return 1
	case $1 in
	*[!A-Za-z0-9._/-]* | -* | /* | .* | */ | *. | *.lock | *..* | *//* | */.* | */-*) return 1 ;;
	esac
	return 0
}

# head_ref FILE: "branch:<name>" or "commit:<sha>" from a HEAD file, or
# nothing (a missing, symlinked, oversized or malformed one).
head_ref() {
	if [ ! -f "$1" ] || [ -L "$1" ] || [ ! -r "$1" ]; then return 1; fi
	[ "$(wc -c <"$1" 2>/dev/null || echo 99999)" -le 512 ] || return 1
	line=$(awk 'NR == 1 { sub(/[ \t\r]+$/, ""); print; exit }' "$1" 2>/dev/null) || return 1
	case $line in
	"ref: refs/heads/"*)
		b=${line#ref: refs/heads/}
		valid_branch "$b" || return 1
		printf 'branch:%s' "$b"
		return 0
		;;
	esac
	case ${#line} in 40 | 64) ;; *) return 1 ;; esac
	case $line in *[!0-9a-f]*) return 1 ;; esac
	printf 'commit:%s' "$line"
}

# git_head GIT TREE: the HEAD of the repository at GIT (a .git directory,
# or a .git file holding "gitdir: <path>", as worktrees and submodules
# use), only if that repository is inside TREE.
git_head() {
	if [ -d "$1" ]; then
		gd=$(phys_dir "$1") || return 1
	elif [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ]; then
		[ "$(wc -c <"$1" 2>/dev/null || echo 99999)" -le 1024 ] || return 1
		p=$(awk 'NR == 1 { if (sub(/^gitdir:[ \t]*/, "")) { sub(/[ \t\r]+$/, ""); print } exit }' "$1" 2>/dev/null)
		case $p in
		'') return 1 ;;
		/*) ;;
		*) p=${1%/*}/$p ;;
		esac
		gd=$(phys_dir "$p") || return 1
	else
		return 1
	fi
	if [ -z "$gd" ] || ! within "$gd" "$2"; then return 1; fi
	head_ref "$gd/HEAD"
}

# site_branch ROOT: the site's "branch:<name>" or "commit:<sha>", or
# nothing. Looks, in order, in the app root's .git (through the root's
# symlinks, as long as they stay in the site's tree), then for a release
# layout in <base>/.git beside releases/.
site_branch() {
	base=
	case $1 in
	*/current) base=${1%/current} ;;
	*/releases/*) base=${1%/releases/*} ;;
	esac
	tree=$(phys_dir "${base:-$1}") || return 1
	root=$(phys_dir "$1") || return 1
	# current -> somewhere outside the site: don't follow it.
	if [ -z "$tree" ] || [ -z "$root" ] || ! within "$root" "$tree"; then return 1; fi
	if git_head "$root/.git" "$tree"; then return 0; fi
	[ -n "$base" ] || return 1
	git_head "$tree/.git" "$tree"
}

# ── PHP in use (sent as X-Heimdall-PHP) ────────────────────────────────────

# php_state: the X-Heimdall-PHP value, "v2 cli=<x.y> fpm=<x.y>,...", with
# "-" for none. cli is the version the command line's php runs (where
# /usr/bin/php leads; the alternatives link on Debian and Ubuntu), fpm the
# versions whose PHP-FPM is running: a master process, a pool's socket in
# /run/php, or a /run/php pid file whose process exists (many hosts write
# no pid file). "v2" tells the hub fpm is complete, so it may call a
# version nothing runs unused. With the sites' FastCGI sockets, the hub
# can tell an installed PHP version nothing uses. Read-only; never fails
# the push. HEIMDALL_PROC and HEIMDALL_RUN_PHP are for tests.
php_state() {
	cli=-
	t=$(readlink -f /usr/bin/php 2>/dev/null) || t=
	case ${t##*/} in
	php[5-9].[0-9] | php[5-9].[0-9][0-9]) cli=${t##*/php} ;;
	esac
	proc=${HEIMDALL_PROC:-/proc}
	run=${HEIMDALL_RUN_PHP:-/run/php}
	fpm=
	for v in $(
		for f in "$run"/php*-fpm.pid; do
			[ -r "$f" ] || continue
			pid=$(tr -cd 0-9 <"$f" 2>/dev/null | cut -c1-10)
			if [ -n "$pid" ] && [ -d "$proc/$pid" ]; then
				w=${f##*/php}
				printf '%s\n' "${w%-fpm.pid}"
			fi
		done
		# A pool's socket: php8.1-fpm.sock, php8.1-fpm-acme.sock.
		for f in "$run"/php*-fpm*.sock; do
			[ -S "$f" ] || continue
			w=${f##*/php}
			printf '%s\n' "${w%%-fpm*}"
		done
		# A master process retitles itself:
		# "php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)".
		cat "$proc"/[0-9]*/cmdline 2>/dev/null | tr '\000' '\n' |
			sed -n 's|^php-fpm[0-9.]*: master process (/etc/php/\([5-9]\.[0-9][0-9]*\)/fpm/.*|\1|p'
	); do
		case $v in [5-9].[0-9] | [5-9].[0-9][0-9]) ;; *) continue ;; esac
		case ",$fpm," in *",$v,"*) ;; *) fpm=${fpm:+$fpm,}$v ;; esac
	done
	printf 'v2 cli=%s fpm=%s' "$cli" "${fpm:--}"
}

# ── Node.js (sent as X-Heimdall-Node) ──────────────────────────────────────
# Which Node.js binaries the host has, which run, and each site's: so a
# host can keep a Node major per site side by side (/opt/node/<major>,
# nodejs.org's tarballs, next to the distro's or NodeSource's
# /usr/bin/node) and the hub still sees every one. dpkg sees only the
# apt one.
#
#	v1 bin=<path>@<version>@<running> ... site=<root>|<bin>|<requirement> ...
#
# bin: every /opt/node/*/bin/node, /usr/bin/node, and every node binary a
# process runs by absolute path (/proc/*/cmdline, which any user can
# read). <version> comes from the install's include/node/node_version.h,
# or an nvm path's /vX.Y.Z/; "-" when unknown. <running> is 1 when a
# process runs it.
# site: a site with a running node process given a path inside the site
# (its <bin>), or whose .nvmrc, .node-version or package.json engines.node
# says which Node it builds with (<requirement>, spaces as "+"); "-" for
# either when unknown. Most PHP sites only build with Node, so their
# requirement is all there is. Reads those three files in each site and
# nothing else. HEIMDALL_PROC, HEIMDALL_NODE_OPT and HEIMDALL_NODE_USR are
# for tests.

# node_version_h PREFIX: x.y.z from PREFIX/include/node/node_version.h.
node_version_h() {
	[ -r "$1/include/node/node_version.h" ] || return 1
	awk '$1 == "#define" && $2 ~ /^NODE_(MAJOR|MINOR|PATCH)_VERSION$/ && $3 ~ /^[0-9]+$/ { v[$2] = $3 }
		END {
			if (!("NODE_MAJOR_VERSION" in v) || !("NODE_MINOR_VERSION" in v) || !("NODE_PATCH_VERSION" in v)) exit 1
			printf "%s.%s.%s", v["NODE_MAJOR_VERSION"], v["NODE_MINOR_VERSION"], v["NODE_PATCH_VERSION"]
		}' "$1/include/node/node_version.h"
}

# node_bin_version BIN: BIN's version, or "-".
node_bin_version() {
	case $1 in
	*/.nvm/versions/node/v[0-9]*/bin/node)
		v=${1%/bin/node}
		v=${v##*/v}
		case $v in *[!0-9.]* | '') ;; *) printf '%s' "$v" && return ;; esac
		;;
	esac
	p=${1%/*}
	node_version_h "${p%/*}" || printf -
}

# node_procs: "<bin>" then "<bin>\t<arg>" for each absolute argument, per
# process whose argv0 is an absolute path to node or nodejs.
node_procs() {
	proc=${HEIMDALL_PROC:-/proc}
	grep -l node "$proc"/[0-9]*/cmdline 2>/dev/null | while IFS= read -r f; do
		tr '\000' '\n' 2>/dev/null <"$f" | awk -v tab='	' '
			NR == 1 { if ($0 !~ /^\/[^ \t,|@]*\/(node|nodejs)$/) exit; bin = $0; print bin; next }
			/^\// { print bin tab $0 }'
	done
}

# node_requirement ROOT: the Node the site builds with, or nothing.
node_requirement() {
	r=
	for f in .nvmrc .node-version; do
		if [ -f "$1/$f" ] && [ -r "$1/$f" ]; then
			r=$(head -n 1 "$1/$f" 2>/dev/null | head -c 200)
			[ -n "$r" ] && break
		fi
	done
	if [ -z "$r" ] && [ -f "$1/package.json" ] && [ -r "$1/package.json" ]; then
		r=$(head -c 262144 "$1/package.json" 2>/dev/null | tr -d '\r\n' |
			sed -n 's/.*"engines"[[:space:]]*:[[:space:]]*{[^}]*"node"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -c 200)
	fi
	printf '%s' "$r" | tr -cd '0-9A-Za-z./^~<>=|*+ -' | sed 's/^ *//; s/ *$//' | tr ' ' '+' | cut -c1-64
}

node_state() {
	out=v1
	opt=${HEIMDALL_NODE_OPT:-/opt/node}
	usr=${HEIMDALL_NODE_USR:-/usr}
	tmpd=$(mktemp -d) || { printf '%s' "$out"; return; }
	node_procs >"$tmpd/procs"
	cut -f1 "$tmpd/procs" | sort -u >"$tmpd/running"
	{
		for d in "$opt"/*; do
			[ -e "$d/bin/node" ] && printf '%s\n' "$d/bin/node"
		done
		[ -e "$usr/bin/node" ] && printf '%s\n' "$usr/bin/node"
		cat "$tmpd/running"
	} | awk '!seen[$0]++' >"$tmpd/bins"
	while IFS= read -r b; do
		case $b in *[!A-Za-z0-9._~/+-]*) continue ;; esac
		run=0
		grep -qxF "$b" "$tmpd/running" && run=1
		entry="bin=$b@$(node_bin_version "$b")@$run"
		[ $((${#out} + ${#entry} + 1)) -le 4000 ] || break
		out="$out $entry"
	done <"$tmpd/bins"
	sed -n 's/^ *{"root": "\([^"]*\)", "document_root".*/\1/p' >"$tmpd/roots"
	while IFS= read -r root; do
		case $root in /*) ;; *) continue ;; esac
		case $root in *[!A-Za-z0-9._~/+@-]*) continue ;; esac
		phys=$(phys_dir "$root")
		bin=$(awk -F '	' -v r="$root" -v p="$phys" 'NF == 2 {
				a = $2
				if (a == r || index(a, r "/") == 1 || (p != "" && (a == p || index(a, p "/") == 1))) { print $1; exit }
			}' "$tmpd/procs")
		case $bin in '' | *[!A-Za-z0-9._~/+-]*) bin=- ;; esac
		req=$(node_requirement "$root")
		[ "$bin" != - ] || [ -n "$req" ] || continue
		entry="site=$root|$bin|${req:--}"
		[ $((${#out} + ${#entry} + 1)) -le 4000 ] || break
		out="$out $entry"
	done <"$tmpd/roots"
	rm -rf "$tmpd"
	printf '%s' "$out"
}

# apt_state: the X-Heimdall-Apt value, "v1 refreshed=<unix time>", when
# apt's package lists were last refreshed successfully (the stamp apt's
# update hook touches on every successful apt-get update, on Ubuntu and
# wherever update-notifier-common is installed), or "v1 refreshed=-" when
# there's no stamp. Pending updates come from these lists, so the hub can
# tell when they're stale (a refresh failing, or none scheduled). Nothing
# on hosts without apt. HEIMDALL_APT_STAMP is for tests.
apt_state() {
	command -v apt-get >/dev/null 2>&1 || [ -n "${HEIMDALL_APT_STAMP:-}" ] || return 0
	stamp=${HEIMDALL_APT_STAMP:-/var/lib/apt/periodic/update-success-stamp}
	at=
	[ -f "$stamp" ] && at=$(date -r "$stamp" +%s 2>/dev/null | tr -cd 0-9 | cut -c1-12)
	printf 'v1 refreshed=%s' "${at:--}"
}

# livepatch_state: the X-Heimdall-Livepatch value, or nothing where the
# kernel can't take live patches (no /sys/kernel/livepatch):
#
#   v1 applied=1 state=applied version=108.1 support=supported
#      checked=<unix> reboot=kernel fixes=CVE-2026-1234,CVE-2026-2345
#
# applied: a patch is loaded, enabled and not mid-way through being
# applied (/sys/kernel/livepatch/*/enabled and transition). The rest come
# from Canonical's client, which the collector can't run (it's a snap, and
# snaps need privileges the collector doesn't have): install.sh's
# heimdall-livepatch.timer saves its `status --format json` hourly as root
# to /var/lib/heimdall-livepatch/status.json, and checked is that file's
# time. The client's JSON isn't a stable interface, so its fields are read
# by their known names, from the running kernel's entry, and the CVE ids
# by pattern. reboot says what /run/reboot-required.pkgs asks a reboot
# for: "kernel" (only kernel packages), "other", or "-" (none). "-" for
# anything unknown. Read-only. HEIMDALL_LIVEPATCH_SYS,
# HEIMDALL_LIVEPATCH_STATUS and HEIMDALL_REBOOT_PKGS are for tests.
livepatch_state() {
	sys=${HEIMDALL_LIVEPATCH_SYS:-/sys/kernel/livepatch}
	[ -d "$sys" ] || return 0
	applied=0
	for d in "$sys"/*/; do
		[ -r "${d}enabled" ] || continue
		en=$(tr -cd 0-9 <"${d}enabled" 2>/dev/null)
		tr_=$(tr -cd 0-9 <"${d}transition" 2>/dev/null) || tr_=
		if [ "$en" = 1 ] && [ "$tr_" != 1 ]; then applied=1; fi
	done
	state=- version=- support=- checked=- fixes=-
	st=${HEIMDALL_LIVEPATCH_STATUS:-/var/lib/heimdall-livepatch/status.json}
	if [ -f "$st" ] && [ -r "$st" ]; then
		checked=$(date -r "$st" +%s 2>/dev/null | tr -cd 0-9 | cut -c1-12)
		# The running kernel's entry: split the status list at each
		# "kernel" key and keep the one that says "running": true (else
		# the only one).
		entry=$(head -c 200000 "$st" | tr -d '\n' | awk 'BEGIN { RS = "\"kernel\"" } NR > 1 { n++; last = $0; if ($0 ~ /"running"[ \t]*:[ \t]*true/) { run = $0 } } END { if (run != "") print run; else if (n == 1) print last }')
		field() { printf '%s' "$entry" | grep -oE "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | head -n 1 | sed 's/.*:[[:space:]]*"//; s/"$//' | tr -cd 'A-Za-z0-9._-' | cut -c1-40; }
		v=$(field patchState); state=${v:--}
		v=$(field version); version=${v:--}
		v=$(field supported); [ -n "$v" ] || v=$(field support); support=${v:--}
		v=$(printf '%s' "$entry" | grep -oiE 'cve-[0-9]{4}-[0-9]{4,7}' | tr '[:lower:]' '[:upper:]' | sort -u | head -n 300 | tr '\n' ',' | sed 's/,$//')
		fixes=${v:--}
	fi
	reboot=-
	pk=${HEIMDALL_REBOOT_PKGS:-/run/reboot-required.pkgs}
	if [ -s "$pk" ]; then
		reboot=kernel
		if grep -vqE '^(linux-(image|modules|headers|base|signed|generic|virtual|aws|azure|gcp|oracle|kvm|lowlatency|hwe|firmware)[a-z0-9.+~-]*|)$' "$pk" 2>/dev/null; then reboot=other; fi
	fi
	printf 'v1 applied=%s state=%s version=%s support=%s checked=%s reboot=%s fixes=%s' \
		"$applied" "$state" "$version" "$support" "${checked:--}" "$reboot" "$fixes"
}

# ── Release-upgrade leftovers (sent as X-Heimdall-Release) ─────────────────

# Ubuntu and Debian release codenames, oldest first, to tell a suite or
# version that names another release from one that names this one.
RELEASE_CODENAMES='jessie stretch buster bullseye bookworm trixie forky duke trusty xenial bionic focal jammy noble oracular plucky questing resolute stonking'

# release_state: the X-Heimdall-Release value, records separated by ";":
#
#   v1 cn=<codename> maps=<readable>/<processes>
#   u=<file>                         a file the release upgrader left behind
#   s=<file>|<uri>|<suite>|<components>   an enabled apt source, per suite
#   o=<package>|<version>|<offered>|<needed by>
#                                    obsolete: no configured source has
#                                    this version; offered is 1 when they
#                                    have the name, needed by the installed
#                                    packages depending on it (see below)
#   b=<package>|<version>|<suites>   offered only by suites naming another
#                                    release (or oldstable)
#   p=<pid>|<unit>|<command>|<library>|<package>
#                                    a process mapping a library one of the
#                                    o= or b= packages ships
#
# Read-only and unprivileged, so only processes this user may read are
# looked at: maps says how many that was. The hub decides which sources
# and packages are left over from an older release. HEIMDALL_APT_DIR,
# HEIMDALL_APT_LIST, HEIMDALL_APT_LISTS, HEIMDALL_DPKG_INFO,
# HEIMDALL_DPKG_STATUS and HEIMDALL_PROC are for tests.
release_state() {
	apt=${HEIMDALL_APT_DIR:-/etc/apt}
	info=${HEIMDALL_DPKG_INFO:-/var/lib/dpkg/info}
	status=${HEIMDALL_DPKG_STATUS:-/var/lib/dpkg/status}
	lists=${HEIMDALL_APT_LISTS:-/var/lib/apt/lists}
	proc=${HEIMDALL_PROC:-/proc}
	cn=$(os_value VERSION_CODENAME | tr -cd 'a-z0-9')
	[ -n "$cn" ] || return 0
	if [ -n "${HEIMDALL_APT_LIST:-}" ]; then
		list=$(cat "$HEIMDALL_APT_LIST")
	elif have apt; then
		list=$(apt list --installed 2>/dev/null) || return 0
	else
		return 0
	fi
	rtmp=$(mktemp -d)
	# Upgrader leftovers: sources.list.distUpgrade, foo.list.save…
	for f in "$apt"/*.distUpgrade "$apt"/*.save "$apt"/sources.list.d/*.distUpgrade "$apt"/sources.list.d/*.save; do
		[ -e "$f" ] && printf 'u=%s\n' "${f#"$apt"/}"
	done | head -n 10 >"$rtmp/upg"
	# Enabled sources: one-line .list files and deb822 .sources files.
	for f in "$apt"/sources.list "$apt"/sources.list.d/*.list; do
		[ -r "$f" ] || continue
		sed -e 's/#.*//' -e 's/\[[^]]*\]//g' "$f" | awk -v f="${f#"$apt"/}" '
			$1 == "deb" && NF >= 3 { c = ""; for (i = 4; i <= NF; i++) c = c (c == "" ? "" : ",") $i; print "s=" f "|" $2 "|" $3 "|" c }'
	done >"$rtmp/out"
	for f in "$apt"/sources.list.d/*.sources; do
		[ -r "$f" ] || continue
		awk -v f="${f#"$apt"/}" '
			function flush(   i, j, nu, ns) {
				if (types ~ /(^| )deb( |$)/ && tolower(enabled) != "no") {
					nu = split(uris, u, " "); ns = split(suites, s, " ")
					for (i = 1; i <= nu; i++) for (j = 1; j <= ns; j++) print "s=" f "|" u[i] "|" s[j] "|" comps
				}
				types = uris = suites = comps = enabled = ""
			}
			/^[ \t]*$/ { flush(); next }
			/^#/ { next }
			/^[A-Za-z-]+:/ {
				k = tolower(substr($0, 1, index($0, ":") - 1)); v = substr($0, index($0, ":") + 1)
				gsub(/^[ \t]+|[ \t]+$/, "", v); gsub(/[ \t]+/, " ", v)
				if (k == "types") types = v; else if (k == "uris") uris = v; else if (k == "suites") suites = v
				else if (k == "enabled") enabled = v; else if (k == "components") { comps = v; gsub(/ /, ",", comps) }
			}
			END { flush() }' "$f"
	done >>"$rtmp/out"
	# Obsolete packages, and those only suites of another release offer.
	printf '%s\n' "$list" | awk -v cn="$cn" -v names="$RELEASE_CODENAMES" '
		BEGIN { n = split(names, a, " "); for (i = 1; i <= n; i++) if (a[i] != cn) other[a[i]] = 1 }
		index($1, "/") == 0 || NF < 3 { next }
		{
			name = substr($1, 1, index($1, "/") - 1); ns = split(substr($1, index($1, "/") + 1), s, ",")
			if (name ~ /^linux-/) next # old kernels have their own removal
			mine = 0; theirs = 0; suites = ""
			for (i = 1; i <= ns; i++) {
				if (s[i] == "now") continue
				suites = suites (suites == "" ? "" : ",") s[i]
				nt = split(s[i], t, /[-_\/]/)
				for (j = 1; j <= nt; j++) { if (t[j] == cn) mine = 1; if (t[j] in other || t[j] == "oldstable") theirs = 1 }
			}
			if (suites == "" && $0 ~ /[[,]local[],]/) print "o=" name "|" $2
			else if (theirs && !mine) print "b=" name "|" $2 "|" suites
		}' | head -n 300 >"$rtmp/pkgs"
	# For each obsolete package, from apt's lists and dpkg's status file
	# (both world-readable): whether this release's sources offer a
	# package by that name (1: replace it with their build), and the
	# installed packages that need it (Depends or Pre-Depends on it, or on
	# a name it Provides), at most 6 and then +<more>. Without the status
	# file, o= keeps its two fields: what needs it isn't known.
	if grep -q '^o=' "$rtmp/pkgs" && [ -r "$status" ]; then
		sed -n 's/^o=\([^|]*\)|.*/\1/p' "$rtmp/pkgs" >"$rtmp/obs"
		for f in "$lists"/*_Packages; do
			[ -r "$f" ] || continue
			awk 'NR == FNR { o[$1] = 1; next } /^Package:/ && ($2 in o) { print $2 }' "$rtmp/obs" "$f"
		done | LC_ALL=C sort -u >"$rtmp/offered"
		awk -v obs="$rtmp/obs" -v off="$rtmp/offered" -v pkgs="$rtmp/pkgs" '
			function flush(   n, i, d) {
				if (pkg != "" && status ~ / installed$/) {
					order[++np] = pkg; deps[pkg] = dep
					if (pkg in o) {
						n = split(prov, pv, ",")
						for (i = 1; i <= n; i++) { d = pv[i]; gsub(/\([^)]*\)|[ \t]/, "", d); sub(/:.*/, "", d); if (d != "") virt[d] = virt[d] " " pkg }
					}
				}
				pkg = status = dep = prov = field = ""
			}
			function add(d, p) {
				if ((d, p) in seen) return
				seen[d, p] = 1
				if (++cnt[d] <= 6) need[d] = need[d] (need[d] == "" ? "" : ",") p
			}
			BEGIN {
				while ((getline l < obs) > 0) o[l] = 1
				while ((getline l < off) > 0) offered[l] = 1
			}
			/^$/ { flush(); next }
			/^[ \t]/ { if (field == "dep") dep = dep " " $0; else if (field == "prov") prov = prov " " $0; next }
			/^Package:/ { pkg = $2; field = ""; next }
			/^Status:/ { status = $0; field = ""; next }
			/^(Pre-)?Depends:/ { sub(/^[^:]*:/, ""); dep = dep "," $0; field = "dep"; next }
			/^Provides:/ { sub(/^[^:]*:/, ""); prov = prov "," $0; field = "prov"; next }
			{ field = "" }
			END {
				flush()
				for (k = 1; k <= np; k++) {
					p = order[k]; n = split(deps[p], ds, /[,|]/)
					for (i = 1; i <= n; i++) {
						d = ds[i]; gsub(/\([^)]*\)|[ \t]/, "", d); sub(/:.*/, "", d)
						if (d == "" || d == p) continue
						if (d in o) add(d, p)
						if (d in virt) { m = split(virt[d], vs, " "); for (j = 1; j <= m; j++) if (vs[j] != p) add(vs[j], p) }
					}
				}
				while ((getline l < pkgs) > 0) {
					if (l !~ /^o=/) { print l; continue }
					name = substr(l, 3, index(l, "|") - 3)
					more = cnt[name] > 6 ? ",+" (cnt[name] - 6) : ""
					print l "|" ((name in offered) ? 1 : 0) "|" need[name] more
				}
			}' "$status" >"$rtmp/pkgs2" && mv "$rtmp/pkgs2" "$rtmp/pkgs"
	fi
	# The libraries those packages ship, and the processes mapping them.
	: >"$rtmp/libs"
	sed -n 's/^[ob]=\([^|]*\)|.*/\1/p' "$rtmp/pkgs" | while read -r p; do
		for l in "$info/$p.list" "$info/$p":*.list; do
			[ -r "$l" ] || continue
			awk -v p="$p" '/\/lib[^ ]*\.so(\.[0-9]+)*$/ { sub(/^\/usr\//, "/"); print $0 "\t" p }' "$l"
		done
	done | head -n 2000 >"$rtmp/libs"
	total=0 readable=0
	for d in "$proc"/[0-9]*; do
		[ -e "$d/maps" ] || continue
		total=$((total + 1))
		if true 2>/dev/null <"$d/maps"; then readable=$((readable + 1)); fi
	done
	printf 'v1 cn=%s maps=%s/%s\n' "$cn" "$readable" "$total"
	cat "$rtmp/upg"
	if [ -s "$rtmp/libs" ]; then
		cut -f1 "$rtmp/libs" >"$rtmp/pats"
		grep -H -F -f "$rtmp/pats" "$proc"/[0-9]*/maps 2>/dev/null | awk -v libs="$rtmp/libs" -v proc="$proc" '
			BEGIN { while ((getline line < libs) > 0) { split(line, f, "\t"); pkg[f[1]] = f[2] } }
			{
				file = substr($0, 1, index($0, ":") - 1); pid = file; sub(/\/maps$/, "", pid); sub(/.*\//, "", pid)
				path = $NF; if (path == "(deleted)") path = $(NF - 1)
				sub(/^\/usr\//, "/", path)
				if (!(path in pkg) || (pid SUBSEP path) in seen) next
				seen[pid, path] = 1
				unit = ""; comm = ""
				while ((getline line < (proc "/" pid "/cgroup")) > 0) if (match(line, /[^\/]+\.(service|scope)$/)) unit = substr(line, RSTART)
				close(proc "/" pid "/cgroup")
				if ((getline comm < (proc "/" pid "/comm")) <= 0) comm = ""
				close(proc "/" pid "/comm")
				lib = path; sub(/.*\//, "", lib)
				k = (unit != "" ? unit : comm) SUBSEP lib
				if (k in done || n >= 40) next
				done[k] = 1; n++
				print "p=" pid "|" unit "|" comm "|" lib "|" pkg[path]
			}'
	fi
	head -n 60 "$rtmp/out"
	cat "$rtmp/pkgs"
	rm -rf "$rtmp"
}

# ── Third-party package sources (sent as X-Heimdall-Origins) ──────────────

# apt_origins: the X-Heimdall-Origins value,
#
#   v1 <origin>=<package>,<package>;<origin>=<package>...
#
# the installed packages whose installed version an apt source other than
# the distro's offers, grouped by that source's Origin (its Release file's
# Origin field: "nginx" for nginx.org, "LP-PPA-ondrej-php" for a PPA).
# Their versions aren't the distro's, so the hub doesn't judge them by the
# distro's advisories. The distro's own sources (Origin Ubuntu…, Debian…,
# which covers ESM) are skipped. Read from apt's downloaded lists:
# unprivileged and offline. Prints nothing without apt, and "v1" alone when
# every package is the distro's. At most 6000 characters, cut between
# names. HEIMDALL_APT_LISTS and HEIMDALL_DPKG_INSTALLED (dpkg-query's
# "${db:Status-Abbrev} ${Package} ${Version}" lines) are for tests.
apt_origins() {
	lists=${HEIMDALL_APT_LISTS:-/var/lib/apt/lists}
	[ -d "$lists" ] || return 0
	if [ -n "${HEIMDALL_DPKG_INSTALLED:-}" ]; then
		installed=$(cat "$HEIMDALL_DPKG_INSTALLED")
	elif have dpkg-query; then
		installed=$(dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version}\n' 2>/dev/null) || return 0
	else
		return 0
	fi
	otmp=$(mktemp -d)
	for rel in "$lists"/*_InRelease "$lists"/*_Release; do
		[ -r "$rel" ] || continue
		origin=$(awk '/^Origin:/ { sub(/^Origin:[ \t]*/, ""); print; exit } NR > 80 { exit }' "$rel")
		case $origin in '' | Ubuntu* | Debian*) continue ;; esac
		origin=$(printf '%s' "$origin" | tr -c 'A-Za-z0-9._-' '-' | cut -c1-40)
		prefix=${rel%_InRelease}
		prefix=${prefix%_Release}
		for p in "$prefix"_*Packages; do
			[ -r "$p" ] || continue
			awk -v o="$origin" '/^Package:/ { n = $2 } /^Version:/ { print n " " $2 " " o }' "$p"
		done
	done >"$otmp/offered"
	# Installed packages only ("ii", not "rc": removed, config left).
	printf '%s\n' "$installed" | awk '$1 ~ /^.i/ && NF >= 3 { print $2 " " $3 }' >"$otmp/inst"
	awk 'NR == FNR { inst[$1 " " $2] = 1; next } ($1 " " $2) in inst { print $3 " " $1 }' "$otmp/inst" "$otmp/offered" |
		LC_ALL=C sort -u | awk '
			{
				if ($2 !~ /^[a-z0-9][a-z0-9.+-]*$/) next
				add = ($1 != o) ? (o == "" ? "" : ";") $1 "=" $2 : "," $2
				if (length(s) + length(add) > 5990) exit
				s = s add; o = $1
			}
			END { print "v1" (s == "" ? "" : " " s) }'
	rm -rf "$otmp"
}

# ── nginx configuration (sent as X-Heimdall-Nginx) ─────────────────────────

# nginx_state: the X-Heimdall-Nginx value,
#
#   v1 servers=<n> h2=<n> h3=<n> pp=<0|1> mail=<0|1> resolver=<0|1>
#      mp4=<0|1> restart=<0|1|-|?>;r=<root>|<h2|->;r=...
#
# from nginx's configuration as nginx reads it: nginx.conf, then each file
# its include directives name, in place. servers counts the http server
# blocks, h2 those that speak HTTP/2 (http2 on, inherited from http{}, or
# an http2 listen flag on their address and port, which in nginx turns it
# on for every server there) and h3 those listening for QUIC (HTTP/3). pp,
# mail, resolver and mp4 say whether any listen takes the PROXY protocol,
# a mail{} block exists, a resolver is set, and mp4 is on: the parts of
# nginx some advisories are about. Each r= is a server block with a root,
# and whether it speaks HTTP/2. restart says whether the running nginx
# started before its binary was installed: an upgrade that wasn't followed
# by a restart, so the old code still runs ("-" when nginx isn't running,
# "?" when it can't tell). Reads files only; never runs nginx. Prints
# "none" without /etc/nginx/nginx.conf, so the hub forgets what it had.
# HEIMDALL_NGINX_CONF, HEIMDALL_NGINX_BIN and HEIMDALL_PROC are for tests.
nginx_state() {
	conf=${HEIMDALL_NGINX_CONF:-/etc/nginx/nginx.conf}
	if [ ! -r "$conf" ]; then
		echo none
		return 0
	fi
	proc=${HEIMDALL_PROC:-/proc}
	out=$(awk -v dir="$(dirname "$conf")" -v main="$conf" "$AWK_SITE_LIB"'
		function expand(file, depth,   line, t, n, i) {
			if (depth > 8 || nfiles >= 300 || (file in opened)) return
			opened[file] = 1; nfiles++
			while ((getline line < file) > 0) {
				sub(/#.*/, "", line)
				gsub(/[{};]/, " & ", line)
				n = split(line, t, /[ \t\r]+/)
				for (i = 1; i <= n; i++) if (t[i] != "") tok(t[i], depth)
			}
			close(file); delete opened[file]
		}
		# include PATTERN: each file it matches, relative to nginx.conf.
		# Only plain path characters reach the shell.
		function include(pat, depth,   cmd, f, files, n, i) {
			gsub(/["\047]/, "", pat)
			if (pat !~ /^[A-Za-z0-9._\/*?@+-]+$/) return
			if (pat !~ /^\//) pat = dir "/" pat
			cmd = "for f in " pat "; do [ -f \"$f\" ] && [ -r \"$f\" ] && printf \"%s\\n\" \"$f\"; done"
			n = 0
			while ((cmd | getline f) > 0) files[++n] = f
			close(cmd)
			for (i = 1; i <= n; i++) expand(files[i], depth + 1)
		}
		function tok(x, depth,   pat) {
			if (x == ";") {
				if (ns >= 2 && st[1] == "include") { pat = st[2]; ns = 0; include(pat, depth); return }
				if (ns > 0) stmt()
				ns = 0
			} else if (x == "{") {
				blk[++bd] = st[1]
				if (st[1] == "server" && inhttp() && !insrv) {
					insrv = bd; sh2 = ""; sh3 = ""; slh2 = 0; squic = 0; sports = ""; root = ""
				}
				if (st[1] == "http" && bd == 1) httpd = 1
				if (st[1] == "mail") mail = 1
				ns = 0
			} else if (x == "}") {
				if (insrv && bd == insrv) endserver()
				if (bd > 0) bd--
				ns = 0
			} else st[++ns] = x
		}
		function inhttp(   i) { for (i = 1; i <= bd; i++) if (blk[i] == "http") return 1; return 0 }
		function port(a) { sub(/^.*:/, "", a); return (a ~ /^[0-9]+$/) ? a : (a ~ /^unix/ ? "" : "80") }
		function stmt(   d, k, p, v) {
			d = st[1]
			if (d == "resolver") resolver = 1
			if (d == "mp4") mp4 = 1
			if (d == "pid" && bd == 0) pidfile = st[2]
			if (d == "http2" && ns >= 2) {
				if (insrv) sh2 = st[2]
				else if (bd == 1 && blk[1] == "http") hh2 = st[2]
			}
			if (d == "http3" && ns >= 2 && insrv) sh3 = st[2]
			if (d == "listen") {
				p = port(st[2])
				for (k = 3; k <= ns; k++) {
					if (st[k] == "proxy_protocol") pp = 1
					if (insrv && st[k] == "http2") { slh2 = 1; if (p != "") h2port[p] = 1 }
					if (insrv && st[k] == "quic") squic = 1
				}
				if (insrv && p != "") sports = sports " " p
			}
			if (d == "root" && insrv && ns >= 2 && (root == "" || bd == insrv)) {
				v = st[2]; gsub(/["\047]/, "", v); sub(/\/+$/, "", v)
				if (validpath(v)) root = v
			}
		}
		function endserver() {
			nsrv++
			S_h2[nsrv] = sh2; S_h3[nsrv] = sh3; S_lh2[nsrv] = slh2; S_quic[nsrv] = squic
			S_ports[nsrv] = sports; S_root[nsrv] = root
			insrv = 0
		}
		BEGIN {
			expand(main, 0)
			h2 = 0; h3 = 0; recs = ""
			for (i = 1; i <= nsrv; i++) {
				on = (S_h2[i] == "on") || (S_h2[i] == "" && hh2 == "on") || S_lh2[i]
				np = split(S_ports[i], ps, " ")
				for (j = 1; j <= np; j++) if (ps[j] in h2port) on = 1
				if (on) h2++
				if (S_quic[i] && S_h3[i] != "off") h3++
				if (S_root[i] != "" && length(recs) < 3000) recs = recs ";r=" S_root[i] "|" (on ? "h2" : "-")
			}
			printf "v1 servers=%d h2=%d h3=%d pp=%d mail=%d resolver=%d mp4=%d%s\n", nsrv, h2, h3, pp, mail, resolver, mp4, recs
			gsub(/["\047;]/, "", pidfile)
			print (pidfile == "" ? "/run/nginx.pid" : pidfile)
		}') || return 0
	line=$(printf '%s\n' "$out" | sed -n 1p)
	pidfile=$(printf '%s\n' "$out" | sed -n 2p)
	[ -n "$line" ] || return 0
	# Did the running master start before its binary was installed? A
	# file's ctime is when dpkg/rpm put it in place; a process's start is in
	# /proc/PID/stat (clock ticks since boot, field 22), world-readable.
	restart='-'
	[ -r "$pidfile" ] || pidfile=/var/run/nginx.pid
	pid=$(head -c 16 "$pidfile" 2>/dev/null | tr -cd '0-9')
	if [ -n "$pid" ] && [ -r "$proc/$pid/stat" ]; then
		restart='?'
		bin=${HEIMDALL_NGINX_BIN:-$(command -v nginx 2>/dev/null || echo /usr/sbin/nginx)}
		ticks=$(sed 's/^.*) //' "$proc/$pid/stat" | awk '{ print $20 }')
		btime=$(awk '/^btime / { print $2 }' "$proc/stat" 2>/dev/null)
		hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
		installed=$(stat -c %Z "$bin" 2>/dev/null)
		case "$ticks$btime$hz$installed" in
		*[!0-9]* | '') ;;
		*) if [ $((btime + ticks / hz + 2)) -lt "$installed" ]; then restart=1; else restart=0; fi ;;
		esac
	fi
	line=$(printf '%s\n' "$line" | sed "s/;/ restart=$restart;/; t; s/\$/ restart=$restart/")
	printf '%s\n' "$line"
}

# ── SSH server settings (sent as X-Heimdall-SSH) ───────────────────────────

# ssh_state: the X-Heimdall-SSH value,
#
#   v1 src=<g|files|unreadable|none> port=<p>,... listen=<addr>,...
#      password=<yes|no|?> kbd=<yes|no|?> pam=<yes|no|?> root=<value|?>
#
# from sshd's effective settings (`sshd -G`, which OpenSSH 9.6 and later
# run unprivileged) or, failing that, from reading sshd_config and the
# files it includes; listen is the addresses something listens on at
# those ports (/proc/net/tcp*, "-" for none). With the config unreadable
# (root-only on Rocky), port 22 is assumed. It says what sshd allows, not
# whether the network (a cloud firewall) lets anyone reach it.
# HEIMDALL_SSHD, HEIMDALL_SSHD_CONFIG and HEIMDALL_PROC_NET are for tests.
ssh_state() {
	cfg=${HEIMDALL_SSHD_CONFIG:-/etc/ssh/sshd_config}
	sshd=${HEIMDALL_SSHD:-$(command -v sshd 2>/dev/null || true)}
	src=none conf=
	if [ -n "$sshd" ] && [ -x "$sshd" ] &&
		conf=$("$sshd" -G -f "$cfg" 2>/dev/null) && printf '%s\n' "$conf" | grep -q '^port '; then
		src=g
	elif [ -r "$cfg" ]; then
		src=files conf=$(ssh_config_files "$cfg" | ssh_config_merge)
	elif [ -e "$cfg" ] || { [ -n "$sshd" ] && [ -x "$sshd" ]; }; then
		src=unreadable conf='port 22'
	fi
	[ "$src" != none ] || { echo 'v1 src=none'; return 0; }
	printf '%s\n' "$conf" | awk -v src="$src" -v net="${HEIMDALL_PROC_NET:-/proc/net}" '
		function hex(h,   i, n) { n = 0; h = toupper(h); for (i = 1; i <= length(h); i++) n = n * 16 + index("0123456789ABCDEF", substr(h, i, 1)) - 1; return n }
		function yn(v) { return v == "yes" || v == "no" ? v : "?" }
		$1 == "port" && $2 ~ /^[0-9]+$/ && !(($2 + 0) in want) { want[$2 + 0] = 1; ports = ports (ports == "" ? "" : ",") ($2 + 0) }
		$1 == "passwordauthentication" { pw = $2 }
		$1 == "kbdinteractiveauthentication" || $1 == "challengeresponseauthentication" { if (kbd == "") kbd = $2 }
		$1 == "usepam" { pam = $2 }
		$1 == "permitrootlogin" { root = ($2 == "without-password" ? "prohibit-password" : $2) }
		END {
			if (ports == "") { ports = "22"; want[22] = 1 }
			n = 0
			# IPv4: one little-endian word. IPv6: four of them.
			while ((getline line < (net "/tcp")) > 0) {
				split(line, f, " ")
				if (f[4] != "0A" || split(f[2], a, ":") != 2 || length(a[1]) != 8 || !(hex(a[2]) in want)) continue
				ip = hex(substr(a[1], 7, 2)) "." hex(substr(a[1], 5, 2)) "." hex(substr(a[1], 3, 2)) "." hex(substr(a[1], 1, 2))
				if (!(ip in seen) && n < 8) { seen[ip] = 1; out = out (n++ ? "," : "") ip }
			}
			while ((getline line < (net "/tcp6")) > 0) {
				split(line, f, " ")
				if (f[4] != "0A" || split(f[2], a, ":") != 2 || length(a[1]) != 32 || !(hex(a[2]) in want)) continue
				ip = ""
				for (w = 0; w < 4; w++) {
					x = substr(a[1], w * 8 + 1, 8); b = substr(x, 7, 2) substr(x, 5, 2) substr(x, 3, 2) substr(x, 1, 2)
					ip = ip (w ? ":" : "") sprintf("%x:%x", hex(substr(b, 1, 4)), hex(substr(b, 5, 4)))
				}
				if (!(ip in seen) && n < 8) { seen[ip] = 1; out = out (n++ ? "," : "") ip }
			}
			if (src == "unreadable") { pw = "?"; kbd = "?"; pam = "?"; root = "?" }
			if (root !~ /^(yes|no|prohibit-password|forced-commands-only)$/) root = "?"
			printf "v1 src=%s port=%s listen=%s password=%s kbd=%s pam=%s root=%s", src, ports, (out == "" ? "-" : out), yn(pw), yn(kbd), yn(pam), root
		}'
}

# ssh_config_files CONFIG: CONFIG with the files its Include lines name
# spliced in where they stand (one level, as Debian and Ubuntu use it),
# each followed by "#end" since a Match block ends with its file.
ssh_config_files() {
	dir=${1%/*}
	while IFS= read -r line || [ -n "$line" ]; do
		case $line in
		[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]* | [Ii][Nn][Cc][Ll][Uu][Dd][Ee]=*)
			# Globs expand only after a relative one is put under $dir.
			set -f
			pats=$(printf '%s\n' "${line#????????}" | tr '=' ' ')
			for pat in $pats; do
				case $pat in /*) ;; *) pat=$dir/$pat ;; esac
				set +f
				for f in $pat; do
					if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
					grep -iv '^[[:space:]]*include[[:space:]=]' "$f" 2>/dev/null || true
					echo '#end'
				done
				set -f
			done
			set +f
			;;
		*) printf '%s\n' "$line" ;;
		esac
	done <"$1"
}

# ssh_config_merge: sshd_config lines on stdin as `sshd -G` would print the
# keywords ssh_state reads: lower-case, the first value of each winning
# (every Port counts), Match blocks skipped, and sshd's defaults for the
# rest.
ssh_config_merge() {
	awk '
		$1 == "#end" { inmatch = 0; next }
		{ sub(/#.*/, ""); sub(/=/, " "); if (NF < 2) next; k = tolower($1); v = tolower($2) }
		k == "match" { inmatch = (v != "all"); next }
		inmatch { next }
		k == "port" { ports[++np] = v; next }
		k == "challengeresponseauthentication" { k = "kbdinteractiveauthentication" }
		!(k in val) { val[k] = v }
		END {
			if (np == 0) ports[++np] = 22
			for (i = 1; i <= np; i++) print "port " ports[i]
			d["passwordauthentication"] = "yes"; d["kbdinteractiveauthentication"] = "yes"
			d["usepam"] = "no"; d["permitrootlogin"] = "prohibit-password"
			for (k in d) print k " " (k in val ? val[k] : d[k])
		}'
}

# site_branches: the X-Heimdall-Site-Branches value for the sites in a
# snapshot on stdin, "v1 <root> <ref>,..." (just "v1" when none are
# known), at most about 4 KB.
site_branches() {
	out=v1
	if [ "${HEIMDALL_DETECT_REPOS:-1}" = 0 ]; then
		printf '%s' "$out"
		return
	fi
	sed -n 's/^ *{"root": "\([^"]*\)", "document_root".*/\1/p' | {
		while IFS= read -r r; do
			ref=$(site_branch "$r") || continue
			entry="$r $ref"
			[ $((${#out} + ${#entry} + 1)) -le 4000 ] || break
			if [ "$out" = v1 ]; then out="v1 $entry"; else out="$out,$entry"; fi
		done
		printf '%s' "$out"
	}
}

# ── Snapshot ────────────────────────────────────────────────────────────────

self_sha256() {
	# When piped into `sh -s`, $0 is the shell itself and there is no file.
	case $0 in sh | -sh | */sh | dash | */dash | bash | */bash | ash | */ash) return 1 ;; esac
	[ -f "$0" ] && [ -r "$0" ] && have sha256sum || return 1
	sha256sum <"$0" | awk '{ print $1 }'
}

snapshot() {
	pm=$(detect_package_manager)

	sha=$(self_sha256) || { sha=; unavailable collector_sha256; }

	uptime=0
	if [ -r /proc/uptime ]; then
		uptime=$(awk '{ printf "%d", $1 }' /proc/uptime)
	else
		unavailable uptime
	fi

	reboot=null
	case $pm in
	dpkg | rpm | apk | pacman) reboot=$("reboot_$pm") || reboot=null ;;
	esac
	[ "$reboot" != null ] || unavailable reboot_required

	packages=
	case $pm in
	dpkg | rpm | apk | pacman) packages=$("packages_$pm" | tsv_to_json name version arch source_name source_version) ;;
	esac
	[ -n "$packages" ] || unavailable packages

	updates=
	case $pm in
	dpkg | rpm | apk | pacman)
		if tsv=$("updates_$pm"); then
			updates=$(printf '%s\n' "$tsv" | tsv_to_json name arch version security)
		else
			unavailable updates
		fi
		;;
	*) unavailable updates ;;
	esac
	# Packages unavailable implies updates are meaningless too.
	if [ -z "$packages" ] && [ -n "$updates" ]; then updates=; unavailable updates; fi

	sites=$(sites_json)
	containers=$(containers_json) || { containers=; unavailable containers; }
	lockfiles=$(lockfiles_json)

	# shellcheck disable=SC2086 # word splitting is intended
	unavail=$(printf '%s\n' $UNAVAILABLE | awk 'NF && !seen[$0]++ { printf "%s\"%s\"", (n++ ? ", " : ""), $0 }')
	[ "$pm" != none ] || pm=

	cat <<EOF
{
  "format": "$FORMAT",
  "collector": { "version": "$VERSION", "sha256": "$sha" },
  "collected_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "os": {
    "id": "$(clean "$(os_value ID)")",
    "id_like": "$(clean "$(os_value ID_LIKE)")",
    "version_id": "$(clean "$(os_value VERSION_ID)")",
    "version_codename": "$(clean "$(os_value VERSION_CODENAME)")",
    "pretty_name": "$(clean "$(os_value PRETTY_NAME)")"
  },
  "kernel": { "release": "$(clean "$(uname -r)")", "arch": "$(clean "$(uname -m)")" },
  "uptime_seconds": $uptime,
  "reboot_required": $reboot,
  "package_manager": "$pm",
  "packages": [$packages],
  "updates": [$updates],
  "unavailable": [$unavail],
  "sites": [$sites],
  "containers": [$containers],
  "lockfiles": [$lockfiles]
}
EOF
}

# ── Privilege watch (opt-in, install.sh --watch-privilege) ─────────────────
# Recent privileged-access events (time and kind, plus the username and
# source only with --watch-privilege-users), whether the PAM hook is intact,
# and what it records, as curl
# config header lines. Headers, not snapshot fields, so collectors and hubs
# of different versions still accept each other. Nothing is kept here: the
# last 7 days are resent each time and the hub dedupes.
privilege_config() {
	hook=/usr/local/lib/heimdall/privilege-hook
	events=/var/lib/heimdall-privilege/events
	files=0 lines=0
	for f in /etc/pam.d/sudo /etc/pam.d/su /etc/pam.d/sshd; do
		[ -f "$f" ] || continue
		files=$((files + 1))
		if grep -Eq '^[[:space:]]*session[[:space:]].*pam_exec\.so.*/usr/local/lib/heimdall/privilege-hook' "$f" 2>/dev/null; then
			lines=$((lines + 1))
		fi
	done
	if [ -x "$hook" ] && [ -f "$events" ] && [ "$files" -gt 0 ] && [ "$lines" -eq "$files" ]; then
		watch=on
	elif [ ! -e "$hook" ] && [ ! -e "$events" ] && [ "$lines" -eq 0 ]; then
		watch=off
	else
		watch=partial
	fi
	echo "header = \"X-Heimdall-Privilege-Watch: $watch\""
	# What the installed hook records: kinds only, the user too
	# (--watch-privilege-users), or the user and source (hooks from 0.4.23).
	if [ -r "$hook" ]; then
		if ! grep -q '^RECORD_USERS=1' "$hook" 2>/dev/null; then
			detail=kinds
		elif grep -q '^source_of()' "$hook" 2>/dev/null; then
			detail=sources
		else
			detail=users
		fi
		echo "header = \"X-Heimdall-Privilege-Detail: $detail\""
	fi
	[ -r "$events" ] || return 0
	now=$(date +%s)
	list=$(awk -v since=$((now - 7 * 86400)) -v now="$now" '
		$1 ~ /^[0-9]+$/ && $1 >= since && $1 <= now + 900 &&
		($2 == "sudo" || $2 == "su" || $2 == "root-ssh") &&
		(NF == 2 || ((NF == 3 || NF == 4) && $3 ~ /^([a-z_][a-z0-9_.-]*|\?)$/ && length($3) <= 32)) &&
		(NF < 4 || ($4 ~ /^([A-Za-z0-9.:-]+|\?)$/ && length($4) <= 64)) {
			# The source goes last: an IPv6 address has colons of its own.
			k = $1 ":" $2 (NF >= 3 ? ":" $3 : "") (NF == 4 && $4 != "-" ? ":" $4 : "")
			if (!(k in seen)) { seen[k] = 1; e[n++] = k } # the hub dedupes these anyway
		}
		END {
			# The newest 200, at most about 8 KB.
			out = ""
			for (i = n - 1; i >= 0 && i >= n - 200; i--) {
				if (length(out) + length(e[i]) > 8000) break
				out = (out == "" ? e[i] : e[i] "," out)
			}
			print out
		}' "$events" 2>/dev/null) || return 0
	[ -z "$list" ] || echo "header = \"X-Heimdall-Privilege: v1 $list\""
}

# ── Login watch (opt-in, install.sh --watch-logins) ─────────────────────────
# Failed SSH logins per source address for today and yesterday (UTC), as
# counted by the root-run login-watch before this push, sent as one header
# line (docs/failed-logins.md):
#
#   v1 <source> <updated> <day>:<failures>:<addresses>[=<entry>,...] ...
#   entry: <failures>:<usernames>:<first>:<last>:<succeeded>:<ip>
#
# first and last are seconds into the day; the address goes last since an
# IPv6 one has colons. Counts only, never usernames or log lines. The
# addresses with the most failures go first, today's before yesterday's,
# at most 200 and about 5 KB (so it fits beside the other headers on any
# hub); the rest still count toward each day's total.
logins_config() {
	[ -e /usr/local/lib/heimdall/login-watch ] || return 0
	logins_header /var/lib/heimdall-logins/counts
}

# logins_header COUNTS: the X-Heimdall-Logins header line for a counts file.
logins_header() {
	if [ ! -r "$1" ]; then
		echo 'header = "X-Heimdall-Logins: v1 unreadable 0"'
		return 0
	fi
	v=$({
		sed -n '1p' "$1"
		sed -n '/^D /p' "$1" | sort -k2,2r
		sed -n '/^I /p' "$1" | sort -k2,2r -k4,4nr -k3,3
	} | awk '
		NR == 1 { if ($2 != "heimdall-logins" || $3 != "v1") exit 1; src = $4; upd = $5 + 0; next }
		$1 == "D" && NF == 4 && $2 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && nd < 3 {
			day[++nd] = $2; head[$2] = $2 ":" ($3 + 0) ":" ($4 + 0); size += length(head[$2]) + 1; next
		}
		$1 == "I" && NF == 8 && ($2 in head) && $3 ~ /^[0-9A-Fa-f.:]+$/ && length($3) <= 45 && n < 200 {
			e = ($4 + 0) ":" ($5 + 0) ":" ($6 + 0) ":" ($7 + 0) ":" ($8 == 1 ? 1 : 0) ":" $3
			if (size + length(e) + 1 > 5000) next
			list[$2] = (list[$2] == "" ? e : list[$2] "," e); size += length(e) + 1; n++
		}
		END {
			if (src !~ /^[a-z.]+$/) exit 1
			out = "v1 " src " " upd
			for (i = 1; i <= nd; i++) out = out " " head[day[i]] (list[day[i]] == "" ? "" : "=" list[day[i]])
			print out
		}') || return 0
	[ -z "$v" ] || echo "header = \"X-Heimdall-Logins: $v\""
}

# ── Push ────────────────────────────────────────────────────────────────────

# machine_hash: a hash of the machine ID, as install.sh computes it (sent
# as X-Heimdall-Machine). Empty without a machine ID or sha256sum.
machine_hash() {
	id=$(cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true)
	case $id in *[!0-9a-f]* | '') return 0 ;; esac
	[ ${#id} -eq 32 ] && have sha256sum || return 0
	printf 'heimdall-machine:%s' "$id" | sha256sum | cut -c1-64
}

# triggers_state: what makes this collector run, for the hub to notice one
# being switched off (sent as X-Heimdall-Triggers, never in the snapshot):
#   systemd: timer=<is-enabled>,<is-active>; changes=<is-enabled>,<is-active>
#   other:   cron=present|absent; hook=present|absent
# "missing" is a unit that isn't installed, "unknown" one systemctl couldn't
# ask about (e.g. no D-Bus).
triggers_state() {
	if [ -d /run/systemd/system ] && have systemctl; then
		out=
		for t in timer:heimdall-collect.timer changes:heimdall-collect-changes.path; do
			en=$(systemctl is-enabled "${t#*:}" 2>&1 | head -n 1)
			case $en in
			enabled | enabled-runtime | disabled | static | masked | masked-runtime | indirect | generated | alias | linked | linked-runtime | transient) ;;
			*'No such file'* | *not-found* | *'not loaded'*) en=missing ;;
			*) en=unknown ;;
			esac
			act=$(systemctl is-active "${t#*:}" 2>&1 | head -n 1)
			case $act in
			active | inactive | failed | activating | deactivating | reloading | refreshing) ;;
			*) act=unknown ;;
			esac
			out="$out${out:+; }${t%%:*}=$en,$act"
		done
		printf '%s' "$out"
		return
	fi
	cron=absent hook=absent
	for f in /etc/cron.hourly/heimdall-collect /etc/periodic/hourly/heimdall-collect /etc/cron.daily/heimdall-collect /etc/periodic/daily/heimdall-collect; do
		[ ! -e "$f" ] || cron=present
	done
	for f in /etc/apk/commit_hooks.d/heimdall* /etc/apt/apt.conf.d/*heimdall*; do
		[ ! -e "$f" ] || hook=present
	done
	printf 'cron=%s; hook=%s' "$cron" "$hook"
}

# agents_state: the systemd services named *-agent installed here, so the hub
# can show which hosts run a tool's agent (sent as X-Heimdall-Agents, never
# in the snapshot). "v1 a-agent,b-agent", "v1 -" for none, and nothing when
# this host has no systemd or systemctl couldn't answer.
agents_state() {
	[ -d /run/systemd/system ] && have systemctl || return 0
	units=$(systemctl list-unit-files --type=service --no-legend --no-pager '*-agent.service' 2>&1) || true
	case $units in *'Failed to'*) return 0 ;; esac
	names=$(printf '%s\n' "$units" | awk '$1 ~ /^[a-z0-9][a-z0-9_.-]*-agent\.service$/ { sub(/\.service$/, "", $1); print $1 }' | sort -u | head -n 16 | tr '\n' ',')
	names=${names%,}
	printf 'v1 %s' "${names:--}"
}

# load_env: run by hand (`sudo -u heimdall heimdall-collect --push`), load
# the installed collect.env the way the systemd unit's EnvironmentFile
# does, so it needs no settings of its own. Only a file owned by root (or
# this user) that nobody else can write is read. HEIMDALL_ENV_FILE names
# another one (tests).
load_env() {
	for f in ${HEIMDALL_ENV_FILE:-/etc/heimdall/collect.env /etc/heimdall-collect/collect.env}; do
		if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
		if [ -z "$(find "$f" -prune \( -user 0 -o -user "$(id -u)" \) ! -perm -020 ! -perm -002 2>/dev/null)" ]; then
			echo "heimdall-collect: not loading $f: it must be owned by root and writable only by its owner" >&2
			continue
		fi
		set -a
		# shellcheck disable=SC1090 # the installed settings, as the unit loads them
		. "$f"
		set +a
		return 0
	done
	return 1
}

# hub_setup: check the hub URL and read the token, for a push.
hub_setup() {
	[ -n "${HEIMDALL_URL:-}" ] || load_env || true
	url=${HEIMDALL_URL:-}
	token_file=${HEIMDALL_TOKEN_FILE:-/etc/heimdall/token}
	if [ -z "$url" ]; then
		if [ -t 0 ]; then
			cat >&2 <<'EOF'
heimdall-collect: no hub to send to: HEIMDALL_URL is not set, and no
readable collect.env was found (install.sh writes /etc/heimdall/collect.env).
To send a report now, run:
  sudo systemctl start heimdall-collect.service
or
  sudo -u heimdall sh -c 'set -a; . /etc/heimdall/collect.env; exec heimdall-collect --push'
EOF
		fi
		die "HEIMDALL_URL is not set"
	fi
	case $url in
	https://*) ;;
	http://127.0.0.1[:/]* | http://localhost[:/]* | http://\[::1\][:/]*) ;; # local proxy or tests
	*) die "HEIMDALL_URL must use https://" ;;
	esac
	curl=${HEIMDALL_CURL:-curl} # another curl (tests)
	have "$curl" || die "curl is required for --push"
	[ -r "$token_file" ] || die "cannot read token file $token_file"
	if [ -n "$(find "$token_file" -prune \( -perm -040 -o -perm -004 \) 2>/dev/null)" ]; then
		die "$token_file is readable by other users; run: chmod 400 $token_file"
	fi
	token=$(tr -d ' \t\r\n' <"$token_file")
	case $token in
	'' | *[!A-Za-z0-9_-]*) die "token file $token_file does not contain a valid token" ;;
	esac

	cacert=
	if [ -n "${HEIMDALL_CA_FILE:-}" ]; then
		[ -r "$HEIMDALL_CA_FILE" ] || die "cannot read $HEIMDALL_CA_FILE"
		cacert="cacert = \"$HEIMDALL_CA_FILE\""
	fi
}

push() {
	hub_setup
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	snapshot >"$tmp/snapshot.json"
	body=$tmp/snapshot.json
	encoding=
	if have gzip; then
		gzip -c "$body" >"$tmp/snapshot.json.gz"
		body=$tmp/snapshot.json.gz
		encoding='header = "Content-Encoding: gzip"'
	fi

	# The machine's hostname names a host added without one (on the hub).
	hostname_header=
	hn=$(uname -n 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-253)
	[ -z "$hn" ] || hostname_header="header = \"X-Heimdall-Hostname: $hn\""
	# A hash of the machine ID (never the ID itself), so the hub won't
	# enroll this server a second time as a new host.
	machine_header=
	machine=$(machine_hash)
	[ -z "$machine" ] || machine_header="header = \"X-Heimdall-Machine: $machine\""
	# The state of this collector's own timer and change watch.
	triggers_header=
	tr_state=$(triggers_state | tr -cd 'a-z,=; -' | cut -c1-240)
	[ -z "$tr_state" ] || triggers_header="header = \"X-Heimdall-Triggers: $tr_state\""
	# The *-agent services installed here.
	agents_header=
	ag_state=$(agents_state | tr -cd 'a-z0-9._,v -' | cut -c1-1000)
	[ -z "$ag_state" ] || agents_header="header = \"X-Heimdall-Agents: $ag_state\""
	# Each site's git remote, credentials stripped (site_repos). The value
	# is only paths and URLs, never quotes or backslashes.
	repos_header="header = \"X-Heimdall-Site-Repos: $(site_repos <"$tmp/snapshot.json" | tr -cd 'A-Za-z0-9._~:/@+, -' | cut -c1-4096)\""
	# Each site's checked-out branch, from .git/HEAD (site_branches).
	branches_header="header = \"X-Heimdall-Site-Branches: $(site_branches <"$tmp/snapshot.json" | tr -cd 'A-Za-z0-9._~:/@+, -' | cut -c1-4096)\""
	# The vhost file of each site, and the sites whose vhost isn't enabled
	# (sites_state).
	sites_header="header = \"X-Heimdall-Sites: $(sites_state | tr -cd 'A-Za-z0-9._@+/*,;_ -' | cut -c1-8000)\""
	# The PHP versions in use outside the sites' sockets (php_state).
	php_header="header = \"X-Heimdall-PHP: $(php_state | tr -cd 'a-z0-9.=, -' | cut -c1-200)\""
	# Node.js binaries, which run, and each site's (node_state).
	node_header="header = \"X-Heimdall-Node: $(node_state <"$tmp/snapshot.json" | tr -cd 'A-Za-z0-9._~/@+=|*^<>: -' | cut -c1-4096)\""
	# SSH host keys, sshd's algorithms, login key types and what nginx
	# serves on 443 (crypto_state). Algorithm names, sizes and dates only.
	crypto_header="header = \"X-Heimdall-Crypto: $(crypto_state <"$tmp/snapshot.json" | tr -cd 'A-Za-z0-9._@+=:,;|/!^ -' | cut -c1-6000)\""
	# What nginx's TLS connections negotiated over the last day
	# (tls_traffic): counts only.
	traffic_header=
	tt=$(tls_traffic | tr -cd 'A-Za-z0-9._=:, -' | cut -c1-3000)
	[ -z "$tt" ] || traffic_header="header = \"X-Heimdall-TLS-Traffic: $tt\""
	# Which keys apt trusts for which source (apt_trust): fingerprints,
	# paths and source lines only.
	apttrust_header=
	atr=$(apt_trust | tr -cd 'A-Za-z0-9._~:/@%+=|,;?! -' | cut -c1-7600)
	[ -z "$atr" ] || apttrust_header="header = \"X-Heimdall-Apt-Trust: $atr\""
	# Live patching: applied, and the CVEs the patch fixes (livepatch_state).
	livepatch_header=
	lp_state=$(livepatch_state | tr -cd 'A-Za-z0-9.=,_ -' | cut -c1-6000)
	[ -z "$lp_state" ] || livepatch_header="header = \"X-Heimdall-Livepatch: $lp_state\""
	# When apt's package lists were last refreshed (apt_state).
	apt_header=
	ap_state=$(apt_state | tr -cd 'a-z0-9= -' | cut -c1-60)
	[ -z "$ap_state" ] || apt_header="header = \"X-Heimdall-Apt: $ap_state\""
	# sshd's settings and listening addresses (ssh_state).
	ssh_header="header = \"X-Heimdall-SSH: $(ssh_state | tr -cd 'a-z0-9.:=,? -' | cut -c1-400)\""
	# Apt sources and packages left over from an older release, and what
	# loads them (release_state). Nothing on hosts without apt.
	release_header=
	rel_state=$(release_state | tr '\n' ';' | tr -cd 'A-Za-z0-9._~:/+@=|,;% -' | cut -c1-8000)
	[ -z "$rel_state" ] || release_header="header = \"X-Heimdall-Release: $rel_state\""
	# nginx's HTTP/2, HTTP/3 and other exposure, and whether it needs a
	# restart (nginx_state).
	nginx_header=
	ngx=$(nginx_state | tr -cd 'A-Za-z0-9._/@+=|;? -' | cut -c1-4000)
	[ -z "$ngx" ] || nginx_header="header = \"X-Heimdall-Nginx: $ngx\""
	# Packages from apt sources other than the distro's (apt_origins).
	origins_header=
	origins=$(apt_origins | tr -cd 'A-Za-z0-9._+=,; -' | cut -c1-6000)
	[ -z "$origins" ] || origins_header="header = \"X-Heimdall-Origins: $origins\""

	# The token goes to curl on stdin via --config (printf is a shell
	# builtin), so it never appears in any process's arguments. The reply
	# goes to a file, not /dev/null: on a retry curl truncates its output,
	# which fails on /dev/null (curl error 23) and hid the hub's status.
	rc=0
	status=$(printf '%s\n' \
		"header = \"Authorization: Bearer $token\"" \
		'header = "Content-Type: application/json"' \
		"$encoding" "$cacert" "$hostname_header" "$machine_header" "$triggers_header" "$agents_header" "$repos_header" "$branches_header" "$sites_header" "$php_header" "$node_header" "$crypto_header" "$traffic_header" "$apttrust_header" "$apt_header" "$livepatch_header" "$ssh_header" "$release_header" "$origins_header" "$nginx_header" "$(privilege_config)" "$(logins_config)" |
		"$curl" --config - --silent --show-error \
			--proto '=https,http' --tlsv1.2 \
			--connect-timeout 10 --max-time 120 \
			--retry 2 --retry-delay 10 \
			--data-binary "@$body" \
			--dump-header "$tmp/headers" \
			--output "$tmp/reply" --write-out '%{http_code}' \
			"${url%/}/api/v1/ingest") || rc=$?
	if [ "$rc" -ne 0 ]; then
		case $status in
		[1-5][0-9][0-9]) die "hub returned HTTP $status, then curl failed (exit $rc)" ;;
		esac
		die "could not reach $url (curl exit $rc)"
	fi

	case $status in
	2??)
		hub=$(tr -d '\r' <"$tmp/headers" | sed -n 's/^[Xx]-[Hh]eimdall-[Vv]ersion: *\(v[0-9][0-9.]*\)$/\1/p' | tail -n 1)
		if [ -n "$hub" ] && newer "${hub#v}" "$VERSION"; then
			echo "heimdall-collect: the hub runs $hub and this collector is $VERSION; update with: sudo heimdall-collect upgrade" >&2
		fi
		push_trips "$tmp" || true # never fails the report
		;;
	401 | 403) die "hub rejected the token (HTTP $status); check $token_file" ;;
	409) die "hub rejected a duplicate snapshot (HTTP 409)" ;;
	413) die "snapshot too large for the hub (HTTP 413)" ;;
	422) die "hub rejected the snapshot as invalid (HTTP 422); run --print and check it with 'heimdall import --check'" ;;
	429) die "rate limited by the hub (HTTP 429); try again later" ;;
	*)
		# The first line of the hub's reply says why, e.g. a 400.
		reply=$(head -c 200 "$tmp/reply" 2>/dev/null | tr -d '\r' | head -n 1 | tr -cd ' -~')
		die "hub returned HTTP $status${reply:+: $reply}"
		;;
	esac
}

# ── Tripwire reports (opt-in, install.sh --tripwires) ───────────────────────
# Apps on this server (the realmwatch/laravel-viti package) write one trip
# per file into the spool: <ULID>.json, one line of JSON, written under a dot
# name and renamed into place. The directory is mode 1733, owned by this
# user: any user may add a file, and only this user can list, read and
# delete them. heimdall-collect-trips.path sends them seconds after they're
# written (--push-trips), and each report sends any still waiting, in a
# request of their own. They're deleted once the hub has stored them (HTTP
# 200); otherwise they wait for the next try. See docs/tripwires.md.
TRIPS_SPOOL=${HEIMDALL_TRIPS_SPOOL:-/var/lib/heimdall-viti}
TRIPS_MAX=200          # trips per request
TRIPS_MAX_BYTES=262144 # and bytes
TRIPS_KEEP=5000        # pending trips kept when the hub can't be reached
U='[0-9A-HJKMNP-TV-Z]'
TRIP_NAME="$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U$U.json"

# trips_rm FILE...: delete spool files, except when only printing (--trips).
trips_rm() { [ "${TRIPS_DRY:-}" = 1 ] || rm -f "$@"; }

# trips_batch BODY LIST: write the oldest pending trips to BODY, one per
# line, and their file names to LIST. Nothing that can't be a trip is read
# or sent: only regular files (never a symlink) with a trip's name, at most
# 64 KiB, holding one line that starts as a viti.trip.v1 object does.
# Anything else in the spool is deleted, as are unfinished writes (dot
# names) older than an hour and, past TRIPS_KEEP, the oldest trips.
trips_batch() {
	: >"$1"
	: >"$2"
	[ -d "$TRIPS_SPOOL" ] && [ ! -L "$TRIPS_SPOOL" ] || return 0
	if [ "${TRIPS_DRY:-}" != 1 ]; then
		find "$TRIPS_SPOOL" -mindepth 1 -maxdepth 1 \( -name '.*' -mmin +60 -o ! -name '.*' \( ! -type f -o ! -name "$TRIP_NAME" -o -size +64k \) \) \
			! -type d -exec rm -f {} + 2>/dev/null || true
	fi
	# A trip's name is its ULID, so sorting by name is oldest first.
	names=$(find "$TRIPS_SPOOL" -mindepth 1 -maxdepth 1 -type f -name "$TRIP_NAME" -size -65k 2>/dev/null | sed 's#.*/##' | LC_ALL=C sort)
	[ -n "$names" ] || return 0
	extra=$(($(printf '%s\n' "$names" | wc -l) - TRIPS_KEEP))
	if [ "$extra" -gt 0 ]; then
		for f in $(printf '%s\n' "$names" | head -n "$extra"); do trips_rm "$TRIPS_SPOOL/$f"; done
		names=$(printf '%s\n' "$names" | tail -n "+$((extra + 1))")
	fi
	nl='
'
	n=0 bytes=0
	for f in $names; do # the names are only [0-9A-Z.json], so splitting is safe
		[ "$n" -lt "$TRIPS_MAX" ] || break
		p=$TRIPS_SPOOL/$f
		if [ ! -f "$p" ] || [ -L "$p" ]; then continue; fi
		line=$(head -c 65536 "$p" 2>/dev/null) || continue
		case $line in
		*"$nl"*) trips_rm "$p"; continue ;;
		'{"schema":"viti.trip.v1",'*'}') ;;
		*) trips_rm "$p"; continue ;;
		esac
		[ $((bytes + ${#line} + 1)) -le "$TRIPS_MAX_BYTES" ] || break
		printf '%s\n' "$line" >>"$1"
		printf '%s\n' "$f" >>"$2"
		n=$((n + 1)) bytes=$((bytes + ${#line} + 1))
	done
}

# push_trips TMPDIR: send pending trips (after hub_setup), and delete them
# once the hub has stored them.
push_trips() {
	trips_batch "$1/trips.ndjson" "$1/trips.list"
	[ -s "$1/trips.ndjson" ] || return 0
	rc=0
	status=$(printf '%s\n' \
		"header = \"Authorization: Bearer $token\"" \
		"header = \"Content-Type: application/x-ndjson\"" \
		'header = "X-Heimdall-Trips: v1"' \
		"$cacert" |
		"$curl" --config - --silent --show-error \
			--proto '=https,http' --tlsv1.2 \
			--connect-timeout 10 --max-time 60 \
			--retry 2 --retry-delay 10 \
			--data-binary "@$1/trips.ndjson" \
			--output "$1/trips.reply" --write-out '%{http_code}' \
			"${url%/}/api/v1/ingest") || rc=$?
	if [ "$rc" -eq 0 ] && [ "$status" = 200 ]; then
		while IFS= read -r f; do trips_rm "$TRIPS_SPOOL/$f"; done <"$1/trips.list"
		return 0
	fi
	echo "heimdall-collect: tripwire reports not sent (HTTP ${status:-none}, curl exit $rc); they wait for the next push" >&2
	return 1
}

# ── Upgrade ─────────────────────────────────────────────────────────────────

RELEASES=${HEIMDALL_RELEASES:-https://github.com/realmwatch/heimdall/releases/download}

# ── Release signature ── (keep this block the same in collect.sh, install.sh
# and install-hub.sh; the pins are also in cmd/heimdall/signature.go and
# install-windows.ps1, and TestSignaturePinsMatch checks they agree.)
# A release's SHA256SUMS must carry a Sigstore signature made by this repo's
# release workflow for a v* tag. cosign checks it: a pinned build, fetched
# once into /usr/local/lib/heimdall and checked against its hash each use.
COSIGN_VERSION=v3.1.4
RELEASE_SIGNER='^https://github.com/realmwatch/heimdall/\.github/workflows/release\.yml@refs/tags/v'

# cosign_bin: print the path of the cosign to check signatures with,
# fetching the pinned build first if it's missing or doesn't match.
cosign_bin() {
	case $(uname -m) in
	x86_64 | amd64) c=amd64 s=424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa ;;
	aarch64 | arm64) c=arm64 s=ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2 ;;
	armv7l) c=arm s=09e77a313910cf5c4774508d85d017d9c60983f41bf657f83ecbd3892f7952cb ;;
	*) command -v cosign; return ;; # no pinned build: an installed cosign, if any
	esac
	b=/usr/local/lib/heimdall/cosign-$COSIGN_VERSION-$c
	if [ ! -x "$b" ] || ! printf '%s  %s\n' "$s" "$b" | sha256sum -c - >/dev/null 2>&1; then
		printf '==> Fetching cosign %s (once) to check the release signature\n' "$COSIGN_VERSION" >&2
		u=https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$c
		install -d -m 0755 /usr/local/lib/heimdall
		if command -v curl >/dev/null 2>&1; then
			curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 20 -o "$b.tmp" "$u" || return 1
		else
			wget -q -O "$b.tmp" "$u" || return 1
		fi
		if ! printf '%s  %s\n' "$s" "$b.tmp" | sha256sum -c - >/dev/null 2>&1; then
			rm -f "$b.tmp"
			echo "the cosign download doesn't match its pinned hash" >&2
			return 1
		fi
		chmod 0755 "$b.tmp" && mv "$b.tmp" "$b"
	fi
	echo "$b"
}

# verify_release DIR: check DIR/SHA256SUMS against its Sigstore signature
# (DIR/SHA256SUMS.sigstore.json), or exit.
verify_release() {
	[ -s "$1/SHA256SUMS.sigstore.json" ] || die "the release has no signature (SHA256SUMS.sigstore.json); not installing it"
	cosign=$(cosign_bin) || cosign=''
	[ -n "$cosign" ] || die "can't check the release signature: no cosign for $(uname -m); install cosign, or pass --skip-signature-check"
	HOME=$1 "$cosign" verify-blob "$1/SHA256SUMS" --bundle "$1/SHA256SUMS.sigstore.json" \
		--certificate-identity-regexp "$RELEASE_SIGNER" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com >"$1/cosign.log" 2>&1 ||
		die "SHA256SUMS signature verification FAILED; not installing it: $(tail -n 1 "$1/cosign.log")"
	printf '==> Sigstore signature verified\n' >&2
}

# newer A B: is version A (x.y.z) newer than B?
newer() {
	[ "$1" != "$2" ] || return 1
	printf '%s\n%s\n' "$1" "$2" | awk -F. '
		NR == 1 { for (i = 1; i <= 3; i++) a[i] = $i + 0 }
		NR == 2 { for (i = 1; i <= 3; i++) b[i] = $i + 0 }
		END { for (i = 1; i <= 3; i++) { if (a[i] > b[i]) exit 0; if (a[i] < b[i]) exit 1 } exit 1 }'
}

# upgrade [vX.Y.Z] [--watch-privilege-users | --watch-privilege |
# --no-watch-privilege] [--watch-logins | --no-watch-logins]
# [--tripwires | --no-tripwires] [--skip-signature-check]: reinstall
# this collector from the release the hub runs (or the one given), keeping
# its hub, token and settings, and changing the privilege or login watch or
# tripwire reports when asked (even when already up to date).
# Root only: it replaces /usr/local/bin/heimdall-collect.
upgrade() {
	given='' priv='' logins='' trips='' sigcheck=1
	for a in "$@"; do
		case $a in
		--watch-privilege | --watch-privilege-users | --no-watch-privilege) priv=$a ;;
		--watch-logins | --no-watch-logins) logins=$a ;;
		--tripwires | --no-tripwires) trips=$a ;;
		--skip-signature-check) sigcheck=0 ;;
		v[0-9]*) given=$a ;;
		*) usage ;;
		esac
	done
	[ "$(id -u)" -eq 0 ] || die "run it as root: sudo heimdall-collect upgrade"
	have curl || die "curl is required"
	env_file=
	for f in /etc/heimdall/collect.env /etc/heimdall-collect/collect.env; do
		[ ! -r "$f" ] || { env_file=$f; break; }
	done
	[ -n "$env_file" ] || die "no collect.env found; install the collector with install.sh first"
	# Read the settings without running the file.
	setting() { sed -n "s/^$1=//p" "$env_file" | tail -n 1 | sed "s/^'\(.*\)'\$/\1/"; }
	url=$(setting HEIMDALL_URL)
	token_file=$(setting HEIMDALL_TOKEN_FILE)
	sites=$(setting HEIMDALL_SITES)
	lockfiles=$(setting HEIMDALL_LOCKFILES)
	if [ -z "$url" ] || [ ! -r "$token_file" ]; then die "$env_file doesn't name a hub and a readable token"; fi

	want=$given
	if [ -z "$want" ]; then
		token=$(tr -d ' \t\r\n' <"$token_file")
		answer=$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
			curl --config - --silent --show-error --fail \
				--proto '=https,http' --tlsv1.2 --connect-timeout 10 --max-time 30 \
				"${url%/}/api/v1/ingest") || die "couldn't ask the hub at $url which release it runs (it needs v0.4.12 or later); give one instead: heimdall-collect upgrade vX.Y.Z"
		want=$(printf '%s' "$answer" | sed -n 's/.*"version":"\(v[0-9][0-9.]*\)".*/\1/p')
	fi
	case $want in
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) die "the hub didn't report a release version; give one: heimdall-collect upgrade vX.Y.Z" ;;
	esac
	if [ -z "$given" ] && [ -z "$priv" ] && [ -z "$logins" ] && [ -z "$trips" ] && ! newer "${want#v}" "$VERSION"; then
		echo "heimdall-collect: already up to date ($VERSION; the hub runs $want)" >&2
		# Still pick up sites added since the install.
		HEIMDALL_SITES=$sites
		refresh_deploy_watches
		return 0
	fi

	echo "heimdall-collect: upgrading $VERSION -> $want" >&2
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	files='install.sh SHA256SUMS'
	[ "$sigcheck" = 0 ] || files="$files SHA256SUMS.sigstore.json"
	for f in $files; do
		curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 20 -o "$work/$f" "$RELEASES/$want/$f" || die "download failed: $RELEASES/$want/$f"
	done
	if [ "$sigcheck" = 1 ]; then
		verify_release "$work"
	else
		echo "heimdall-collect: WARNING: not checking the release's signature (--skip-signature-check); only its checksums" >&2
	fi
	(cd "$work" && grep -E ' install\.sh$' SHA256SUMS | sha256sum -c - >/dev/null) ||
		die "install.sh from $want doesn't match its SHA256SUMS; not running it"
	set -- --hub "$url" --token-file "$token_file" --version "$want"
	[ -z "$sites" ] || set -- "$@" --sites "$sites"
	[ -z "$lockfiles" ] || set -- "$@" --lockfiles "$lockfiles"
	[ -z "$priv" ] || set -- "$@" "$priv"
	[ -z "$logins" ] || set -- "$@" "$logins"
	[ -z "$trips" ] || set -- "$@" "$trips"
	[ "$sigcheck" = 1 ] || set -- "$@" --skip-signature-check
	sh "$work/install.sh" "$@"
}

# set_hub URL: point this server at another hub address (a renamed ingest
# hostname). A real report goes to URL first, as the heimdall user with the
# installed settings and token, the way the timer sends one; only when the
# hub there answers 2xx is HEIMDALL_URL rewritten in collect.env (a new file
# in the same directory, renamed over it). The units and cron job read
# collect.env on every run, and `upgrade` reads the hub from it, so nothing
# else changes. Root only: collect.env is root's.
set_hub() {
	new=${1%/}
	case $new in
	https://* | http://127.0.0.1[:/]* | http://localhost[:/]*) ;; # as install.sh --hub
	*) die "set-hub needs an https:// URL, like https://ingest.example.com" ;;
	esac
	# It goes into a file that's sourced: a host, an optional port and
	# path, nothing else (no spaces, quotes, credentials or query).
	if [ "$(printf '%s' "$new" | wc -l)" -ne 0 ] ||
		! printf '%s\n' "$new" | grep -Eqx 'https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?'; then
		die "not a hub URL: $1 (want https://host[:port][/path])"
	fi
	[ "$(id -u)" -eq 0 ] || die "run it as root: sudo heimdall-collect set-hub $new"
	env_file=
	for f in /etc/heimdall/collect.env /etc/heimdall-collect/collect.env; do
		[ ! -r "$f" ] || { env_file=$f; break; }
	done
	[ -n "$env_file" ] || die "no collect.env found; install the collector with install.sh first"
	old=$(sed -n 's/^HEIMDALL_URL=//p' "$env_file" | tail -n 1 | sed "s/^'\(.*\)'\$/\1/")
	[ -n "$old" ] || die "$env_file doesn't name a hub; install the collector with install.sh first"
	if [ "${old%/}" = "$new" ]; then
		echo "heimdall-collect: already reporting to $new; nothing to change" >&2
		return 0
	fi
	id heimdall >/dev/null 2>&1 || die "no heimdall user; install the collector with install.sh first"
	case $0 in /*) self=$0 ;; *) self=$(pwd)/$0 ;; esac
	case $self$env_file in *\'*) die "can't run $self as heimdall (a quote in its path)" ;; esac

	echo "heimdall-collect: sending a test report to $new" >&2
	rc=0
	out=$(su -s /bin/sh heimdall -c "set -a; . '$env_file'; set +a; HEIMDALL_URL='$new'; export HEIMDALL_URL; exec /bin/sh '$self' --push" 2>&1) || rc=$?
	[ -z "$out" ] || printf '%s\n' "$out" >&2
	if [ "$rc" -ne 0 ]; then
		case $out in
		*'(HTTP 401)'*) echo "heimdall-collect: the hub at $new doesn't know this server's token; is it the same hub?" >&2 ;;
		*'(HTTP 403)'*) echo "heimdall-collect: something at $new refused the report: a firewall or proxy in front of the hub, or the hub's [ingest] allow_cidrs" >&2 ;;
		esac
		die "not changed; still reporting to $old"
	fi

	dir=$(dirname "$env_file")
	tmpf=$(mktemp "$dir/.collect.env.XXXXXX") || die "can't write in $dir"
	trap 'rm -f "$tmpf"' EXIT
	if ! { awk -v url="$new" '/^HEIMDALL_URL=/ { print "HEIMDALL_URL=" url; next } { print }' "$env_file" >"$tmpf" &&
		chown "$(stat -c %u:%g "$env_file")" "$tmpf" &&
		chmod "$(stat -c %a "$env_file")" "$tmpf" &&
		mv -f "$tmpf" "$env_file"; }; then
		die "couldn't update $env_file; still reporting to $old"
	fi
	echo "heimdall-collect: hub changed: $old -> $new (in $env_file)" >&2
}

# ── Main ────────────────────────────────────────────────────────────────────

usage() {
	cat >&2 <<'EOF'
usage: heimdall-collect --print | --push | --push-trips | --trips |
                        --site-repos | --site-branches | --sites | --php | --node | --crypto |
                        --tls-traffic | --apt | --apt-trust |
                        --livepatch | --ssh |
                        --release | --origins | --nginx | --deploy-watches |
                        --logins | --version
       heimdall-collect deployed
       sudo heimdall-collect upgrade [vX.Y.Z] [--watch-privilege-users |
                                     --watch-privilege | --no-watch-privilege]
                                     [--watch-logins | --no-watch-logins]
                                     [--tripwires | --no-tripwires]
                                     [--skip-signature-check]
       sudo heimdall-collect set-hub https://NEW-HUB-ADDRESS

  --print       write a snapshot to stdout (for review or 'heimdall import')
  --push        send a snapshot to $HEIMDALL_URL using $HEIMDALL_TOKEN_FILE
                (then any tripwire reports waiting; see install.sh --tripwires)
  --push-trips  send only the tripwire reports waiting
  --trips       print the tripwire reports the next push would send
  --site-repos  print the site repositories --push would send
  --site-branches
                print the sites' checked-out branches --push would send
  --sites       print each site's nginx file and the disabled sites, as --push
                would send them
  --php         print the PHP versions in use --push would send (the command
                line's and the running PHP-FPMs')
  --node        print the Node.js binaries, which run, and each site's Node,
                as --push would send them
  --crypto      print the cryptographic inventory --push would send: SSH host
                key types, sshd's algorithms, login key types and what nginx
                serves on 443 for each site name (a handshake with 127.0.0.1)
  --tls-traffic print what nginx's TLS connections negotiated over the last
                day, as --push would send it (counts from the log the
                nginx.tls_log change adds)
  --apt         print when apt last refreshed its package lists, as --push
                would send it
  --apt-trust   print which keys apt trusts for which source, as --push would
                send it: keyrings' fingerprints and expiry, and each enabled
                source's URI, suite, components and signed-by
  --livepatch   print the live patch state --push would send (nothing where
                the kernel can't take live patches)
  --ssh         print sshd's settings and listening addresses --push would
                send
  --release     print the apt sources and packages left over from an older
                release, and the processes loading them, that --push would
                send (one record per line)
  --origins     print the installed packages from apt sources other than the
                distro's (nginx.org, PPAs, vendor repositories) --push would
                send
  --nginx       print nginx's HTTP/2, HTTP/3 and other settings advisories
                depend on, and whether it needs a restart, that --push would
                send
  --deploy-watches
                print the paths watched for site deploys (install.sh puts
                them in heimdall-collect-changes.path)
  --logins      print the failed-login counts --push would send (with
                the login watch on; see install.sh --watch-logins)
  --version     print the collector version
  deployed      ask for a report in about a minute, from the end of a deploy
                script, as any user (no sudo). Always exits 0
  upgrade      reinstall from the release the hub runs (or the one given),
                keeping the hub, token and settings; checked against the
                release's signed SHA256SUMS. A privilege or login watch or
                tripwires option changes it (see install.sh --help), even when already up
                to date
  set-hub       report to another hub address from now on: sends a report
                there first, and changes HEIMDALL_URL in collect.env only
                if the hub answers
EOF
	exit 2
}

if [ "${1:-}" = set-hub ] && [ $# -eq 2 ]; then
	set_hub "$2"
	exit 0
fi
if [ "${1:-}" = upgrade ] && [ $# -le 6 ]; then
	shift
	upgrade "$@"
	exit 0
fi
# For install.sh (root, with HEIMDALL_ALLOW_ROOT=1): print a path unit
# with its site deploy lines brought up to date.
if [ "${1:-}" = --deploy-unit ] && [ $# -eq 2 ]; then
	[ "$(id -u)" -ne 0 ] || [ "${HEIMDALL_ALLOW_ROOT:-}" = 1 ] || die "refusing to run as root; run as the unprivileged 'heimdall' user"
	deploy_unit "$2"
	exit 0
fi
[ $# -eq 1 ] || usage
case $1 in
--version) echo "$VERSION"; exit 0 ;;
deployed) deployed; exit 0 ;; # any user, root too: it only touches a file
# For heimdall-collect-soon.service (root), not for people:
event-allowed) if event_allowed; then exit 0; else exit 1; fi ;;
--print | --push | --push-trips | --trips | --site-repos | --site-branches | --sites | --php | --node | --crypto | --tls-traffic | --apt | --apt-trust | --livepatch | --ssh | --release | --origins | --nginx | --deploy-watches | --logins) ;;
*) usage ;;
esac

if [ "$(id -u)" -eq 0 ] && [ "${HEIMDALL_ALLOW_ROOT:-}" != 1 ]; then
	die "refusing to run as root; run as the unprivileged 'heimdall' user"
fi

case $1 in
--print) snapshot ;;
--push) push ;;
--push-trips)
	# heimdall-collect-trips.service: the watch can't start it again while it
	# runs, so send what arrived meanwhile too, up to 10 requests.
	hub_setup
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	i=0
	while [ "$i" -lt 10 ]; do
		push_trips "$tmp" || exit 1
		[ -s "$tmp/trips.ndjson" ] || break # none were waiting
		i=$((i + 1))
	done
	;;
--trips)
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	TRIPS_DRY=1 trips_batch "$tmp/trips" "$tmp/list"
	cat "$tmp/trips"
	;;
--site-repos) sites_json | site_repos; echo ;;
--site-branches) sites_json | site_branches; echo ;;
--php) php_state; echo ;;
--node) sites_json | node_state; echo ;;
--crypto) sites_json | crypto_state; echo ;;
--tls-traffic) tls_traffic; echo ;;
--apt-trust) apt_trust ;;
--sites) sites_state; echo ;;
--apt) apt_state; echo ;;
--livepatch) livepatch_state; echo ;;
--ssh) ssh_state; echo ;;
--release) release_state ;;
--origins) apt_origins ;;
--nginx) nginx_state ;;
--deploy-watches) deploy_watches ;;
--logins) logins_header "${HEIMDALL_LOGIN_COUNTS:-/var/lib/heimdall-logins/counts}" | sed -n 's/^header = "X-Heimdall-Logins: \(.*\)"$/\1/p' ;;
esac
