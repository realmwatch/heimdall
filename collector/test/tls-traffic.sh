#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# collector/test/tls-traffic.sh [SHELL]: unit tests for collect.sh's
# X-Heimdall-TLS-Traffic value (--tls-traffic) from fixture logs: the last
# 24 hours of TLS requests counted by protocol, cipher and group, the
# site names still on TLS 1.0/1.1, a rotated file, plain-HTTP and junk
# lines skipped, and the none and unreadable states. No root, no network.
# Run by `make test-collector`.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
collect=$here/collect.sh
sh=${1:-sh}
t=$(mktemp -d)
trap 'chmod -R u+rwx "$t" 2>/dev/null; rm -rf "$t"' EXIT
t=$(cd -P "$t" && pwd -P)
fail() { printf 'FAIL (%s): %s\n' "$sh" "$*" >&2; exit 1; }

run() {
	HEIMDALL_TLS_LOG=$t/log/tls.log HEIMDALL_NGINX_CONF=$t/nginx.conf HEIMDALL_NOW=$now \
		HEIMDALL_ALLOW_ROOT=1 $sh "$collect" --tls-traffic
}

# "Now" is 2026-12-02 12:00 UTC, the logs' time zone; the cut-off a
# day before.
TZ=UTC
export TZ
now=$(date -d '2026-12-02 12:00:00' +%s)

# No nginx: nothing at all.
got=$(run)
[ -z "$got" ] || fail "no nginx: '$got'"

# nginx, no log: none.
echo 'events {}' >"$t/nginx.conf"
got=$(run)
[ "$got" = 'v1 log=none' ] || fail "none: '$got'"

mkdir "$t/log"
cat >"$t/log/tls.log.1" <<'EOF'
2026-11-30T09:00:00+00:00 example.com TLSv1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768
2026-12-01T13:00:00+00:00 example.com TLSv1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768
2026-12-01T14:00:00+00:00 old.example.com TLSv1 ECDHE-RSA-AES128-SHA prime256v1
EOF
cat >"$t/log/tls.log" <<'EOF'
2026-12-02T08:00:00+00:00 example.com TLSv1.3 TLS_AES_256_GCM_SHA384 x25519
2026-12-02T08:01:00+00:00 example.com TLSv1.3 TLS_AES_128_GCM_SHA256 0x11ec
2026-12-02T08:02:00+00:00 example.com - - -
2026-12-02T08:03:00+00:00 api.example.com TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 x25519
2026-12-02T08:04:00+00:00 old.example.com TLSv1.1 ECDHE-RSA-AES128-SHA -
2026-12-02T08:05:00+00:00 bad$(name) TLSv1.2 AES128-SHA x25519
short line
EOF
got=$(run)
case $got in "v1 log=ok n=7 "*) ;; *) fail "count: '$got'" ;; esac
for want in 'proto=TLSv1.3:3,' 'TLSv1.2:2' 'TLSv1:1' 'TLSv1.1:1' \
	'group=x25519:3,' 'X25519MLKEM768:1' '0x11ec:1' 'prime256v1:1' 'unknown:1' \
	'TLS_AES_128_GCM_SHA256:2' 'ECDHE-RSA-AES128-SHA:2' 'old=old.example.com:2'; do
	case $got in *"$want"*) ;; *) fail "lacks $want: '$got'" ;; esac
done
case $got in *'2026-11-30'* | *bad*) fail "old line or junk: '$got'" ;; esac

# The log, but not for this user (root reads everything: skip).
if [ "$(id -u)" -ne 0 ]; then
	chmod 000 "$t/log/tls.log"
	got=$(run)
	[ "$got" = 'v1 log=unreadable' ] || fail "unreadable file: '$got'"
	chmod 644 "$t/log/tls.log"
	chmod 000 "$t/log"
	got=$(run)
	[ "$got" = 'v1 log=unreadable' ] || fail "unreadable dir: '$got'"
	chmod 755 "$t/log"
fi

echo "ok tls-traffic ($sh)"
