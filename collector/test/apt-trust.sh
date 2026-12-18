#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# collector/test/apt-trust.sh [SHELL]: unit tests for collect.sh's
# X-Heimdall-Apt-Trust value (--apt-trust) from a fixture /etc/apt: a .list
# with and without signed-by, deb822 with a Signed-By path and with an
# inline key, a shared trusted.gpg, a duplicate entry, a disabled stanza,
# an unreadable keyring, no gpg at all, and the size budget. A stand-in gpg
# answers by file; when a real gpg is installed, Redis's published public
# key (apt-trust/redis-2026.asc) is read for its full fingerprint too. No
# root, no network. Run by `make test-collector`.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
collect=$here/collect.sh
sh=${1:-sh}
t=$(mktemp -d)
trap 'chmod -R u+rwx "$t" 2>/dev/null; rm -rf "$t"' EXIT
t=$(cd -P "$t" && pwd -P)
fail() { printf 'FAIL (%s): %s\n' "$sh" "$*" >&2; exit 1; }

A=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
B=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
C=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC
D=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD
mkdir -p "$t/bin"
cat >"$t/bin/gpg" <<EOF
#!/bin/sh
for f; do :; done
case \$(cat "\$f") in
*SHARED*) printf 'pub:-:4096:1:X:1:::-:\nfpr:::::::::$A:\nsub:-:4096:1:Y:1:::-:\nfpr:::::::::$C:\npub:-:255:22:Z:1:1700000000::-:\nfpr:::::::::$B:\n' ;;
*VENDOR*) printf 'pub:-:4096:1:X:1:::-:\nfpr:::::::::$C:\n' ;;
*INLINEKEY*) printf 'pub:-:4096:1:X:1:::-:\nfpr:::::::::$D:\n' ;;
esac
EOF
chmod +x "$t/bin/gpg"
r=$t/root
mkdir -p "$r/etc/apt/trusted.gpg.d" "$r/etc/apt/sources.list.d" "$r/etc/apt/keyrings" "$r/usr/share/keyrings"
echo SHARED >"$r/etc/apt/trusted.gpg"
echo VENDOR >"$r/usr/share/keyrings/vendor.gpg"
echo VENDOR >"$r/etc/apt/keyrings/unused.gpg"
cat >"$r/etc/apt/sources.list" <<'EOF'
# the distro
deb http://archive.ubuntu.com/ubuntu noble main restricted
deb [arch=amd64 signed-by=/usr/share/keyrings/vendor.gpg] https://repo.example.com/deb noble main
deb-src http://archive.ubuntu.com/ubuntu noble main
EOF
cat >"$r/etc/apt/sources.list.d/old.list" <<'EOF'
deb https://old.example.com/apt stable main contrib
deb https://old.example.com/apt stable main contrib
EOF
cat >"$r/etc/apt/sources.list.d/missing.list" <<'EOF'
deb [signed-by=/usr/share/keyrings/gone.gpg] https://gone.example.com/deb jammy main
EOF
cat >"$r/etc/apt/sources.list.d/ubuntu.sources" <<'EOF'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/vendor.gpg

Types: deb
URIs: https://off.example.com/deb
Suites: noble
Components: main
Enabled: no
EOF
cat >"$r/etc/apt/sources.list.d/inline.sources" <<'EOF'
Types: deb
URIs: https://inline.example.com/deb
Suites: bookworm
Components: main
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 INLINEKEY
 -----END PGP PUBLIC KEY BLOCK-----
EOF

run() { HEIMDALL_APT_ROOT=$r HEIMDALL_GPG=${1:-$t/bin/gpg} HEIMDALL_ALLOW_ROOT=1 $sh "$collect" --apt-trust; }
got=$(run)
case $got in "v1 "*) ;; *) fail "prefix: '$got'" ;; esac
for want in \
	"k=/etc/apt/trusted.gpg|$A:-;$B:1700000000" \
	"k=/usr/share/keyrings/vendor.gpg|$C:-" \
	'k=/usr/share/keyrings/gone.gpg|?' \
	"k=inline:sources.list.d/inline.sources|$D:-" \
	"k=/etc/apt/keyrings/unused.gpg|$C:-" \
	's=sources.list|http://archive.ubuntu.com/ubuntu|noble|main,restricted|-' \
	's=sources.list|https://repo.example.com/deb|noble|main|/usr/share/keyrings/vendor.gpg' \
	's=sources.list.d/old.list|https://old.example.com/apt|stable|main,contrib|-' \
	's=sources.list.d/missing.list|https://gone.example.com/deb|jammy|main|/usr/share/keyrings/gone.gpg' \
	's=sources.list.d/ubuntu.sources|http://archive.ubuntu.com/ubuntu|noble-updates|main,universe|/usr/share/keyrings/vendor.gpg' \
	's=sources.list.d/inline.sources|https://inline.example.com/deb|bookworm|main|inline'; do
	case " $got " in *" $want "*) ;; *) fail "lacks $want: '$got'" ;; esac
done
case $got in *off.example.com* | *deb-src* | *"$C:-;"*) fail "disabled, deb-src or subkey: '$got'" ;; esac
n=$(printf '%s\n' "$got" | tr ' ' '\n' | grep -c '^s=sources.list.d/old.list|')
[ "$n" = 1 ] || fail "duplicate sent $n times: '$got'"
# Third-party sources come before the distro's, and unused keyrings last.
rest=${got#*s=sources.list|https://repo.example.com}
case $rest in *archive.ubuntu.com*) ;; *) fail "order: '$got'" ;; esac
case ${got##*s=} in *unused.gpg*) ;; *) fail "unused keyring not last: '$got'" ;; esac

# No gpg: keyrings are unreadable, not empty.
got=$(run "$t/bin/no-such-gpg")
for want in 'k=/etc/apt/trusted.gpg|?' 'k=/usr/share/keyrings/vendor.gpg|?' 'k=inline:sources.list.d/inline.sources|?'; do
	case " $got " in *" $want "*) ;; *) fail "no gpg lacks $want: '$got'" ;; esac
done

# An unreadable keyring is "?" too (as root, every file is readable).
if [ "$(id -u)" -ne 0 ]; then
	chmod 000 "$r/usr/share/keyrings/vendor.gpg"
	got=$(run)
	case " $got " in *' k=/usr/share/keyrings/vendor.gpg|? '*) ;; *) fail "unreadable: '$got'" ;; esac
	chmod 644 "$r/usr/share/keyrings/vendor.gpg"
fi

# Within the budget, the distro's sources are dropped first.
i=0
while [ $i -lt 120 ]; do
	echo "deb http://archive.ubuntu.com/ubuntu-mirror-with-a-long-path-$i noble main restricted universe multiverse"
	i=$((i + 1))
done >"$r/etc/apt/sources.list.d/zz-many.list"
got=$(run)
[ ${#got} -le 7500 ] || fail "budget: ${#got} bytes"
case $got in *'https://repo.example.com/deb'*'https://inline.example.com/deb'*) ;; *) fail "third-party dropped: '$got'" ;; esac
rm "$r/etc/apt/sources.list.d/zz-many.list"

# No /etc/apt: nothing at all.
got=$(HEIMDALL_APT_ROOT=$t/none HEIMDALL_ALLOW_ROOT=1 $sh "$collect" --apt-trust)
[ -z "$got" ] || fail "no apt: '$got'"

# A real gpg reads Redis's published key: its full fingerprint.
if command -v gpg >/dev/null 2>&1; then
	cp "$here/test/apt-trust/redis-2026.asc" "$r/usr/share/keyrings/redis-archive-keyring.gpg"
	echo 'deb [signed-by=/usr/share/keyrings/redis-archive-keyring.gpg] https://packages.redis.io/deb noble main' >"$r/etc/apt/sources.list.d/redis.list"
	got=$(run gpg)
	case " $got " in *' k=/usr/share/keyrings/redis-archive-keyring.gpg|7D18B3118601AE8E7164060C1DAFBC586C45B649:-'[\ \;]*) ;; *) fail "redis key: '$got'" ;; esac
fi
echo "apt-trust ok ($sh)"
