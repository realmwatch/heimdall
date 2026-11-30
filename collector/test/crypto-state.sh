#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# collector/test/crypto-state.sh [SHELL]: unit tests for collect.sh's
# X-Heimdall-Crypto value (--crypto) from fixtures: SSH host keys (by
# ssh-keygen, and by their prefix without it), sshd's algorithm lists
# (sshd -G, and sshd_config's own lines), login key types from the login
# watch's counts, nginx's TLS settings through an include, and a TLS
# handshake per site name through a fake openssl. No root, no network.
# Run by `make test-collector`.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
collect=$here/collect.sh
sh=${1:-sh}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
t=$(cd -P "$t" && pwd -P)
fail() { printf 'FAIL (%s): %s\n' "$sh" "$*" >&2; exit 1; }

# Host keys: ssh-keygen knows the RSA and Ed25519 ones; the DSA one falls
# back to its prefix.
mkdir -p "$t/ssh" "$t/bin"
echo 'ssh-rsa AAAAB3Nza root@web-01' >"$t/ssh/ssh_host_rsa_key.pub"
echo 'ssh-ed25519 AAAAC3Nz root@web-01' >"$t/ssh/ssh_host_ed25519_key.pub"
echo 'ssh-dss AAAAB3NzaC1kc3 root@web-01' >"$t/ssh/ssh_host_dsa_key.pub"
cat >"$t/bin/ssh-keygen" <<'EOF'
#!/bin/sh
case $2 in
*rsa*) echo '2048 SHA256:abc root@web-01 (RSA)' ;;
*ed25519*) echo '256 SHA256:def root@web-01 (ED25519)' ;;
*) exit 1 ;;
esac
EOF
# sshd -G's output (lower-case keywords, every list).
cat >"$t/bin/sshd" <<'EOF'
#!/bin/sh
cat <<'G'
port 22
hostkey /etc/ssh/ssh_host_ed25519_key
hostkey /etc/ssh/ssh_host_rsa_key
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha1
ciphers chacha20-poly1305@openssh.com,aes256-ctr
macs hmac-sha2-256-etm@openssh.com,hmac-sha1
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa
G
EOF
# A fake openssl: s_client answers for example.com and old.example.com and
# fails for the rest; x509 describes the certificate it's given.
cat >"$t/bin/openssl" <<'EOF'
#!/bin/sh
case $1 in
version) echo 'OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)' ;;
s_client)
	name= probe=
	while [ $# -gt 0 ]; do
		[ "$1" = -servername ] && name=$2
		case $1 in -tls1 | -tls1_1) probe=$1 ;; DES-CBC3-SHA*) probe=3des ;; AES128-GCM-SHA256*) probe=rsakex ;; esac
		shift
	done
	# The acceptance probes: TLS 1.0 refused, this openssl has no TLS 1.1,
	# 3DES refused, RSA key exchange accepted.
	case $probe in
	-tls1) printf 'CONNECTED(00000003)\nerror:0A00042E:SSL routines::tlsv1 alert protocol version\nNew, (NONE), Cipher is (NONE)\n'; exit 1 ;;
	-tls1_1) printf 'error:0A0000BF:SSL routines::no protocols available\n'; exit 1 ;;
	3des) printf 'CONNECTED(00000003)\nerror:0A000410:SSL routines::sslv3 alert handshake failure\nNew, (NONE), Cipher is (NONE)\n'; exit 1 ;;
	rsakex) printf 'CONNECTED(00000003)\n---\nNew, TLSv1.2, Cipher is AES128-GCM-SHA256\n'; exit 0 ;;
	esac
	case $name in
	example.com)
		printf 'CONNECTED(00000003)\n---\nServer certificate\n-----BEGIN CERTIFICATE-----\nEC\n-----END CERTIFICATE-----\n'
		printf -- '-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n'
		printf 'Negotiated TLS1.3 group: X25519MLKEM768\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n'
		;;
	old.example.com)
		printf 'Server certificate\n-----BEGIN CERTIFICATE-----\nRSA\n-----END CERTIFICATE-----\n'
		printf 'Server Temp Key: ECDH, prime256v1, 256 bits\n---\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\n'
		;;
	*)
		printf 'CONNECTED(00000003)\n---\nNew, (NONE), Cipher is (NONE)\n'
		exit 1
		;;
	esac
	;;
x509)
	if grep -q '^EC$'; then
		printf '        Signature Algorithm: ecdsa-with-SHA384\n            Public Key Algorithm: id-ecPublicKey\n                Public-Key: (256 bit)\nnotAfter=Feb 27 12:00:00 2027 GMT\n'
	else
		printf '        Signature Algorithm: sha256WithRSAEncryption\n            Public Key Algorithm: rsaEncryption\n                Public-Key: (2048 bit)\nnotAfter=nonsense\n'
	fi
	;;
esac
EOF
printf '#!/bin/sh\necho "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024" >&2\n' >"$t/bin/ssh"
chmod +x "$t/bin/ssh-keygen" "$t/bin/sshd" "$t/bin/openssl" "$t/bin/ssh"

# The login watch's counts: two days of RSA, one of Ed25519.
printf '# heimdall-logins v1 journal 1\nD 2026-10-25 1 1\nK 2026-10-24 RSA 2\nK 2026-10-25 RSA 3\nK 2026-10-25 ED25519 7\nK 2026-10-25 bad 1\n' >"$t/counts"

# nginx: two vhosts with names, TLS settings in an included file.
n=$t/nginx
mkdir -p "$n/sites-enabled" "$n/conf.d" "$t/www/app" "$t/www/old"
printf 'http {\n  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n  include conf.d/*.conf;\n}\n' >"$n/nginx.conf"
printf 'ssl_ecdh_curve X25519MLKEM768:X25519:auto;\nssl_ciphers "ECDHE-RSA-AES128-GCM-SHA256:!aNULL:DES-CBC3-SHA";\n' >"$n/conf.d/tls.conf"
printf 'server {\n  server_name example.com;\n  root %s;\n}\n' "$t/www/app" >"$n/sites-enabled/app"
printf 'server {\n  server_name old.example.com down.example.com *.example.org _;\n  root %s;\n}\n' "$t/www/old" >"$n/sites-enabled/old"
# Something listens on 443 (0.0.0.0:01BB), and on 22.
mkdir -p "$t/net"
printf '  sl  local_address rem_address   st\n   0: 00000000:01BB 00000000:0000 0A\n   1: 00000000:0016 00000000:0000 0A\n' >"$t/net/tcp"
: >"$t/net/tcp6"

run() {
	# shellcheck disable=SC2086 # $sh may be "busybox sh"
	env HEIMDALL_ALLOW_ROOT=1 HEIMDALL_ENV_FILE="$t/missing.env" HEIMDALL_SITES= \
		HEIMDALL_NGINX_DIR="$n" HEIMDALL_NGINX_CONF="$n/nginx.conf" HEIMDALL_SSH_DIR="$t/ssh" HEIMDALL_SSH_KEYGEN="$t/bin/ssh-keygen" \
		HEIMDALL_SSHD="$t/bin/sshd" HEIMDALL_SSH="$t/bin/ssh" HEIMDALL_SSHD_CONFIG="$t/missing_config" HEIMDALL_LOGIN_COUNTS="$t/counts" \
		HEIMDALL_PROC_NET="$t/net" HEIMDALL_OPENSSL="$t/bin/openssl" "$@" $sh "$collect" --crypto
}

got=$(run)
end=$(date -u -d 'Feb 27 12:00:00 2027 GMT' +%s 2>/dev/null) || end=-
case $end in '' | *[!0-9]*) end=- ;; esac
want="v1 hostkey=DSA:1024 hostkey=ED25519:256 hostkey=RSA:2048"
want="$want sshsrc=g kex=sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha1"
want="$want ciphers=chacha20-poly1305@openssh.com,aes256-ctr macs=hmac-sha2-256-etm@openssh.com,hmac-sha1"
want="$want hostkeyalgs=ssh-ed25519,rsa-sha2-512 pubkeyalgs=ssh-ed25519,rsa-sha2-512,ssh-rsa"
want="$want sshhostkeys=ssh_host_ed25519_key,ssh_host_rsa_key sshver=9.6p1"
# awk's for-in order isn't fixed.
for k in "loginkeys=ED25519:7,RSA:5" "loginkeys=RSA:5,ED25519:7"; do
	case $got in *" $k "*) want="$want $k" ;; esac
done
want="$want nginxtls=protocols:TLSv1,TLSv1.2,TLSv1.3;curves:X25519MLKEM768,X25519;ciphers:ECDHE-RSA-AES128-GCM-SHA256,!aNULL,DES-CBC3-SHA openssl=3.0.13"
want="$want tls=example.com|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519MLKEM768|ECDSA:256|ecdsa-with-SHA384|$end"
want="$want tls=old.example.com|TLSv1.2|ECDHE-RSA-AES128-GCM-SHA256|prime256v1|RSA:2048|sha256WithRSAEncryption|-"
want="$want tlsaccept=tls1:0,tls1_1:-,3des:0,rsakex:1"
[ "$got" = "$want" ] || fail "crypto:
got  $got
want $want"
printf 'ok   crypto: host keys, sshd -G, logins, nginx settings, TLS per name (%s)\n' "$sh"

# Without sshd -G: sshd_config's own lines outside Match blocks, "-" for
# the rest. Without the login watch: no loginkeys. Nothing on 443: no TLS.
printf 'KexAlgorithms +mlkem768x25519-sha256\nHostKey /etc/ssh/ssh_host_ed25519_key\nMatch User backup\n  Ciphers aes128-cbc\n  HostKey /etc/ssh/ssh_host_dsa_key\n' >"$t/sshd_config"
: >"$t/net/tcp"
got=$(run HEIMDALL_SSHD="$t/missing" HEIMDALL_SSHD_CONFIG="$t/sshd_config" HEIMDALL_LOGIN_COUNTS="$t/missing")
case $got in
*" sshsrc=files kex=+mlkem768x25519-sha256 ciphers=- macs=- hostkeyalgs=- pubkeyalgs=- sshhostkeys=ssh_host_ed25519_key sshver=9.6p1 nginxtls="*) ;;
*) fail "files: $got" ;;
esac
case $got in *loginkeys* | *" tls="* | *tlsaccept*) fail "no login watch, nothing on 443: $got" ;; esac
printf 'ok   crypto: sshd_config only, no login watch, no TLS (%s)\n' "$sh"

# Nothing at all: just v1.
got=$(run HEIMDALL_SSH_DIR="$t/none" HEIMDALL_SSHD="$t/missing" HEIMDALL_SSHD_CONFIG="$t/missing" \
	HEIMDALL_LOGIN_COUNTS="$t/missing" HEIMDALL_NGINX_CONF="$t/missing" HEIMDALL_OPENSSL="$t/missing")
[ "$got" = v1 ] || fail "none: got '$got'"
printf 'ok   crypto, none (%s)\n' "$sh"
