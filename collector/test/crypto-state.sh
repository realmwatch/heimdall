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
pkey)
	printf 'Public-Key: (4096 bit)\nModulus:\n    00:c3\n'
	;;
s_client)
	name= probe= conn=
	while [ $# -gt 0 ]; do
		[ "$1" = -servername ] && name=$2
		[ "$1" = -connect ] && conn=$2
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
	# Postfix on 25, through STARTTLS.
	case $conn in *:25)
		printf 'Server certificate\n-----BEGIN CERTIFICATE-----\nRSA\n-----END CERTIFICATE-----\n'
		printf 'Server Temp Key: X25519, 253 bits\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n'
		exit 0
		;;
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
		HEIMDALL_PROC_NET="$t/net" HEIMDALL_OPENSSL="$t/bin/openssl" HEIMDALL_APT_DIR="$t/missing" HEIMDALL_LE_DIR="$t/missing" \
		HEIMDALL_VPN_ETC="$t/missing" HEIMDALL_IP="$t/missing" HEIMDALL_TAILSCALE="$t/missing" "$@" $sh "$collect" --crypto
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

# 0.5.57's additions: Postfix on 25 through STARTTLS, a WireGuard
# interface, Tailscale, strongSwan and OpenVPN configs, certbot's
# lineages, apt's keyrings and a Passport public key.
printf '   2: 00000000:0019 00000000:0000 0A\n' >>"$t/net/tcp"
printf '#!/bin/sh\necho "5: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420"\n' >"$t/bin/ip"
printf '#!/bin/sh\nprintf "1.78.1\\n  tailscale commit: abc\\n"\n' >"$t/bin/tailscale"
cat >"$t/bin/gpg" <<'EOF'
#!/bin/sh
for f; do :; done
case $f in
*vendor.gpg) printf 'pub:-:4096:1:ABCDEF0123456789:1600000000:::-:::scESC::::::23::0:\nsub:-:4096:1:1111:1600000000::::::e::::::23:\n' ;;
*extra.gpg) printf 'pub:-:255:22:FEDCBA9876543210:1700000000:::-:::scESC:::::ed25519:::0:\n' ;;
esac
EOF
chmod +x "$t/bin/ip" "$t/bin/tailscale" "$t/bin/gpg"
mkdir -p "$t/vpn/openvpn/server" "$t/le/renewal" "$t/apt/trusted.gpg.d" "$t/apt/sources.list.d" "$t/keyrings" "$t/www/app/storage"
printf 'config setup\nconn %%default\n  keyexchange=ikev2\nconn site\n  ike=aes256-sha256-modp2048!\n  esp = aes256gcm16-ecp384\n' >"$t/vpn/ipsec.conf"
printf 'dev tun\ncipher AES-256-CBC\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\ntls-version-min 1.2\n' >"$t/vpn/openvpn/server/s.conf"
printf 'version = 2.9.0\narchive_dir = /etc/letsencrypt/archive/example.com\n[renewalparams]\nauthenticator = webroot\n[[webroot_map]]\nexample.com = /var/www/app\nwww.example.com = /var/www/app\n' >"$t/le/renewal/example.com.conf"
printf 'key_type = ecdsa\n[renewalparams]\n' >"$t/le/renewal/ec.example.org.conf"
: >"$t/apt/trusted.gpg.d/vendor.gpg"
: >"$t/keyrings/extra.gpg"
printf 'Types: deb\nURIs: https://repo.example.com/\nSigned-By: %s/keyrings/extra.gpg\n' "$t" >"$t/apt/sources.list.d/x.sources"
echo 'PUBLIC' >"$t/www/app/storage/oauth-public.key"
echo 'PRIVATE' >"$t/www/app/storage/oauth-private.key"
got=$(run HEIMDALL_IP="$t/bin/ip" HEIMDALL_TAILSCALE="$t/bin/tailscale" HEIMDALL_VPN_ETC="$t/vpn" HEIMDALL_LE_DIR="$t/le" \
	HEIMDALL_APT_DIR="$t/apt" HEIMDALL_GPG="$t/bin/gpg")
want="tlsaccept=tls1:0,tls1_1:-,3des:0,rsakex:1 svc=25|smtp|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519|RSA:2048|sha256WithRSAEncryption|-"
want="$want vpn=wireguard|-|1|- vpn=tailscale|1.78.1|1|- vpn=ipsec|-|1|aes256-sha256-modp2048,aes256gcm16-ecp384"
want="$want vpn=openvpn|-|1|AES-256-CBC,AES-256-GCM,CHACHA20-POLY1305,TLSv1.2"
want="$want certbot=ec.example.org|ecdsa|- certbot=example.com|-|example.com,www.example.com"
want="$want aptkey=vendor.gpg|RSA:4096 aptkey=extra.gpg|ED25519:255 appkey=$t/www/app|passport|RSA:4096"
case $got in *" $want") ;; *) fail "0.5.57 parts:
got  $got
want ...$want" ;; esac
printf 'ok   crypto: TLS services, VPNs, certbot, apt keys, Passport key (%s)\n' "$sh"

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
