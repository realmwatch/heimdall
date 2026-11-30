// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// OpenSSH's own defaults, by version, for when the collector couldn't run
// `sshd -G` (it needs root on most systems) and sshd_config doesn't set a
// list itself: what sshd offers then is what its version ships with.

var sshVerRe = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]{1,2})\.([0-9]{1,2})(p[0-9]+)?`)

// SSHVersionFromPackage is OpenSSH's version in an openssh-server package
// version ("1:9.6p1-3ubuntu13.20" → "9.6p1"), or "".
func SSHVersionFromPackage(v string) string {
	m := sshVerRe.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return m[1] + "." + m[2] + m[3]
}

// sshVersion is v's major and minor ("9.6p1" → 9, 6).
func sshVersion(v string) (major, minor int, ok bool) {
	m := sshVerRe.FindStringSubmatch(v)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}

// sshAtLeast reports whether v is OpenSSH major.minor or later.
func sshAtLeast(v string, major, minor int) bool {
	a, b, ok := sshVersion(v)
	return ok && (a > major || a == major && b >= minor)
}

// sshDefaults is what OpenSSH v offers when sshd_config doesn't say,
// by HostCrypto.SSH's list names; nil for an unknown version.
//
//   - sntrup761x25519-sha512@openssh.com: offered since 8.5, preferred
//     since 9.0; mlkem768x25519-sha256 preferred since 9.9.
//   - ssh-rsa (SHA-1 signatures) off by default since 8.8.
//   - ssh-dss off by default since 7.0 (and gone in 9.8).
//   - diffie-hellman-group14-sha1 off by default since 8.2.
func sshDefaults(v string) map[string][]string {
	if _, _, ok := sshVersion(v); !ok {
		return nil
	}
	ecdh := []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
	dh := []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}
	var kex []string
	switch {
	case sshAtLeast(v, 9, 9):
		kex = append([]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}, ecdh...)
	case sshAtLeast(v, 9, 0):
		kex = append([]string{"sntrup761x25519-sha512@openssh.com"}, ecdh...)
	case sshAtLeast(v, 8, 5):
		kex = append(slices.Clone(ecdh), "sntrup761x25519-sha512@openssh.com")
	default:
		kex = slices.Clone(ecdh)
	}
	kex = append(kex, dh...)
	if !sshAtLeast(v, 8, 2) {
		kex = append(kex, "diffie-hellman-group14-sha1")
	}
	if !sshAtLeast(v, 7, 0) {
		kex = append(kex, "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1")
	}
	sig := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "rsa-sha2-512", "rsa-sha2-256"}
	if !sshAtLeast(v, 8, 8) {
		sig = append(sig, "ssh-rsa")
	}
	if !sshAtLeast(v, 7, 0) {
		sig = append(sig, "ssh-dss")
	}
	return map[string][]string{
		"kex":     kex,
		"ciphers": {"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		"macs": {"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
			"hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"},
		"hostkeyalgs": sig,
		"pubkeyalgs":  slices.Clone(sig),
	}
}

// sshEffective applies an sshd_config list to OpenSSH's default one
// (def, nil when unknown): "+a,b" appends, "-a,b" removes, "^a,b"
// prepends, anything else replaces. ok is false when the result depends
// on an unknown default.
func sshEffective(set, def []string) (out []string, ok bool) {
	if len(set) == 0 {
		return def, def != nil
	}
	op := set[0][0]
	names := slices.Clone(set)
	switch op {
	case '+', '-', '^':
		names[0] = names[0][1:]
	default:
		return names, true
	}
	if def == nil {
		if op == '-' {
			return nil, false
		}
		return names, false // at least these, plus unknown defaults
	}
	switch op {
	case '+':
		out = slices.Clone(def)
		for _, n := range names {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	case '^':
		out = slices.Clone(names)
		for _, n := range def {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	case '-':
		for _, n := range def {
			drop := false
			for _, pat := range names {
				if wildMatch(pat, n) {
					drop = true
					break
				}
			}
			if !drop {
				out = append(out, n)
			}
		}
	}
	return out, true
}

// wildMatch matches sshd_config's "*" and "?" patterns.
func wildMatch(pat, s string) bool {
	if !strings.ContainsAny(pat, "*?") {
		return pat == s
	}
	re := "^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pat)) + "$"
	m, _ := regexp.MatchString(re, s)
	return m
}

// defaultHostKeys are the host key files sshd loads when sshd_config
// names none.
func defaultHostKeys(v string) []string {
	keys := []string{"ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"}
	if _, _, ok := sshVersion(v); ok && !sshAtLeast(v, 7, 0) {
		keys = append(keys, "ssh_host_dsa_key")
	}
	return keys
}

// hostKeyFile is the file the collector read a host key of type t from
// (it reads /etc/ssh/ssh_host_<type>_key.pub).
func hostKeyFile(t string) string {
	return "ssh_host_" + strings.ToLower(t) + "_key"
}
