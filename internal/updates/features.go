// SPDX-License-Identifier: AGPL-3.0-or-later

package updates

import "strings"

// CollectorFeature is something the hub only sees from a Linux collector
// at Since or later: an older one leaves the hub blind to it.
type CollectorFeature struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Since string `json:"since"` // the first release whose collector reports it, "v0.5.53"
	Blind string `json:"blind"` // what the hub can't see without it
}

// Collector feature keys used elsewhere (crypto notes, /crypto's banner).
const (
	FeaturePQInventory = "pq-inventory"
	FeatureTLSProbes   = "tls-probes"
	FeatureCrypto      = "crypto"
	FeatureLoginKeys   = "login-keys"
	FeatureTLSTraffic  = "tls-traffic"
	FeatureAptTrust    = "apt-trust"
)

// CollectorFeatures are the Linux collector's features by the release that
// added them, newest first. Each Since is the first tag whose collector
// sends it (TestCollectorFeatures checks none is past CollectorChanged).
var CollectorFeatures = []CollectorFeature{
	{FeatureAptTrust, "apt repository keys", "v0.5.59",
		"which signing keys apt trusts for which repository, so a vendor's key rotation (apt-get update failing) or a compromised key still trusted shows"},
	{FeaturePQInventory, "Post-quantum inventory", "v0.5.57",
		"TLS on mail, database and LDAP ports, VPNs, apt signing keys, apps' public keys, and which certificates certbot can reissue"},
	{FeatureTLSTraffic, "TLS as negotiated", "v0.5.57",
		"what nginx's TLS requests really negotiate (how much is post-quantum, who still uses TLS 1.0 or 1.1), from the log nginx.tls_log adds"},
	{FeatureTLSProbes, "TLS acceptance tests and SSH host key files", "v0.5.53",
		"whether nginx really accepts TLS 1.0, TLS 1.1, 3DES or RSA key exchange (it reads \"not tested\"), and which host key files sshd loads"},
	{FeatureCrypto, "Cryptographic inventory", "v0.5.52",
		"the SSH and TLS algorithms, host keys and certificates on /crypto"},
	{FeatureLoginKeys, "SSH login key types", "v0.5.52",
		"which SSH key types people log in with (it also needs the login watch: install.sh --watch-logins)"},
	{"node", "Node.js per site", "v0.5.51",
		"every Node.js binary, and which one each site runs and requires"},
	{"sites", "Disabled vhosts", "v0.5.46",
		"which sites' vhosts are disabled, so retired sites look live"},
	{"livepatch", "Live patching", "v0.5.45",
		"the kernel CVEs an applied live patch fixes, so their reboot can't wait"},
	{"apt", "apt list freshness and every PHP-FPM", "v0.5.45",
		"stale apt package lists (pending updates go missing) and PHP-FPM versions beyond the first"},
	{"nginx", "nginx exposure", "v0.5.36",
		"whether nginx's advisories are reachable (HTTP/2, a restart pending after an update)"},
	{"origins", "Package origins", "v0.5.36",
		"third-party packages, which are judged by the distro's advisories instead"},
	{"trips", "App tripwires", "v0.5.34",
		"apps' tripwire reports"},
	{"release", "Release-upgrade leftovers", "v0.5.26",
		"what an in-place release upgrade left behind"},
	{"agents", "Tailnet and agents", "v0.5.5",
		"the host list's tailnet and agent columns"},
	{"ssh", "SSH settings", "v0.4.54",
		"sshd's settings and whether the internet reaches SSH"},
	{"php-use", "Unused PHP", "v0.4.48",
		"which PHP versions nothing uses"},
}

// CollectorFeatureOf is the feature with key, or the zero value.
func CollectorFeatureOf(key string) CollectorFeature {
	for _, f := range CollectorFeatures {
		if f.Key == key {
			return f
		}
	}
	return CollectorFeature{}
}

// MissingFeatures are the features a Linux collector at version v
// ("0.5.51" or "v0.5.51") doesn't report, newest first; none when v
// isn't a release version.
func MissingFeatures(v string) []CollectorFeature {
	v = "v" + strings.TrimPrefix(strings.TrimSpace(v), "v")
	if !tagRe.MatchString(v) {
		return nil
	}
	var out []CollectorFeature
	for _, f := range CollectorFeatures {
		if Newer(f.Since, v) {
			out = append(out, f)
		}
	}
	return out
}

// Lacks reports whether a collector at version v predates the feature with
// key: false when v or the key is unknown.
func Lacks(v, key string) bool {
	for _, f := range MissingFeatures(v) {
		if f.Key == key {
			return true
		}
	}
	return false
}
