// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptoinv

import (
	"regexp"
	"strings"
	"sync"
)

// familyTerms are the words news uses for each family. They're specific
// on purpose: "RSA" alone would match every RSA Conference story, so RSA
// matches only with a key size; and "DSA" alone matches every Debian
// Security Advisory (DSA-5850-1), so DSA only with a word after it.
var familyTerms = map[Family][]string{
	FamilyRSA:        {"RSA-1024", "RSA 1024", "RSA-2048", "RSA 2048", "RSA-3072", "RSA 3072", "RSA-4096", "RSA 4096", "RSA keys", "RSA encryption", "RSA signatures"},
	FamilyDSA:        {"DSA key", "DSA keys", "DSA signatures", "ssh-dss"},
	FamilyECDSA:      {"ECDSA", "P-256", "secp256r1", "prime256v1", "P-384", "secp384r1"},
	FamilyEdDSA:      {"Ed25519", "EdDSA", "Ed448"},
	FamilyDH:         {"Diffie-Hellman", "Logjam", "ffdhe"},
	FamilyECDH:       {"X25519", "Curve25519", "ECDH", "ECDHE"},
	FamilyLatticeCyc: {"ML-KEM", "MLKEM", "Kyber", "ML-DSA", "Dilithium", "module lattice", "module lattices", "cyclotomic"},
	FamilyLatticeNTR: {"sntrup761", "sntrup", "NTRU Prime"},
	FamilyHashBased:  {"SLH-DSA", "SPHINCS+"},
}

// nameTerms are extra words for single algorithms.
var nameTerms = map[string][]string{
	"ssh-rsa":                       {"SHA-1", "SHA1"},
	"sha1withrsaencryption":         {"SHA-1", "SHA1", "SHAttered"},
	"hmac-sha1":                     {"SHA-1", "SHA1"},
	"3des-cbc":                      {"3DES", "Sweet32"},
	"chacha20-poly1305@openssh.com": {"Terrapin", "ChaCha20-Poly1305"},
	"tlsv1":                         {"TLS 1.0"},
	"tlsv1.0":                       {"TLS 1.0"},
	"tlsv1.1":                       {"TLS 1.1"},
	"tlsv1.2":                       {"TLS 1.2"},
	"tlsv1.3":                       {"TLS 1.3"},
}

// Terms are the words that, in a news incident, name a (or its family).
func (a Algorithm) Terms() []string {
	t := []string{a.Name}
	t = append(t, familyTerms[a.Family]...)
	return append(t, nameTerms[strings.ToLower(a.Name)]...)
}

var termCache sync.Map // term → *regexp.Regexp

// advisoryRe are Debian's advisory IDs and name, which say "DSA" without
// meaning the algorithm.
var advisoryRe = regexp.MustCompile(`(?i)\b(DSA|DLA)-[0-9]+(-[0-9]+)?\b|Debian Security Advisor(y|ies)`)

// Mentions reports whether text names a (or its family) as a word.
func (a Algorithm) Mentions(text string) bool { return a.MentionedIn(NewsText(text)) }

// PreparedText is an incident's text made ready for MentionedIn: Debian's
// advisory names taken out, plus a lower-case copy that rules terms out
// without a regular expression. Make it once per incident, not once per
// algorithm: /crypto checks every algorithm against every live incident.
type PreparedText struct{ clean, lower string }

// NewsText prepares text for MentionedIn.
func NewsText(text string) PreparedText {
	clean := advisoryRe.ReplaceAllString(text, " ")
	return PreparedText{clean: clean, lower: strings.ToLower(clean)}
}

// MentionedIn is Mentions on a prepared text. A term the text doesn't
// contain at all is skipped; only one it contains is checked as a word.
func (a Algorithm) MentionedIn(n PreparedText) bool {
	for _, t := range a.Terms() {
		if len(t) < 3 || strings.EqualFold(t, "DSA") || strings.EqualFold(t, "RSA") {
			continue // a bare family name, as a key type with no size
		}
		if !strings.Contains(n.lower, strings.ToLower(t)) {
			continue
		}
		re, ok := termCache.Load(t)
		if !ok {
			re, _ = termCache.LoadOrStore(t, regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])`+regexp.QuoteMeta(t)+`([^A-Za-z0-9]|$)`))
		}
		if re.(*regexp.Regexp).MatchString(n.clean) {
			return true
		}
	}
	return false
}
