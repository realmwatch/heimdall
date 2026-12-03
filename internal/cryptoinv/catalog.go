// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cryptoinv is Heimdall's cryptographic inventory: what each
// algorithm a host's SSH and TLS use is (its family, whether it's a
// post-quantum hybrid, whether a large quantum computer breaks it) and
// how it stands today (ok, legacy or weak).
//
// The statuses follow NIST's transition timeline (NIST IR 8547): 112-bit
// security (RSA-2048, 2048-bit finite-field Diffie-Hellman) is deprecated
// after 2030, and every quantum-vulnerable algorithm is disallowed after
// 2035. "weak" is what's already broken or disallowed now (SHA-1
// signatures, DSA, RSA under 2048 bits, TLS 1.0 and 1.1, RC4, 3DES, CBC
// SSH ciphers, MD5 and SHA-1 MACs, SHA-1 key exchange); only that raises
// a finding. "legacy" is still allowed but on the way out. Recording the
// exact names, not a yes/no, is what lets "which hosts use X?" be answered
// for any X when an advisory names one.
package cryptoinv

import (
	"regexp"
	"strconv"
	"strings"
)

// Family is what an algorithm is built on.
type Family string

const (
	FamilyRSA        Family = "rsa"
	FamilyDSA        Family = "dsa"
	FamilyECDSA      Family = "ecdsa"
	FamilyEdDSA      Family = "eddsa"
	FamilyDH         Family = "dh"
	FamilyECDH       Family = "ecdh"
	FamilyLatticeCyc Family = "lattice-cyclotomic" // ML-KEM (Kyber), ML-DSA (Dilithium)
	FamilyLatticeNTR Family = "lattice-ntru-prime" // sntrup761
	FamilyHashBased  Family = "hash-based"         // SLH-DSA (SPHINCS+)
	FamilySymmetric  Family = "symmetric"
	FamilyMAC        Family = "mac"
	FamilyHash       Family = "hash"
	FamilyProtocol   Family = "protocol"
	FamilyUnknown    Family = "unknown"
)

// Families lists every family, in the order pages show them.
var Families = []Family{FamilyRSA, FamilyDSA, FamilyECDSA, FamilyEdDSA, FamilyDH, FamilyECDH,
	FamilyLatticeCyc, FamilyLatticeNTR, FamilyHashBased, FamilySymmetric, FamilyMAC, FamilyHash, FamilyProtocol, FamilyUnknown}

// Status is how an algorithm stands today.
type Status string

const (
	StatusOK     Status = "ok"
	StatusLegacy Status = "legacy" // allowed, deprecated after 2030 (NIST IR 8547)
	StatusWeak   Status = "weak"   // broken or disallowed now: raises a finding
)

// Statuses lists every status, worst last.
var Statuses = []Status{StatusOK, StatusLegacy, StatusWeak}

// Algorithm is what the catalog knows about one name.
type Algorithm struct {
	Name   string `json:"name"` // as seen ("curve25519-sha256", "RSA-2048", "TLSv1.3")
	Family Family `json:"family"`
	// Hybrid: a post-quantum algorithm combined with a classical one
	// (sntrup761x25519-sha512, X25519MLKEM768), so it stays as strong as
	// the classical half if the post-quantum half falls.
	Hybrid bool `json:"hybrid,omitempty"`
	// PostQuantum: resists a large quantum computer (a hybrid or a pure
	// post-quantum algorithm). Symmetric ciphers, MACs and hashes count:
	// Grover's algorithm only halves their strength.
	PostQuantum bool `json:"post_quantum,omitempty"`
	// QuantumVulnerable: Shor's algorithm on a large quantum computer
	// breaks it (RSA, DSA, elliptic curves, Diffie-Hellman).
	QuantumVulnerable bool   `json:"quantum_vulnerable,omitempty"`
	Status            Status `json:"status"`
	Note              string `json:"note,omitempty"` // why it's legacy or weak, or what it is
	// Kind says what a TLS cipher suite is made of ("TLS 1.2 suite:
	// RSA key exchange (no forward secrecy), AES-128-GCM"); "" for the
	// rest, whose family says it.
	Kind string `json:"kind,omitempty"`
}

// FamilyNames name each family for people.
var FamilyNames = map[Family]string{
	FamilyRSA: "RSA", FamilyDSA: "DSA", FamilyECDSA: "ECDSA", FamilyEdDSA: "EdDSA", FamilyDH: "Diffie-Hellman",
	FamilyECDH: "Elliptic-curve Diffie-Hellman", FamilyLatticeCyc: "Lattice (ML-KEM, ML-DSA)", FamilyLatticeNTR: "Lattice (NTRU Prime)",
	FamilyHashBased: "Hash-based", FamilySymmetric: "Symmetric cipher", FamilyMAC: "MAC", FamilyHash: "Hash",
	FamilyProtocol: "Protocol version", FamilyUnknown: "Unknown",
}

// What says what a is: its Kind, or its family's name.
func (a Algorithm) What() string {
	if a.Kind != "" {
		return a.Kind
	}
	return FamilyNames[a.Family]
}

type entry struct {
	family Family
	hybrid bool
	pq     bool // post-quantum (hybrid or pure)
	status Status
	note   string
	kind   string
}

var (
	note1 = "SHA-1 signature: collisions are practical"
	cbc   = "CBC mode in SSH: vulnerable to plaintext recovery; use AES-GCM, AES-CTR or ChaCha20-Poly1305"
	nist  = "112-bit security: NIST deprecates it after 2030"
)

// catalog is keyed by lowercase name. Keys (RSA-2048, ECDSA-256) and
// finite-field DH sizes are rules in Lookup, not entries.
var catalog = map[string]entry{
	// SSH key exchange.
	"curve25519-sha256":                    {family: FamilyECDH},
	"curve25519-sha256@libssh.org":         {family: FamilyECDH},
	"ecdh-sha2-nistp256":                   {family: FamilyECDH},
	"ecdh-sha2-nistp384":                   {family: FamilyECDH},
	"ecdh-sha2-nistp521":                   {family: FamilyECDH},
	"diffie-hellman-group-exchange-sha256": {family: FamilyDH},
	"diffie-hellman-group-exchange-sha1":   {family: FamilyDH, status: StatusWeak, note: "SHA-1 key exchange"},
	"diffie-hellman-group1-sha1":           {family: FamilyDH, status: StatusWeak, note: "1024-bit group and SHA-1 (Logjam)"},
	"diffie-hellman-group14-sha1":          {family: FamilyDH, status: StatusWeak, note: "SHA-1 key exchange"},
	"diffie-hellman-group14-sha256":        {family: FamilyDH, status: StatusLegacy, note: "2048-bit group: " + nist},
	"diffie-hellman-group15-sha512":        {family: FamilyDH},
	"diffie-hellman-group16-sha512":        {family: FamilyDH},
	"diffie-hellman-group17-sha512":        {family: FamilyDH},
	"diffie-hellman-group18-sha512":        {family: FamilyDH},
	"sntrup761x25519-sha512":               {family: FamilyLatticeNTR, hybrid: true, pq: true, note: "post-quantum hybrid: Streamlined NTRU Prime with X25519 (OpenSSH 9.0+)"},
	"sntrup761x25519-sha512@openssh.com":   {family: FamilyLatticeNTR, hybrid: true, pq: true, note: "post-quantum hybrid: Streamlined NTRU Prime with X25519 (OpenSSH 8.5+)"},
	"mlkem768x25519-sha256":                {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: ML-KEM-768 with X25519 (OpenSSH 9.9+)"},
	"mlkem768nistp256-sha256":              {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: ML-KEM-768 with P-256"},
	"mlkem1024nistp384-sha384":             {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: ML-KEM-1024 with P-384"},

	// SSH ciphers.
	"chacha20-poly1305@openssh.com": {family: FamilySymmetric, pq: true},
	"aes128-ctr":                    {family: FamilySymmetric, pq: true},
	"aes192-ctr":                    {family: FamilySymmetric, pq: true},
	"aes256-ctr":                    {family: FamilySymmetric, pq: true},
	"aes128-gcm@openssh.com":        {family: FamilySymmetric, pq: true},
	"aes256-gcm@openssh.com":        {family: FamilySymmetric, pq: true},
	"aes128-cbc":                    {family: FamilySymmetric, pq: true, status: StatusWeak, note: cbc},
	"aes192-cbc":                    {family: FamilySymmetric, pq: true, status: StatusWeak, note: cbc},
	"aes256-cbc":                    {family: FamilySymmetric, pq: true, status: StatusWeak, note: cbc},
	"rijndael-cbc@lysator.liu.se":   {family: FamilySymmetric, pq: true, status: StatusWeak, note: cbc},
	"3des-cbc":                      {family: FamilySymmetric, status: StatusWeak, note: "3DES: 64-bit blocks (Sweet32)"},
	"blowfish-cbc":                  {family: FamilySymmetric, status: StatusWeak, note: "64-bit blocks"},
	"cast128-cbc":                   {family: FamilySymmetric, status: StatusWeak, note: "64-bit blocks"},
	"arcfour":                       {family: FamilySymmetric, status: StatusWeak, note: "RC4 is broken"},
	"arcfour128":                    {family: FamilySymmetric, status: StatusWeak, note: "RC4 is broken"},
	"arcfour256":                    {family: FamilySymmetric, status: StatusWeak, note: "RC4 is broken"},

	// SSH MACs.
	"hmac-sha2-256":                 {family: FamilyMAC, pq: true},
	"hmac-sha2-512":                 {family: FamilyMAC, pq: true},
	"hmac-sha2-256-etm@openssh.com": {family: FamilyMAC, pq: true},
	"hmac-sha2-512-etm@openssh.com": {family: FamilyMAC, pq: true},
	"umac-64@openssh.com":           {family: FamilyMAC, pq: true, status: StatusLegacy, note: "64-bit tag"},
	"umac-64-etm@openssh.com":       {family: FamilyMAC, pq: true, status: StatusLegacy, note: "64-bit tag"},
	"umac-128@openssh.com":          {family: FamilyMAC, pq: true},
	"umac-128-etm@openssh.com":      {family: FamilyMAC, pq: true},
	"hmac-sha1":                     {family: FamilyMAC, status: StatusLegacy, note: "SHA-1 based: HMAC-SHA1 isn't broken, but it's on the way out (OpenSSH still offers it by default)"},
	"hmac-sha1-96":                  {family: FamilyMAC, status: StatusWeak, note: "truncated SHA-1 MAC"},
	"hmac-sha1-etm@openssh.com":     {family: FamilyMAC, status: StatusLegacy, note: "SHA-1 based"},
	"hmac-sha1-96-etm@openssh.com":  {family: FamilyMAC, status: StatusWeak, note: "truncated SHA-1 MAC"},
	"hmac-md5":                      {family: FamilyMAC, status: StatusWeak, note: "MD5 MAC"},
	"hmac-md5-96":                   {family: FamilyMAC, status: StatusWeak, note: "MD5 MAC"},
	"hmac-md5-etm@openssh.com":      {family: FamilyMAC, status: StatusWeak, note: "MD5 MAC"},
	"hmac-md5-96-etm@openssh.com":   {family: FamilyMAC, status: StatusWeak, note: "MD5 MAC"},

	// SSH signature (host key and public key) algorithms. -cert-v01
	// variants are folded in by Lookup.
	"ssh-ed25519":                        {family: FamilyEdDSA},
	"sk-ssh-ed25519@openssh.com":         {family: FamilyEdDSA},
	"ssh-ed448":                          {family: FamilyEdDSA},
	"ecdsa-sha2-nistp256":                {family: FamilyECDSA},
	"ecdsa-sha2-nistp384":                {family: FamilyECDSA},
	"ecdsa-sha2-nistp521":                {family: FamilyECDSA},
	"sk-ecdsa-sha2-nistp256@openssh.com": {family: FamilyECDSA},
	"rsa-sha2-256":                       {family: FamilyRSA},
	"rsa-sha2-512":                       {family: FamilyRSA},
	"ssh-rsa":                            {family: FamilyRSA, status: StatusWeak, note: note1 + " (ssh-rsa signs with SHA-1; rsa-sha2-256 and -512 use the same keys)"},
	"ssh-dss":                            {family: FamilyDSA, status: StatusWeak, note: "DSA: 1024-bit keys, removed from OpenSSH"},

	// Key types (host keys and login keys), without a size.
	"ed25519":    {family: FamilyEdDSA},
	"ed25519-sk": {family: FamilyEdDSA},
	"ed448":      {family: FamilyEdDSA},
	"ecdsa":      {family: FamilyECDSA},
	"ecdsa-sk":   {family: FamilyECDSA},
	"dsa":        {family: FamilyDSA, status: StatusWeak, note: "DSA: 1024-bit keys, removed from OpenSSH"},
	"rsa":        {family: FamilyRSA, note: "size unknown"},

	// TLS protocols.
	"sslv2":   {family: FamilyProtocol, status: StatusWeak, note: "broken"},
	"sslv3":   {family: FamilyProtocol, status: StatusWeak, note: "broken (POODLE)"},
	"tlsv1":   {family: FamilyProtocol, status: StatusWeak, note: "TLS 1.0 is deprecated (RFC 8996)"},
	"tlsv1.0": {family: FamilyProtocol, status: StatusWeak, note: "TLS 1.0 is deprecated (RFC 8996)"},
	"tlsv1.1": {family: FamilyProtocol, status: StatusWeak, note: "TLS 1.1 is deprecated (RFC 8996)"},
	"tlsv1.2": {family: FamilyProtocol},
	"tlsv1.3": {family: FamilyProtocol},

	// TLS key-exchange groups.
	"x25519":             {family: FamilyECDH},
	"x448":               {family: FamilyECDH},
	"prime256v1":         {family: FamilyECDH},
	"secp256r1":          {family: FamilyECDH},
	"p-256":              {family: FamilyECDH},
	"secp384r1":          {family: FamilyECDH},
	"p-384":              {family: FamilyECDH},
	"secp521r1":          {family: FamilyECDH},
	"p-521":              {family: FamilyECDH},
	"ffdhe2048":          {family: FamilyDH, status: StatusLegacy, note: nist},
	"ffdhe3072":          {family: FamilyDH},
	"ffdhe4096":          {family: FamilyDH},
	"ffdhe6144":          {family: FamilyDH},
	"ffdhe8192":          {family: FamilyDH},
	"x25519mlkem768":     {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: X25519 with ML-KEM-768 (OpenSSL 3.5+)"},
	"secp256r1mlkem768":  {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: P-256 with ML-KEM-768"},
	"secp384r1mlkem1024": {family: FamilyLatticeCyc, hybrid: true, pq: true, note: "post-quantum hybrid: P-384 with ML-KEM-1024"},
	"x25519kyber768draft00": {family: FamilyLatticeCyc, hybrid: true, pq: true, status: StatusLegacy,
		note: "pre-standard Kyber draft, replaced by X25519MLKEM768"},
	"mlkem512":  {family: FamilyLatticeCyc, pq: true, note: "pure post-quantum, not hybrid: nothing classical backs it up"},
	"mlkem768":  {family: FamilyLatticeCyc, pq: true, note: "pure post-quantum, not hybrid: nothing classical backs it up"},
	"mlkem1024": {family: FamilyLatticeCyc, pq: true, note: "pure post-quantum, not hybrid: nothing classical backs it up"},

	// Certificate signature algorithms, as openssl names them.
	"sha256withrsaencryption": {family: FamilyRSA},
	"sha384withrsaencryption": {family: FamilyRSA},
	"sha512withrsaencryption": {family: FamilyRSA},
	"rsassa-pss":              {family: FamilyRSA},
	"sha1withrsaencryption":   {family: FamilyRSA, status: StatusWeak, note: note1},
	"md5withrsaencryption":    {family: FamilyRSA, status: StatusWeak, note: "MD5 signature"},
	"ecdsa-with-sha256":       {family: FamilyECDSA},
	"ecdsa-with-sha384":       {family: FamilyECDSA},
	"ecdsa-with-sha512":       {family: FamilyECDSA},
	"ecdsa-with-sha1":         {family: FamilyECDSA, status: StatusWeak, note: note1},
	"dsawithsha1":             {family: FamilyDSA, status: StatusWeak, note: note1},
	"ml-dsa-44":               {family: FamilyLatticeCyc, pq: true},
	"ml-dsa-65":               {family: FamilyLatticeCyc, pq: true},
	"ml-dsa-87":               {family: FamilyLatticeCyc, pq: true},

	// VPNs. WireGuard is one fixed suite; strongSwan's and OpenVPN's
	// names are mapped onto these by vpnOf.
	"wireguard": {family: FamilyECDH, kind: "WireGuard: Noise IK with Curve25519, ChaCha20-Poly1305 and BLAKE2s",
		note: "classical key exchange; a preshared key on every peer adds a symmetric layer that resists a quantum computer"},
	"aes-128-gcm":       {family: FamilySymmetric, pq: true},
	"aes-192-gcm":       {family: FamilySymmetric, pq: true},
	"aes-256-gcm":       {family: FamilySymmetric, pq: true},
	"aes-128-cbc":       {family: FamilySymmetric, pq: true, status: StatusLegacy, note: "CBC: prefer AES-GCM or ChaCha20-Poly1305"},
	"aes-192-cbc":       {family: FamilySymmetric, pq: true, status: StatusLegacy, note: "CBC: prefer AES-GCM or ChaCha20-Poly1305"},
	"aes-256-cbc":       {family: FamilySymmetric, pq: true, status: StatusLegacy, note: "CBC: prefer AES-GCM or ChaCha20-Poly1305"},
	"chacha20-poly1305": {family: FamilySymmetric, pq: true},
	"bf-cbc":            {family: FamilySymmetric, status: StatusWeak, note: "Blowfish: 64-bit blocks (Sweet32)"},
	"des-ede3-cbc":      {family: FamilySymmetric, status: StatusWeak, note: "3DES: 64-bit blocks (Sweet32)"},
	"des-cbc":           {family: FamilySymmetric, status: StatusWeak, note: "DES: 56-bit key"},
	"hmac-sha2-384":     {family: FamilyMAC, pq: true},
	"sha1":              {family: FamilyHash, status: StatusLegacy, note: "SHA-1 based"},
	"sha256":            {family: FamilyHash, pq: true},
	"sha384":            {family: FamilyHash, pq: true},
	"sha512":            {family: FamilyHash, pq: true},
	"md5":               {family: FamilyHash, status: StatusWeak, note: "MD5 is broken"},
}

// cnsa2Names are the algorithms NSA's CNSA 2.0 suite allows (lowercase):
// ML-KEM-1024 key exchange, ML-DSA-87 signatures, AES-256 and SHA-384 or
// SHA-512. Hybrids with ML-KEM-1024 count.
var cnsa2Names = map[string]bool{
	"mlkem1024": true, "secp384r1mlkem1024": true, "mlkem1024nistp384-sha384": true, "ml-dsa-87": true,
	"aes256-ctr": true, "aes256-gcm@openssh.com": true, "tls_aes_256_gcm_sha384": true, "aes-256-gcm": true,
	"hmac-sha2-512": true, "hmac-sha2-512-etm@openssh.com": true, "hmac-sha2-384": true, "sha384": true, "sha512": true,
	"tlsv1.3": true,
}

// CNSA2 reports whether NSA's CNSA 2.0 suite allows the algorithm.
func (a Algorithm) CNSA2() bool {
	low := strings.ToLower(a.Name)
	return cnsa2Names[low] || strings.HasPrefix(low, "lms") || strings.HasPrefix(low, "xmss")
}

var (
	keyRe   = regexp.MustCompile(`^(?i)(rsa|dsa|ecdsa|ecdsa-sk|ed25519|ed25519-sk|ed448|dh)-([0-9]{3,5})$`)
	slhRe   = regexp.MustCompile(`^(?i)slh-dsa`)
	mldsaRe = regexp.MustCompile(`^(?i)ml-dsa`)
)

// Lookup describes name, case-insensitively. Keys and DH sizes are
// "<TYPE>-<bits>" (RSA-2048, ECDSA-256, DH-2048); OpenSSH's -cert-v01
// variants are their base algorithm's. An unknown name is family
// unknown, status ok: the catalog only flags what it knows.
func Lookup(name string) Algorithm {
	a := Algorithm{Name: name, Family: FamilyUnknown, Status: StatusOK}
	low := strings.ToLower(name)
	low = strings.Replace(low, "-cert-v01@openssh.com", "", 1)
	if e, ok := catalog[low]; ok {
		return a.with(e)
	}
	if strings.HasSuffix(low, "-cert") { // a login key type: RSA-CERT
		if e, ok := catalog[strings.TrimSuffix(low, "-cert")]; ok {
			return a.with(e)
		}
	}
	if m := keyRe.FindStringSubmatch(name); m != nil {
		bits, _ := strconv.Atoi(m[2])
		return a.with(sized(strings.ToLower(m[1]), bits))
	}
	if slhRe.MatchString(name) {
		return a.with(entry{family: FamilyHashBased, pq: true})
	}
	if mldsaRe.MatchString(name) {
		return a.with(entry{family: FamilyLatticeCyc, pq: true})
	}
	if e, ok := tlsCipher(name); ok {
		return a.with(e)
	}
	return a
}

func (a Algorithm) with(e entry) Algorithm {
	a.Family, a.Hybrid, a.PostQuantum, a.Note, a.Kind = e.family, e.hybrid, e.pq, e.note, e.kind
	if e.status != "" {
		a.Status = e.status
	}
	switch e.family {
	case FamilyRSA, FamilyDSA, FamilyECDSA, FamilyEdDSA, FamilyDH, FamilyECDH:
		a.QuantumVulnerable = true
	}
	return a
}

// sized classifies a key or DH group by its size.
func sized(kind string, bits int) entry {
	switch kind {
	case "rsa", "dh":
		f := FamilyRSA
		if kind == "dh" {
			f = FamilyDH
		}
		switch {
		case bits < 2048:
			return entry{family: f, status: StatusWeak, note: strconv.Itoa(bits) + " bits: under 2048 is breakable now"}
		case bits < 3072:
			return entry{family: f, status: StatusLegacy, note: nist}
		}
		return entry{family: f}
	case "dsa":
		return entry{family: FamilyDSA, status: StatusWeak, note: "DSA: removed from OpenSSH"}
	case "ecdsa", "ecdsa-sk":
		if bits < 224 {
			return entry{family: FamilyECDSA, status: StatusWeak, note: "curve under 224 bits"}
		}
		return entry{family: FamilyECDSA}
	}
	return entry{family: FamilyEdDSA}
}

// tlsCipher classifies an OpenSSL cipher-suite name
// (ECDHE-RSA-AES128-GCM-SHA256, TLS_AES_256_GCM_SHA384).
func tlsCipher(name string) (entry, bool) {
	u := strings.ToUpper(name)
	if strings.HasPrefix(u, "TLS_") {
		if strings.Contains(u, "_GCM_") || strings.Contains(u, "CHACHA20") || strings.Contains(u, "_CCM") {
			return entry{family: FamilySymmetric, pq: true, kind: "TLS 1.3 suite: " + suiteCipher(u)}, true
		}
		return entry{}, false
	}
	if !strings.Contains(u, "-") || strings.ContainsAny(u, " ,:") {
		return entry{}, false
	}
	kex := "ECDHE key exchange"
	switch {
	case strings.HasPrefix(u, "DHE-") || strings.HasPrefix(u, "EDH-"):
		kex = "DHE key exchange"
	case !strings.HasPrefix(u, "ECDHE-"):
		kex = "RSA key exchange (no forward secrecy)"
	}
	kind := "TLS 1.2 suite: " + kex + ", " + suiteCipher(u)
	switch {
	case strings.Contains(u, "RC4"):
		return entry{family: FamilySymmetric, status: StatusWeak, note: "RC4 is broken", kind: kind}, true
	case strings.Contains(u, "DES-CBC3") || strings.Contains(u, "3DES") || strings.Contains(u, "-DES-"):
		return entry{family: FamilySymmetric, status: StatusWeak, note: "3DES: 64-bit blocks (Sweet32)", kind: kind}, true
	case strings.Contains(u, "NULL") || strings.Contains(u, "EXP-") || strings.Contains(u, "EXPORT"):
		return entry{family: FamilySymmetric, status: StatusWeak, note: "no encryption, or export-grade", kind: kind}, true
	case !strings.HasPrefix(u, "ECDHE-") && !strings.HasPrefix(u, "DHE-") && (strings.Contains(u, "AES") || strings.Contains(u, "CAMELLIA") || strings.Contains(u, "ARIA")):
		return entry{family: FamilyRSA, status: StatusLegacy, note: "RSA key exchange: no forward secrecy", kind: kind}, true
	case strings.Contains(u, "AES") || strings.Contains(u, "CHACHA20") || strings.Contains(u, "CAMELLIA") || strings.Contains(u, "ARIA"):
		return entry{family: FamilySymmetric, pq: true, kind: kind}, true
	}
	return entry{}, false
}

// suiteCipher is the bulk cipher in an upper-case suite name.
func suiteCipher(u string) string {
	switch {
	case strings.Contains(u, "CHACHA20"):
		return "ChaCha20-Poly1305"
	case strings.Contains(u, "AES128-GCM") || strings.Contains(u, "AES_128_GCM"):
		return "AES-128-GCM"
	case strings.Contains(u, "AES256-GCM") || strings.Contains(u, "AES_256_GCM"):
		return "AES-256-GCM"
	case strings.Contains(u, "CCM"):
		return "AES-CCM"
	case strings.Contains(u, "AES128"):
		return "AES-128-CBC"
	case strings.Contains(u, "AES256"):
		return "AES-256-CBC"
	case strings.Contains(u, "CAMELLIA"):
		return "Camellia-CBC"
	case strings.Contains(u, "ARIA"):
		return "ARIA"
	case strings.Contains(u, "DES-CBC3") || strings.Contains(u, "3DES"):
		return "3DES"
	case strings.Contains(u, "RC4"):
		return "RC4"
	case strings.Contains(u, "NULL"):
		return "no encryption"
	}
	return "other cipher"
}

// KeyName is a key's catalog name: "RSA-2048", or the bare type when the
// size is unknown ("RSA"). Ed25519 and Ed448 have one size, so no number.
func KeyName(typ string, bits int) string {
	t := strings.ToUpper(typ)
	if bits <= 0 || strings.HasPrefix(t, "ED") {
		return t
	}
	return t + "-" + strconv.Itoa(bits)
}
