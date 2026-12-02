// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

// The host tool carries the host's cryptographic inventory, each item
// through the catalog.
func TestHostToolCrypto(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	now := time.Now()
	_, h := storetest.SeedKernelCases(t, e.st, "acme", now)
	if err := e.st.SetHostCrypto(ctx, h.ID, store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "RSA", Bits: 2048}},
		SSHSource: "g",
		SSH:       map[string][]string{"kex": {"mlkem768x25519-sha256", "diffie-hellman-group1-sha1"}},
	}, now); err != nil {
		t.Fatal(err)
	}
	res := e.tool("host", map[string]any{"host": h.Name})
	b, _ := json.Marshal(res["data"].(map[string]any)["crypto"])
	for _, want := range []string{
		`"ssh_pq":"mlkem768x25519-sha256"`, `"severity":"medium"`,
		`{"area":"ssh-hostkey","family":"rsa","name":"RSA-2048","note":"112-bit security: NIST deprecates it after 2030","quantum_vulnerable":true,"status":"legacy","where":"sshd"}`,
		`{"area":"ssh-kex","family":"lattice-cyclotomic","hybrid":true,"name":"mlkem768x25519-sha256",`,
		`"weak":[{"area":"ssh-kex","family":"dh","name":"diffie-hellman-group1-sha1"`,
		`"issues":[{"action":"ssh.crypto_defaults","detail":"diffie-hellman-group1-sha1","fix":["KexAlgorithms -diffie-hellman-group1-sha1"],"key":"ssh-weak","kind":"ssh_weak_algs","verdict":"accepted"}`,
		`{"detail":"SSH host key","key":"rsa-2048","kind":"rsa_2048","verdict":"plan"}`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("crypto lacks %s\n%s", want, b)
		}
	}
}

// The host tool says what the host's collector leaves the hub blind to.
func TestHostToolCollector(t *testing.T) {
	e := newEnv(t)
	_, h := storetest.SeedKernelCases(t, e.st, "acme", time.Now())
	res := e.tool("host", map[string]any{"host": h.Name})
	b, _ := json.Marshal(res["data"].(map[string]any)["host"].(map[string]any)["collector"])
	for _, want := range []string{`"version":"0.4.13"`, `"behind":true`,
		`"key":"tls-probes","name":"TLS acceptance tests and SSH host key files","since":"v0.5.53"}`,
		`"key":"php-use","name":"Unused PHP","since":"v0.4.48"}]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("collector lacks %s\n%s", want, b)
		}
	}
}
