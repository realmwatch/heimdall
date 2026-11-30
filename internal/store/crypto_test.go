// SPDX-License-Identifier: AGPL-3.0-or-later

package store_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/store/storetest"
)

func TestHostCryptoRoundTrip(t *testing.T) {
	st := storetest.New(t)
	ctx := t.Context()
	st.CreateOrg(ctx, "test", "acme", "")
	st.CreateEnv(ctx, "test", "acme", "prod", "")
	st.AddHost(ctx, "test", "acme", "prod", "web-01", nil)
	h, _ := st.HostByName(ctx, "acme", "web-01")
	if c, err := st.HostCryptos(ctx); err != nil || len(c) != 0 {
		t.Fatalf("before: %v %v", c, err)
	}
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	want := store.HostCrypto{
		HostKeys:  []store.CryptoKey{{Type: "RSA", Bits: 2048}, {Type: "ED25519", Bits: 256}},
		SSHSource: "g",
		SSH:       map[string][]string{"kex": {"sntrup761x25519-sha512", "curve25519-sha256"}},
		LoginKeys: map[string]int{"RSA": 3},
		TLS: []store.CryptoTLS{{Name: "example.com", Protocol: "TLSv1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: "X25519",
			Key: store.CryptoKey{Type: "RSA", Bits: 2048}, SigAlg: "sha256WithRSAEncryption", NotAfter: at.Add(30 * 24 * time.Hour)}},
		NginxProtocols: []string{"TLSv1.2", "TLSv1.3"},
	}
	if err := st.SetHostCrypto(ctx, h.ID, store.HostCrypto{}, at); err != nil {
		t.Fatal(err)
	}
	// Replaced, not merged.
	if err := st.SetHostCrypto(ctx, h.ID, want, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c, err := st.HostCryptos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := c[h.ID]
	if !got.SeenAt.Equal(at.Add(time.Hour)) {
		t.Errorf("seen %v", got.SeenAt)
	}
	got.SeenAt = time.Time{}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}
