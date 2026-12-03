// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"reflect"
	"testing"

	"github.com/realmwatch/heimdall/internal/store"
)

func TestParseTLSTraffic(t *testing.T) {
	got := parseTLSTraffic([]string{"v1 log=ok n=120 proto=TLSv1.3:90,TLSv1.2:28,TLSv1:2 cipher=TLS_AES_128_GCM_SHA256:80,bad$:3 " +
		"group=x25519:45,0x11ec:40,X25519MLKEM768:10,0x9999:4,0x1234:1 old=Old.Example.com:2 future=1"})
	want := &store.CryptoTraffic{Log: "ok", Requests: 120,
		Protocols: []store.TrafficCount{tc("TLSv1.3", 90), tc("TLSv1.2", 28), tc("TLSv1", 2)},
		Ciphers:   []store.TrafficCount{tc("TLS_AES_128_GCM_SHA256", 80)},
		// The hex ML-KEM group is named and added to the named one's;
		// groups nobody can name are "other".
		Groups:   []store.TrafficCount{tc("X25519MLKEM768", 50), tc("x25519", 45), tc("other", 5)},
		OldNames: []store.TrafficCount{tc("old.example.com", 2)}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	for _, v := range [][]string{nil, {"v1 log=ok", "v1 log=none"}, {"v2 log=ok"}, {"v1 n=3"}, {"v1 log=maybe"}} {
		if got := parseTLSTraffic(v); got != nil {
			t.Errorf("%q: %+v", v, got)
		}
	}
	if got := parseTLSTraffic([]string{"v1 log=unreadable n=5 proto=TLSv1.3:5"}); !reflect.DeepEqual(got, &store.CryptoTraffic{Log: "unreadable"}) {
		t.Errorf("unreadable: %+v", got)
	}
}

func tc(name string, n int) store.TrafficCount { return store.TrafficCount{Name: name, N: n} }
