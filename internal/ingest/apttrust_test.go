// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"testing"
	"time"
)

func TestParseAptTrust(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	const A, B = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	v := "v1 k=/etc/apt/trusted.gpg|" + A + ":-;" + B + ":1700000000 k=/usr/share/keyrings/gone.gpg|? k=inline:sources.list.d/x.sources|" + A + ":- " +
		"k=/etc/apt/../shadow|" + A + ":- k=relative.gpg|" + A + ":- k=/ok.gpg|short:-;" + B + ":soon " +
		"s=sources.list|https://repo.example.com/deb|noble|main,contrib|/usr/share/keyrings/gone.gpg " +
		"s=sources.list.d/x.sources|https://inline.example.com/deb|bookworm|-|inline " +
		"s=sources.list|http://archive.ubuntu.com/ubuntu|noble|main|- " +
		"s=sources.list|https://repo.example.com/deb|noble|main|fpr:" + A + " " +
		"s=sources.list|javascript:alert(1)|noble|main|- s=sources.list|https://x.example.com/|noble|main|$(id) s=only|three|fields"
	tr, ok := parseAptTrust(v, now)
	if !ok {
		t.Fatal("not ok")
	}
	if len(tr.Keyrings) != 4 || len(tr.Keyrings[0].Keys) != 2 || !tr.Keyrings[0].Keys[1].Expires.Equal(time.Unix(1700000000, 0)) ||
		!tr.Keyrings[1].Unreadable || tr.Keyrings[2].Path != "inline:sources.list.d/x.sources" || tr.Keyrings[3].Path != "/ok.gpg" || len(tr.Keyrings[3].Keys) != 0 {
		t.Errorf("keyrings %+v", tr.Keyrings)
	}
	if len(tr.Sources) != 4 || tr.Sources[0].SignedBy != "/usr/share/keyrings/gone.gpg" || len(tr.Sources[0].Components) != 2 ||
		tr.Sources[1].SignedBy != "inline" || tr.Sources[1].Components != nil || tr.Sources[2].SignedBy != "" || tr.Sources[3].SignedBy != "fpr:"+A {
		t.Errorf("sources %+v", tr.Sources)
	}
	for _, bad := range []string{"", "v2 k=x", "k=/a|" + A + ":-"} {
		if _, ok := parseAptTrust(bad, now); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}
