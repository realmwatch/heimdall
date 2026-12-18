// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/netx"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func byVersion(rs []Release) map[string]string {
	out := map[string]string{}
	for _, r := range rs {
		out[r.Version] = r.Date.Format(time.DateOnly)
	}
	return out
}

func TestParsePHP(t *testing.T) {
	rs, err := ParsePHP(read(t, "php8.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := byVersion(rs)
	want := map[string]string{"8.3.14": "2024-11-21", "8.3.13": "2024-10-24", "8.2.26": "2024-11-21",
		"8.3.99": "2025-06-05", "8.1.99": "2021-06-25"} // one-digit day, a month in full
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for v, d := range want {
		if got[v] != d {
			t.Errorf("%s: got %q, want %q", v, got[v], d)
		}
	}
	if _, err := ParsePHP([]byte(`[]`)); err == nil {
		t.Error("an array isn't php.net's shape")
	}
}

func TestParseNode(t *testing.T) {
	rs, err := ParseNode(read(t, "node.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := byVersion(rs)
	want := map[string]string{"22.1.0": "2024-05-02", "20.11.1": "2024-02-13", "20.11.0": "2024-01-09"}
	if len(got) != len(want) { // no pre-release, no bad date
		t.Fatalf("got %v, want %v", got, want)
	}
	for v, d := range want {
		if got[v] != d {
			t.Errorf("%s: got %q, want %q", v, got[v], d)
		}
	}
}

func TestParsePython(t *testing.T) {
	rs, err := ParsePython(read(t, "python.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := byVersion(rs)
	want := map[string]string{"3.12.1": "2023-12-08", "3.12.0": "2023-10-02", "2.7.18": "2020-04-20"}
	if len(got) != len(want) { // no release candidate
		t.Fatalf("got %v, want %v", got, want)
	}
	for v, d := range want {
		if got[v] != d {
			t.Errorf("%s: got %q, want %q", v, got[v], d)
		}
	}
}

func TestProduct(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		switch {
		case r.URL.Path == "/php" && r.URL.Query().Get("version") == "8":
			w.Write(read(t, "php8.json"))
		case r.URL.Path == "/php":
			w.Write([]byte(`{}`)) // no releases in that major
		case r.URL.Path == "/node":
			w.Write(read(t, "node.json"))
		case r.URL.Path == "/py":
			w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{HTTP: netx.NewForTest(srv.Client()), PHPURL: srv.URL + "/php?json&version=",
		NodeURL: srv.URL + "/node", PythonURL: srv.URL + "/py"}
	ctx := context.Background()
	php, err := c.Product(ctx, ProductPHP)
	if err != nil || len(php) != 5 {
		t.Fatalf("php: %d releases, %v", len(php), err)
	}
	if !slices.ContainsFunc(paths, func(p string) bool { return strings.HasSuffix(p, "version=5") }) {
		t.Errorf("PHP 5 wasn't asked for: %v", paths)
	}
	if node, err := c.Product(ctx, ProductNodeJS); err != nil || len(node) != 3 || node[0].Product != ProductNodeJS {
		t.Errorf("nodejs: %v, %v", node, err)
	}
	if _, err := c.Product(ctx, ProductPython); err == nil {
		t.Error("python: no releases should be an error")
	}
	if _, err := c.Product(ctx, "ubuntu"); err == nil || Supported("ubuntu") {
		t.Error("ubuntu isn't a release list")
	}
}
