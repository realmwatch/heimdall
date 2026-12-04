// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogSlow(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	s := &server{log: slog.New(slog.NewTextHandler(&buf, nil))}
	h := s.logSlower(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		w.(http.Flusher).Flush() // the wrapper still flushes
	}), 0)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/crypto?token=secret", nil))
	out := buf.String()
	if !strings.Contains(out, `msg="slow request"`) || !strings.Contains(out, "path=/crypto") || !strings.Contains(out, "status=418") || strings.Contains(out, "secret") {
		t.Errorf("log: %s", out)
	}

	// An event stream is meant to stay open: not slow.
	buf.Reset()
	s.logSlower(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
	}), 0).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/dev/reload", nil))
	if buf.Len() > 0 {
		t.Errorf("event stream logged: %s", buf.String())
	}
}

// /crypto says where its time went, for browsers' developer tools.
func TestCryptoServerTiming(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "http://127.0.0.1:8080", nil)
	seedCryptoHost(t, e, "acme", "web-01", cryptoWeb01)
	st := e.get("/crypto", signedIn(e)).Header().Get("Server-Timing")
	for _, p := range []string{"report;dur=", "news-dns;dur=", "hosts;dur=", "issues;dur=", "edge;dur=", "inventory;dur="} {
		if !strings.Contains(st, p) {
			t.Errorf("Server-Timing %q lacks %s", st, p)
		}
	}
}
