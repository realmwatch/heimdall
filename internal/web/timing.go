// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// slowRequest is how long a request takes before it's logged.
const slowRequest = time.Second

// logSlow logs every request slower than slowRequest, with its path (never
// the query string, which can carry tokens), status and duration. Live
// reload's event stream is left out: it's meant to stay open.
func (s *server) logSlow(next http.Handler) http.Handler { return s.logSlower(next, slowRequest) }

func (s *server) logSlower(next http.Handler, after time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if d := time.Since(start); d >= after && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
			s.log.Info("slow request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "took", d.Round(time.Millisecond))
		}
	})
}

// statusWriter remembers the status a handler sent.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Flush keeps live reload's event stream working through the wrapper.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// phases times a handler's steps for a Server-Timing header, which
// browsers' developer tools show under the request's Timing tab.
type phases struct {
	last  time.Time
	parts []string
}

func newPhases() *phases { return &phases{last: time.Now()} }

// done ends the step called name (a token: letters, digits, hyphens).
func (p *phases) done(name string) {
	now := time.Now()
	p.parts = append(p.parts, fmt.Sprintf("%s;dur=%.1f", name, float64(now.Sub(p.last).Microseconds())/1000))
	p.last = now
}

// set writes the header; call it before the response's status is sent.
func (p *phases) set(w http.ResponseWriter) {
	w.Header().Set("Server-Timing", strings.Join(p.parts, ", "))
}
