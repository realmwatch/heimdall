// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/heimdall/internal/store/storetest"
)

func aptAuthJSON(host, at string, failures ...map[string]string) string {
	f := []map[string]string{}
	f = append(f, failures...)
	b, _ := json.Marshal(map[string]any{"org": "acme", "apt_auth": map[string]any{host: map[string]any{"at": at, "failures": f}}})
	return string(b)
}

func TestAptKeyRotationTool(t *testing.T) {
	e := newEnv(t)
	d := e.tool("apt_key_rotation", map[string]any{"id": "redis-2026-12"})["data"].(map[string]any)
	if d["rev"] != float64(1) || d["fpr"] != "7D18B3118601AE8E7164060C1DAFBC586C45B649" || d["registrable_domain"] != "redis.io" ||
		d["key_url"] != "https://packages.redis.io/keys/deb" || d["keyring_path"] != "/usr/share/keyrings/redis-archive-keyring.gpg" ||
		d["builtin"] != true || d["current"] != true || d["incident_date"] != "2026-12-14" || len(d["compromised_fprs"].([]any)) != 1 || d["updated_at"] == nil {
		t.Errorf("rotation: %v", d)
	}
	if d := e.tool("apt_key_rotation", map[string]any{"id": "redis-2026-12", "rev": 2})["data"].(map[string]any); d["current"] != false || d["rev"] != float64(1) {
		t.Errorf("stale rev: %v", d)
	}
	res := e.call("tools/call", map[string]any{"name": "apt_key_rotation", "arguments": map[string]any{"id": "nope"}})
	if r, _ := res["result"].(map[string]any); r == nil || r["isError"] != true {
		t.Errorf("unknown id: %v", res)
	}
}

// apt_auth alone (no proposal): a host's refresh failures, newest first,
// shown on the host and blocking its patching until the rotation's
// applied.
func TestAptAuthReport(t *testing.T) {
	e := newEnv(t)
	now := time.Now()
	_, local := storetest.SeedKernelCases(t, e.st, "acme", now)
	tok := e.changeToken("acme")
	at := now.Add(-time.Minute).UTC().Format(time.RFC3339)
	redis := map[string]string{"uri": "https://packages.redis.io/deb", "suite": "noble", "error": "NO_PUBKEY", "key": "1dafbc586c45b649"}
	if w := e.report(tok, aptAuthJSON(local.Name, at, redis)); w.Code != http.StatusNoContent {
		t.Fatalf("report %d %s", w.Code, w.Body)
	}
	hd := e.tool("host", map[string]any{"host": local.Name})["data"].(map[string]any)
	tr, _ := hd["apt_trust"].(map[string]any)
	if tr == nil {
		t.Fatalf("no apt_trust: %v", hd)
	}
	is := tr["issues"].([]any)[0].(map[string]any)
	if is["kind"] != "apt_repo_auth_failed" || is["rotation_id"] != "redis-2026-12" || is["action"] != "apt.repo_key" ||
		is["params"].(map[string]any)["rev"] != "1" || !strings.Contains(is["detail"].(string), "NO_PUBKEY 1DAFBC586C45B649") {
		t.Errorf("issue: %v", is)
	}
	pc := e.tool("patch_candidates", map[string]any{"org": "acme"})["data"].(map[string]any)
	for _, h := range pc["hosts"].([]any) {
		m := h.(map[string]any)
		if m["host"] != local.Name {
			continue
		}
		if r, _ := m["blocked_reason"].(string); !strings.HasPrefix(r, "apt_key:") || m["apt_key_rotations"].([]any)[0] != "redis-2026-12" {
			t.Errorf("patch candidate: %v", m)
		}
	}
	// An older report doesn't overwrite it; a newer empty one clears it.
	if w := e.report(tok, aptAuthJSON(local.Name, now.Add(-time.Hour).UTC().Format(time.RFC3339))); w.Code != http.StatusNoContent {
		t.Fatalf("older %d", w.Code)
	}
	if hd := e.tool("host", map[string]any{"host": local.Name})["data"].(map[string]any); hd["apt_trust"] == nil {
		t.Error("an older report cleared it")
	}
	if w := e.report(tok, aptAuthJSON(local.Name, now.UTC().Format(time.RFC3339))); w.Code != http.StatusNoContent {
		t.Fatalf("clear %d", w.Code)
	}
	if hd := e.tool("host", map[string]any{"host": local.Name})["data"].(map[string]any); hd["apt_trust"] != nil {
		t.Errorf("not cleared: %v", hd["apt_trust"])
	}
	// Unknown hosts are ignored; bad values refused.
	if w := e.report(tok, aptAuthJSON("no-such-host", at, redis)); w.Code != http.StatusNoContent {
		t.Errorf("unknown host %d", w.Code)
	}
	for name, f := range map[string]map[string]string{
		"error":  {"uri": "https://packages.redis.io/deb", "error": "OOPS"},
		"key":    {"uri": "https://packages.redis.io/deb", "error": "BADSIG", "key": "xyz"},
		"scheme": {"uri": "javascript:alert(1)", "error": "BADSIG"},
		"suite":  {"uri": "https://packages.redis.io/deb", "error": "BADSIG", "suite": "a b"},
	} {
		if w := e.report(tok, aptAuthJSON(local.Name, at, f)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := e.report(tok, aptAuthJSON(local.Name, "yesterday", redis)); w.Code != http.StatusBadRequest {
		t.Errorf("bad at: %d", w.Code)
	}
	// With a proposal too.
	var both map[string]json.RawMessage
	json.Unmarshal([]byte(aptAuthJSON(local.Name, at, redis)), &both)
	if w := e.report(tok, changeJSON("approved", at, "hosts", `["`+local.Name+`"]`, "apt_auth", string(both["apt_auth"]))); w.Code != http.StatusNoContent {
		t.Errorf("with proposal: %d %s", w.Code, w.Body)
	}
}
