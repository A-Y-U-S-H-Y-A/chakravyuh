package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDescriptor(t *testing.T, dir, file, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func serveThrough(rt *pluginRuntime, r *http.Request) int {
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, r)
	return rec.Code
}

func okNext() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
		w.WriteHeader(http.StatusOK)
	})
}

func TestHotRulesPluginReload(t *testing.T) {
	dir := t.TempDir()
	writeDescriptor(t, dir, "a.json", `{"name":"p1","type":"rules","rules":[{"field":"path","op":"contains","value":"/bad-path"}]}`)
	rt := newPluginRuntime(okNext(), dir)

	if code := serveThrough(rt, requestFor("/bad-path")); code != http.StatusForbidden {
		t.Errorf("initial /bad-path: got %d, want 403", code)
	}
	if code := serveThrough(rt, requestFor("/good")); code != http.StatusOK {
		t.Errorf("initial /good: got %d, want 200", code)
	}

	// Edit in place: no restart, atomically swapped by reload().
	writeDescriptor(t, dir, "a.json", `{"name":"p1","type":"rules","rules":[{"field":"path","op":"contains","value":"/other"}]}`)
	if !rt.reload() {
		t.Fatal("reload after edit reported no change")
	}
	if code := serveThrough(rt, requestFor("/bad-path")); code != http.StatusOK {
		t.Errorf("after edit /bad-path: got %d, want 200", code)
	}
	if code := serveThrough(rt, requestFor("/other")); code != http.StatusForbidden {
		t.Errorf("after edit /other: got %d, want 403", code)
	}

	// Remove file: rule gone.
	if err := os.Remove(filepath.Join(dir, "a.json")); err != nil {
		t.Fatal(err)
	}
	rt.reload()
	if code := serveThrough(rt, requestFor("/other")); code != http.StatusOK {
		t.Errorf("after removal /other: got %d, want 200", code)
	}

	// Invalid JSON is skipped (logged), valid siblings still load.
	writeDescriptor(t, dir, "broken.json", `{not json`)
	writeDescriptor(t, dir, "b.json", `{"name":"p2","type":"rules","rules":[{"field":"query","op":"equals","value":"x=1"}]}`)
	rt.reload()
	r := requestFor("/anything")
	r.URL.RawQuery = "x=1"
	if code := serveThrough(rt, r); code != http.StatusForbidden {
		t.Errorf("sibling after broken file: got %d, want 403", code)
	}
}

func TestHotRulesHeaderAndBody(t *testing.T) {
	dir := t.TempDir()
	writeDescriptor(t, dir, "r.json", `{
		"name":"r1","type":"rules","rules":[
			{"field":"header:Authorization","op":"regex","value":"a{64,}="},
			{"field":"body","op":"contains","value":"evil-marker"}
		]}`)
	rt := newPluginRuntime(okNext(), dir)

	r := requestFor("/")
	r.Header.Set("Authorization", "Basic "+strings.Repeat("A", 64)+"=")
	if code := serveThrough(rt, r); code != http.StatusForbidden {
		t.Errorf("header trigger: got %d, want 403", code)
	}

	bigBody := strings.Repeat("x", (1<<20)+999) + "evil-marker"
	if code := serveThrough(rt, postRequestFor("/submit", bigBody)); code != http.StatusForbidden {
		t.Errorf("body marker after 1MiB: got %d, want 403", code)
	}

	legitBody := strings.Repeat("x", (1<<20)+999) + "harmless"
	var seen string
	capture := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		seen = string(b)
		w.WriteHeader(http.StatusOK)
	})
	rt2 := newPluginRuntime(capture, dir)
	if code := serveThrough(rt2, postRequestFor("/submit", legitBody)); code != http.StatusOK || seen != legitBody {
		t.Errorf("legit large body: code=%d intact=%v (seenLen=%d wantLen=%d)", code, seen == legitBody, len(seen), len(legitBody))
	}
}

func TestExternalPluginHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in externalRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if in.BodyFile != "" {
			data, _ := os.ReadFile(in.BodyFile)
			if strings.Contains(string(data), "exploit-body") {
				json.NewEncoder(w).Encode(map[string]string{"action": "block", "reason": "body marker"})
				return
			}
		}
		if in.Path == "/ext-block" {
			json.NewEncoder(w).Encode(map[string]string{"action": "block", "reason": "path denied"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"action": "allow"})
	}))
	defer srv.Close()

	dir := t.TempDir()
	writeDescriptor(t, dir, "ext.json", `{"name":"ext1","type":"external","url":"`+srv.URL+`","timeout_ms":2000}`)
	rt := newPluginRuntime(okNext(), dir)

	if code := serveThrough(rt, requestFor("/ext-block")); code != http.StatusForbidden {
		t.Errorf("/ext-block: got %d, want 403", code)
	}
	if code := serveThrough(rt, requestFor("/ok")); code != http.StatusOK {
		t.Errorf("/ok: got %d, want 200", code)
	}
	if code := serveThrough(rt, postRequestFor("/ok", "prefix exploit-body suffix")); code != http.StatusForbidden {
		t.Errorf("body via body_file: got %d, want 403", code)
	}
}

func TestExternalPluginFailModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := srv.URL
	srv.Close()

	dir := t.TempDir()
	writeDescriptor(t, dir, "ext.json", `{"name":"ext1","type":"external","url":"`+deadURL+`","timeout_ms":300}`)
	rt := newPluginRuntime(okNext(), dir)
	if code := serveThrough(rt, requestFor("/anything")); code != http.StatusOK {
		t.Errorf("dead plugin fail-open default: got %d, want 200", code)
	}

	writeDescriptor(t, dir, "ext.json", `{"name":"ext1","type":"external","url":"`+deadURL+`","timeout_ms":300,"fail_mode":"closed"}`)
	rt.reload()
	if code := serveThrough(rt, requestFor("/anything")); code != http.StatusForbidden {
		t.Errorf("dead plugin fail-closed: got %d, want 403", code)
	}
}

func TestBodySpoolLimitRejectsOversized(t *testing.T) {
	old := config.Server.MaxRequestBytes
	config.Server.MaxRequestBytes = 1024
	defer func() { config.Server.MaxRequestBytes = old }()

	dir := t.TempDir()
	writeDescriptor(t, dir, "b.json", `{"name":"b1","type":"rules","rules":[{"field":"body","op":"contains","value":"never"}]}`)
	rt := newPluginRuntime(okNext(), dir)

	if code := serveThrough(rt, postRequestFor("/", strings.Repeat("x", 4096))); code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized scanned body: got %d, want 413", code)
	}
	// A body under the cap still passes through intact.
	var seen string
	capture := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		seen = string(b)
		w.WriteHeader(http.StatusOK)
	})
	rt2 := newPluginRuntime(capture, dir)
	small := strings.Repeat("y", 512)
	if code := serveThrough(rt2, postRequestFor("/", small)); code != http.StatusOK || seen != small {
		t.Errorf("small body: code=%d intact=%v", code, seen == small)
	}
}
