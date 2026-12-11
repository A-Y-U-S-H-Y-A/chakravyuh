package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCLIArgs(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		configPath string
		bind       string
		uiSet      bool
		uiVal      bool
		wantErr    bool
	}{
		{"no args (ui mode)", nil, "", "", false, false, false},
		{"config only", []string{"c.json"}, "c.json", "", false, false, false},
		{"no-ui before config", []string{"--no-ui", "c.json"}, "c.json", "", true, false, false},
		{"cli after config", []string{"c.json", "--cli"}, "c.json", "", true, false, false},
		{"ui after config", []string{"c.json", "--ui"}, "c.json", "", true, true, false},
		{"bind spaced", []string{"--ui", "--ui-bind", "127.0.0.1:9999", "c.json"}, "c.json", "127.0.0.1:9999", true, true, false},
		{"bind equals", []string{"c.json", "--ui-bind=10.0.0.2:7878"}, "c.json", "10.0.0.2:7878", false, false, false},
		{"config flag", []string{"--config=ui.json"}, "", "", false, false, false}, // uiConfigPath, checked below
		{"both config forms", []string{"a.json", "--config=b.json"}, "", "", false, false, true},
		{"unknown flag", []string{"--bogus", "c.json"}, "", "", false, false, true},
		{"two configs", []string{"a.json", "b.json"}, "", "", false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parseCLIArgs(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got opts=%+v", o)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if o.configPath != tc.configPath || o.uiBind != tc.bind {
				t.Errorf("got config=%q bind=%q, want %q/%q", o.configPath, o.uiBind, tc.configPath, tc.bind)
			}
			if tc.uiSet {
				if o.ui == nil || *o.ui != tc.uiVal {
					t.Errorf("ui=%v, want set=%v", o.ui, tc.uiVal)
				}
			} else if o.ui != nil {
				t.Errorf("ui=%v, want unset", *o.ui)
			}
		})
	}
	if o, _ := parseCLIArgs([]string{"--help"}); !o.help {
		t.Error("--help: want help=true")
	}
	if o, _ := parseCLIArgs([]string{"--config=ui.json"}); o.uiConfigPath != "ui.json" || o.configPath != "" {
		t.Errorf("--config: got uiConfigPath=%q configPath=%q, want ui.json/\"\"", o.uiConfigPath, o.configPath)
	}
}

func TestResolveUI(t *testing.T) {
	defer func() { config.UI = UISpec{}; uiOpts = cliOptions{} }()
	config.UI = UISpec{Enabled: boolPtr(false), Bind: "127.0.0.1:1111"}
	if enabled, bind := resolveUI(); enabled || bind != "127.0.0.1:1111" {
		t.Errorf("config-only: got (%v,%q), want (false,127.0.0.1:1111)", enabled, bind)
	}
	uiOpts = cliOptions{ui: boolPtr(true), uiBind: "127.0.0.1:2222"}
	if enabled, bind := resolveUI(); !enabled || bind != "127.0.0.1:2222" {
		t.Errorf("flag override: got (%v,%q), want (true,127.0.0.1:2222)", enabled, bind)
	}
}

func httpJSON(t *testing.T, method, url string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, url, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: decode: %v", method, url, err)
	}
	return resp.StatusCode, out
}

func TestUIHandlersManage(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "chakravyuh.json")
	plugDir := filepath.Join(tmp, "plugins")
	state := &uiState{mode: "manage", configPath: cfgPath, pluginsDirOverride: plugDir}
	srv := httptest.NewServer(uiHandler(state))
	defer srv.Close()

	// Index page renders.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(html), "Chakravyuh") {
		t.Fatalf("index: code=%d", resp.StatusCode)
	}

	// Status.
	code, st := httpJSON(t, "GET", srv.URL+"/api/status", nil)
	if code != 200 || st["mode"] != "manage" || st["running"] != false {
		t.Errorf("status: code=%d body=%v", code, st)
	}
	if st["proxy_uptime_sec"] != float64(0) || st["proxy_total_uptime_sec"] != float64(0) {
		t.Errorf("proxy uptime while stopped: got %v/%v, want 0/0", st["proxy_uptime_sec"], st["proxy_total_uptime_sec"])
	}
	code, bl := httpJSON(t, "GET", srv.URL+"/api/plugins/builtin", nil)
	found := false
	for _, n := range bl["plugins"].([]interface{}) {
		if n == "cve-2026-142748" {
			found = true
		}
	}
	if code != 200 || !found {
		t.Errorf("builtin plugins: code=%d found=%v body=%v", code, found, bl)
	}

	// Config: default template when missing, reject bad JSON, save good JSON.
	_, cfgResp := httpJSON(t, "GET", srv.URL+"/api/config", nil)
	if cfgResp["exists"] != false || !strings.Contains(cfgResp["content"].(string), "public_port") {
		t.Errorf("default config: %v", cfgResp)
	}
	if code, _ := httpJSON(t, "PUT", srv.URL+"/api/config", map[string]string{"content": "{bad"}); code != 400 {
		t.Errorf("PUT bad config: got %d, want 400", code)
	}
	good := `{"server":{"public_port":3000,"private_port":5000},"headers":{}}`
	if code, _ := httpJSON(t, "PUT", srv.URL+"/api/config", map[string]string{"content": good}); code != 200 {
		t.Errorf("PUT good config: got %d, want 200", code)
	}
	if data, _ := os.ReadFile(cfgPath); string(data) != good {
		t.Errorf("saved config on disk = %q, want %q", data, good)
	}

	// Plugins: create, list, validate, traversal, delete.
	valid := `{"name":"r1","type":"rules","rules":[{"field":"path","op":"contains","value":"/bad"}]}`
	if code, _ := httpJSON(t, "POST", srv.URL+"/api/plugins", map[string]string{"file": "r1.json", "content": valid}); code != 200 {
		t.Errorf("POST plugin: got %d, want 200", code)
	}
	if _, err := os.Stat(filepath.Join(plugDir, "r1.json")); err != nil {
		t.Errorf("plugin file not written: %v", err)
	}
	_, list := httpJSON(t, "GET", srv.URL+"/api/plugins", nil)
	plugins, _ := list["plugins"].([]interface{})
	if len(plugins) != 1 {
		t.Errorf("plugins list len=%d, want 1 (%v)", len(plugins), list)
	}
	if code, _ := httpJSON(t, "POST", srv.URL+"/api/plugins", map[string]string{
		"file": "../evil.json", "content": valid}); code != 400 {
		t.Errorf("traversal filename: got %d, want 400", code)
	}
	if code, _ := httpJSON(t, "POST", srv.URL+"/api/plugins", map[string]string{
		"file": "bad.json", "content": `{"name":"x","type":"rules","rules":[]}`}); code != 400 {
		t.Errorf("invalid descriptor: got %d, want 400", code)
	}
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/plugins/r1.json", nil)
	delResp, _ := http.DefaultClient.Do(req)
	delResp.Body.Close()
	if delResp.StatusCode != 200 {
		t.Errorf("DELETE plugin: got %d, want 200", delResp.StatusCode)
	}
	_, list = httpJSON(t, "GET", srv.URL+"/api/plugins", nil)
	if plugins, _ := list["plugins"].([]interface{}); len(plugins) != 0 {
		t.Errorf("after delete len=%d, want 0", len(plugins))
	}

	// Start with a config file present would spawn a subprocess; instead
	// verify the missing-config guard on a fresh state (no spawn here).
	state2 := &uiState{mode: "manage", configPath: filepath.Join(tmp, "missing.json")}
	srv2 := httptest.NewServer(uiHandler(state2))
	defer srv2.Close()
	if code, _ := httpJSON(t, "POST", srv2.URL+"/api/proxy/start", map[string]string{}); code != 400 {
		t.Errorf("start without config: got %d, want 400", code)
	}
	if code, _ := httpJSON(t, "POST", srv2.URL+"/api/proxy/stop", map[string]string{}); code != 409 {
		t.Errorf("stop when not running: got %d, want 409", code)
	}
}

func TestUIAttachedStartStopConflict(t *testing.T) {
	state := &uiState{mode: "attached", configPath: "x.json"}
	srv := httptest.NewServer(uiHandler(state))
	defer srv.Close()
	if code, _ := httpJSON(t, "POST", srv.URL+"/api/proxy/start", map[string]string{}); code != 409 {
		t.Errorf("attached start: got %d, want 409", code)
	}
	_, st := httpJSON(t, "GET", srv.URL+"/api/status", nil)
	if st["running"] != true {
		t.Errorf("attached status running=%v, want true", st["running"])
	}
}

func TestLogRing(t *testing.T) {
	r := newLogRing(3)
	r.Write([]byte("one\ntwo\n"))
	r.Write([]byte("three\nfour\n"))
	got := r.tail(10)
	want := []string{"two", "three", "four"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("tail = %v, want %v", got, want)
	}
}
