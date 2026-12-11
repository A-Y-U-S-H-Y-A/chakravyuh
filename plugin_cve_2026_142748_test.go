package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// requestFor builds a request the way a front server hands it to the plugin:
// RequestURI raw, URL.Path decoded once (%uXXXX left literal, as Go does).
// httptest.NewRequest can't be used for %u payloads (Go's parser rejects them).
func requestFor(target string) *http.Request {
	path := target
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	decoded := path
	if d, err := url.PathUnescape(path); err == nil {
		decoded = d
	}
	return &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: decoded},
		RequestURI: target,
		RemoteAddr: "203.0.113.7:1234",
		Header:     make(http.Header),
	}
}

func TestCVE2026142748Match(t *testing.T) {
	blocked := []struct{ name, path, rule string }{
		{"plain", `/%22,1il)%0aevil`, "exploit-pattern"},
		{"spaces", `/x%22%20,%20123il)%20%0d%0aevil`, "exploit-pattern"},
		// Double-encoded: IIS decodes again downstream, so we must too.
		{"double-encoded", `/%2522%252c1il%2529%250aevil`, "exploit-pattern"},
		// IIS %uXXXX encoding (Go never decodes this, IIS does).
		{"percent-u", `/%u0022,1%u0069%u006c)%u000aevil`, "exploit-pattern"},
		{"percent-u-uppercase", `/%U0022%Uff0c%uff11il%uff09%u2028evil`, "exploit-pattern"},
		// Fullwidth / curly-quote / line-separator look-alikes.
		{"fullwidth", "/\u201c\uff0c\uff11\uff49\uff4c\uff09\u2028evil", "exploit-pattern"},
		{"curly-quote-ascii-comma", "/\u201d,42s)%e2%80%a9evil", "exploit-pattern"},
		{"winsxs", `/Windows/WinSxS/abc123/default.aspx`, "winsxs-default-aspx"},
		{"winsxs-any-case", `/../WINSXS/x/DEFAULT.ASPX`, "winsxs-default-aspx"},
		{"line-separator", `/%e2%80%a8foo`, "line-separator-in-path"},
		{"decoded-lf", `/foo%0abar`, "line-separator-in-path"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			req := requestFor(tc.path)
			rule, ok := matchCVE2026142748(requestPaths(req))
			if !ok || rule != tc.rule {
				t.Errorf("path %q: got (%q,%v), want (%q,true)", tc.path, rule, ok, tc.rule)
			}
		})
	}

	allowed := []string{
		"/",
		"/index.html",
		"/products/12345",
		"/users/john-doe_42/profile?tab=settings",
		"/a,b/1",                  // comma alone is not the exploit shape
		`/files/report(2024).pdf`, // digits+')' without quote-comma prefix
		`/search?q=%22,1il)%0a`,   // query string is not inspected (CVE is path-only)
		"/default.aspx",           // only the WinSxS combination is blocked
		"/winsxs-info/page.html",  // only combined with default.aspx
	}
	for _, p := range allowed {
		t.Run("allowed:"+p, func(t *testing.T) {
			req := requestFor(p)
			if rule, ok := matchCVE2026142748(requestPaths(req)); ok {
				t.Errorf("path %q: blocked by %q, want allowed", p, rule)
			}
		})
	}
}

func TestCVE2026142748Wrap(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	for _, tc := range []struct {
		name, cfg string
		path      string
		want      int
	}{
		{"blocks by default", ``, `/%22,1il)%0aevil`, http.StatusForbidden},
		{"blocks explicit", `{"action":"block"}`, `/%22,1il)%0aevil`, http.StatusForbidden},
		{"log mode passes", `{"action":"log"}`, `/%22,1il)%0aevil`, http.StatusOK},
		{"clean request passes", ``, `/products/12345`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newCVE2026142748Plugin(json.RawMessage(tc.cfg))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://example.com"+tc.path, nil)
			rec := httptest.NewRecorder()
			p.Wrap(ok).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}

	if _, err := newCVE2026142748Plugin(json.RawMessage(`{"action":"nuke"}`)); err == nil {
		t.Error("invalid action: want error, got nil")
	}
}

func TestPluginChainUnknownAndDisabled(t *testing.T) {
	old := config.Plugins
	defer func() { config.Plugins = old }()

	yes := true
	config.Plugins = []PluginConfig{{Name: "no-such-plugin", Enabled: &yes}}
	if err := validatePlugins(); err == nil {
		t.Error("unknown plugin: want startup error (fail closed), got nil")
	}

	no := false
	config.Plugins = []PluginConfig{{Name: "no-such-plugin", Enabled: &no}}
	if err := validatePlugins(); err != nil {
		t.Errorf("disabled plugin: want no error, got %v", err)
	}
}
