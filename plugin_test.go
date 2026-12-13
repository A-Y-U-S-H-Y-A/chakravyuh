package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestWrapChainReRaisesAbortHandler ensures the fail-closed recover does not
// swallow http.ErrAbortHandler, which ReverseProxy uses to abort a broken
// stream (e.g. the client disconnected during a large download).
func TestWrapChainReRaisesAbortHandler(t *testing.T) {
	h := wrapChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}), []Plugin{passthroughPlugin{}})

	defer func() {
		if rec := recover(); rec != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", rec)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	t.Fatal("handler should have panicked")
}

// TestWrapChainFailsClosedOnPanic ensures an ordinary plugin panic still
// blocks the request instead of crashing the process.
func TestWrapChainFailsClosedOnPanic(t *testing.T) {
	h := wrapChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}), []Plugin{passthroughPlugin{}})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

// requestFor builds a request the way a front server hands it to a plugin:
// RequestURI raw, URL.Path decoded once (%uXXXX left literal, as Go does).
// (Mirror of the helper in plugins/plugin_cve_2026_142748_test.go, for the
// main-package tests.)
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

func postRequestFor(target, body string) *http.Request {
	r := requestFor(target)
	r.Method = http.MethodPost
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	return r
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
