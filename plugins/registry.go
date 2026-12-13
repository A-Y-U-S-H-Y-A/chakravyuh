package plugins

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
)

// Plugin is an in-process HTTP middleware module. A plugin inspects (and may
// block) requests before they reach the backend, and may wrap the response
// writer itself if it needs response-phase behaviour.
//
// Compiled-in CVE plugins live in this package (plugins/), one
// plugin_cve_<id>.go file each, registered by name from init() and enabled
// per-deployment in config.json:
//
//	"plugins": [
//	  {"name": "cve-2026-142748", "enabled": true, "config": {"action": "block"}}
//	]
//
// The main package aliases Plugin/Factory to these types and blank-imports
// this package so every init() registration runs.
type Plugin interface {
	Name() string
	Wrap(next http.Handler) http.Handler
}

// Factory builds a plugin from its raw JSON "config" object (may be nil).
type Factory func(cfg json.RawMessage) (Plugin, error)

// PluginFactory is the historical name for Factory (kept for plugin files
// written against the main-package API).
type PluginFactory = Factory

var registry = map[string]Factory{}

// RegisterPlugin makes a factory available under name. Called from init().
func RegisterPlugin(name string, factory Factory) {
	if _, dup := registry[name]; dup {
		panic(fmt.Sprintf("plugin %q registered twice", name))
	}
	registry[name] = factory
}

// Lookup returns the factory registered under name, if any.
func Lookup(name string) (Factory, bool) {
	f, ok := registry[name]
	return f, ok
}

// Names returns the registered plugin names, sorted.
func Names() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ConfigProvider, when set by the main package, reports the live
// server.max_scan_bytes config value. Plugins call MaxScanBytes at request
// time so config reloads are honoured.
var ConfigProvider func() int64

// MaxScanBytes returns server.max_scan_bytes via ConfigProvider (0 = scan
// whole bodies) or 0 when no provider is installed (unit tests).
func MaxScanBytes() int64 {
	if ConfigProvider != nil {
		return ConfigProvider()
	}
	return 0
}

// BodyScanner, when set by the main package, streams a request body through
// visit in overlapping windows (spooling to disk, enforcing
// max_request_bytes). The production implementation lives in the main
// package (scanBodyFully in plugin_hot.go) because the too-large marking
// interacts with the proxy handler; plugins must not read r.Body directly.
// When nil (unit tests), scanBody falls back to an in-memory equivalent.
var BodyScanner func(r *http.Request, maxScan int64, visit func(window string) bool) error
