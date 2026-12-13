package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	"chakravyuh/plugins"
)

// Plugin is an in-process HTTP middleware module. A plugin inspects (and may
// block) requests before they reach the backend, and may wrap the response
// writer itself if it needs response-phase behaviour.
//
// Plugins are compiled in (Go's plugin package does not work on Windows),
// registered by name from init(), and enabled per-deployment in config.json:
//
//	"plugins": [
//	  {"name": "cve-2026-142748", "enabled": true, "config": {"action": "block"}}
//	]
//
// The compiled-in CVE plugins live in the plugins/ package (one
// plugin_cve_<id>.go file each); Plugin and PluginFactory are aliases to
// that package's types so the rest of the main package keeps using the
// short names. To add one: drop a new plugin_<name>.go in plugins/ whose
// init() calls RegisterPlugin, then list it in the config. No core changes
// needed.
type Plugin = plugins.Plugin

// PluginFactory builds a plugin from its raw JSON "config" object (may be nil).
type PluginFactory = plugins.Factory

// PluginConfig is one entry of the "plugins" array in config.json.
type PluginConfig struct {
	Name    string          `json:"name"`
	Enabled *bool           `json:"enabled,omitempty"` // omitted = enabled
	Config  json.RawMessage `json:"config,omitempty"`
}

func (pc PluginConfig) IsEnabled() bool { return pc.Enabled == nil || *pc.Enabled }

// RegisterPlugin makes a factory available under name. Called from init().
func RegisterPlugin(name string, factory PluginFactory) {
	plugins.RegisterPlugin(name, factory)
}

// init wires the plugins/ package's hooks to main-package state: the live
// max_scan_bytes config and the spooling body scanner (plugin_hot.go).
func init() {
	plugins.ConfigProvider = func() int64 { return config.Server.MaxScanBytes }
	plugins.BodyScanner = scanBodyFully
}

// Short aliases for the shared detection helpers (implemented in
// plugins/helpers.go), used by the hot rules plugin in this package.
func foldForMatch(s string) string { return plugins.FoldForMatch(s) }
func decodeRounds(s string) string { return plugins.DecodeRounds(s) }
func requestPaths(r *http.Request) []string {
	return plugins.RequestPaths(r)
}
func truncate(s string, n int) string { return plugins.Truncate(s, n) }

// errUnknownPlugin is returned for a name with no registered factory. Startup
// fails closed: a typo must never silently run Chakravyuh unprotected.
func errUnknownPlugin(name string) error {
	return fmt.Errorf("unknown plugin %q (registered: %v)", name, registeredPluginNames())
}

func registeredPluginNames() []string {
	return plugins.Names()
}

// validatePlugins checks every enabled plugin in config resolves to a
// registered factory and builds successfully. Called before any child
// process is launched so a bad config fails fast.
func validatePlugins() error {
	for _, pc := range config.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		factory, ok := plugins.Lookup(pc.Name)
		if !ok {
			return errUnknownPlugin(pc.Name)
		}
		if _, err := factory(pc.Config); err != nil {
			return fmt.Errorf("plugin %q: %w", pc.Name, err)
		}
	}
	return nil
}

// wrapChain wraps next with plugins in list order (first = outermost, runs
// first). A panic anywhere in the chain fails closed (403), except
// http.ErrAbortHandler, which the reverse proxy raises when a response copy
// fails (for example a client disconnecting mid-download). That sentinel must
// propagate so net/http aborts the connection quietly instead of us trying to
// write a 403 to a half-closed stream.
func wrapChain(next http.Handler, plugins []Plugin) http.Handler {
	handler := next
	for i := len(plugins) - 1; i >= 0; i-- {
		handler = plugins[i].Wrap(handler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				log.Printf("plugin chain panic (failing closed): %v", rec)
				http.Error(w, "Forbidden", http.StatusForbidden)
			}
		}()
		handler.ServeHTTP(w, r)
	})
}

// applyPlugins builds the static chain from the "plugins" config array
// (compiled-in plugins, in config order).
func applyPlugins(next http.Handler) (http.Handler, []string, error) {
	var chain []Plugin
	var loaded []string
	for _, pc := range config.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		factory, ok := plugins.Lookup(pc.Name)
		if !ok {
			return nil, nil, errUnknownPlugin(pc.Name)
		}
		p, err := factory(pc.Config)
		if err != nil {
			return nil, nil, fmt.Errorf("plugin %q: %w", pc.Name, err)
		}
		chain = append(chain, p)
		loaded = append(loaded, p.Name())
	}
	return wrapChain(next, chain), loaded, nil
}
