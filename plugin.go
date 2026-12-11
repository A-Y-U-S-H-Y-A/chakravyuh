package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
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
// To add one: drop a new plugin_<name>.go in this directory whose init()
// calls RegisterPlugin, then list it in the config. No core changes needed.
type Plugin interface {
	Name() string
	Wrap(next http.Handler) http.Handler
}

// PluginFactory builds a plugin from its raw JSON "config" object (may be nil).
type PluginFactory func(cfg json.RawMessage) (Plugin, error)

// PluginConfig is one entry of the "plugins" array in config.json.
type PluginConfig struct {
	Name    string          `json:"name"`
	Enabled *bool           `json:"enabled,omitempty"` // omitted = enabled
	Config  json.RawMessage `json:"config,omitempty"`
}

func (pc PluginConfig) IsEnabled() bool { return pc.Enabled == nil || *pc.Enabled }

var pluginRegistry = map[string]PluginFactory{}

// RegisterPlugin makes a factory available under name. Called from init().
func RegisterPlugin(name string, factory PluginFactory) {
	if _, dup := pluginRegistry[name]; dup {
		panic(fmt.Sprintf("plugin %q registered twice", name))
	}
	pluginRegistry[name] = factory
}

// errUnknownPlugin is returned for a name with no registered factory. Startup
// fails closed: a typo must never silently run Chakravyuh unprotected.
func errUnknownPlugin(name string) error {
	return fmt.Errorf("unknown plugin %q (registered: %v)", name, registeredPluginNames())
}

func registeredPluginNames() []string {
	names := make([]string, 0, len(pluginRegistry))
	for n := range pluginRegistry {
		names = append(names, n)
	}
	return names
}

// validatePlugins checks every enabled plugin in config resolves to a
// registered factory and builds successfully. Called before any child
// process is launched so a bad config fails fast.
func validatePlugins() error {
	for _, pc := range config.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		factory, ok := pluginRegistry[pc.Name]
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
	var plugins []Plugin
	var loaded []string
	for _, pc := range config.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		factory, ok := pluginRegistry[pc.Name]
		if !ok {
			return nil, nil, errUnknownPlugin(pc.Name)
		}
		p, err := factory(pc.Config)
		if err != nil {
			return nil, nil, fmt.Errorf("plugin %q: %w", pc.Name, err)
		}
		plugins = append(plugins, p)
		loaded = append(loaded, p.Name())
	}
	return wrapChain(next, plugins), loaded, nil
}
