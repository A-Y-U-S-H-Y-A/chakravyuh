package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-125812: WP Rocket rocket_beacon RCE. Detection lives in package
// detect (shared with the standalone Go binary).
type wpRocketPlugin struct{ action string }

func init() { RegisterPlugin("cve-2026-125812", newWPRocketPlugin) }

func newWPRocketPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &wpRocketPlugin{action: "block"}
	if len(cfg) > 0 {
		var c struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(cfg, &c); err != nil {
			return nil, fmt.Errorf("bad config: %w", err)
		}
		if c.Action != "" {
			p.action = strings.ToLower(c.Action)
		}
	}
	if p.action != "block" && p.action != "log" {
		return nil, fmt.Errorf("invalid action %q, want \"block\" or \"log\"", p.action)
	}
	return p, nil
}

func (p *wpRocketPlugin) Name() string { return "cve-2026-125812" }

func (p *wpRocketPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule, hit := matchWPRocket(r); hit {
			log.Printf("cve-2026-125812 plugin: action=%s request from %s %s %q (rule=%s)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func matchWPRocket(r *http.Request) (string, bool) {
	return detect.MatchWPRocket(r, MaxScanBytes(), scanBody)
}
