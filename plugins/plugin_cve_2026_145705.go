package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-145705 "IIS2Bleed": HTTP.sys short-name and range-trigger shape.
// Detection lives in package detect (shared with the standalone Go binary).
type iis2bleedPlugin struct{ action string }

func init() { RegisterPlugin("cve-2026-145705", newIIS2BleedPlugin) }

func newIIS2BleedPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &iis2bleedPlugin{action: "block"}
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

func (p *iis2bleedPlugin) Name() string { return "cve-2026-145705" }

func (p *iis2bleedPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule, hit := matchIIS2Bleed(r); hit {
			log.Printf("cve-2026-145705 plugin: action=%s request from %s %s %q (rule=%s)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func matchIIS2Bleed(r *http.Request) (string, bool) {
	return detect.MatchIIS2Bleed(r)
}
