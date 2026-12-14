package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-142748 "NemesIIS": ASP.NET runtime-compilation code injection.
// Detection lives in package detect (shared with the standalone Go binary).
type cve2026142748Plugin struct{ action string }

func init() { RegisterPlugin("cve-2026-142748", newCVE2026142748Plugin) }

func newCVE2026142748Plugin(cfg json.RawMessage) (Plugin, error) {
	p := &cve2026142748Plugin{action: "block"}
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

func (p *cve2026142748Plugin) Name() string { return "cve-2026-142748" }

func (p *cve2026142748Plugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rule, blocked := matchCVE2026142748(requestPaths(r))
		if !blocked && r.URL.RawQuery != "" {
			rule, blocked = matchCVE2026142748Query(r.URL.RawQuery)
		}
		if blocked {
			log.Printf("cve-2026-142748 plugin: action=%s request from %s %s %q (rule=%s)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func matchCVE2026142748(paths []string) (string, bool) {
	return detect.MatchNemesIISPaths(paths)
}

func matchCVE2026142748Query(q string) (string, bool) {
	return detect.MatchNemesIISQuery(q)
}
