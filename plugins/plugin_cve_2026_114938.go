package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-114938 "Java4Shell": Base64 trigger in headers, query, path and
// bodies. Detection lives in package detect (shared with the Go binary).
type java4ShellPlugin struct{ action string }

func init() { RegisterPlugin("cve-2026-114938", newJava4ShellPlugin) }

func newJava4ShellPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &java4ShellPlugin{action: "block"}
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

func (p *java4ShellPlugin) Name() string { return "cve-2026-114938" }

func (p *java4ShellPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if matchJava4Shell(r) {
			log.Printf("cve-2026-114938 plugin: action=%s request from %s %s %q (rule=base64-trigger)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300))
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func matchJava4Shell(r *http.Request) bool {
	_, hit := detect.MatchJava4Shell(r, MaxScanBytes(), scanBody)
	return hit
}
