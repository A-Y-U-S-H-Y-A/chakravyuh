package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-132165 "Fail2Install" and CVE-2026-136716: unauthenticated access
// to the Drupal core installer. Detection lives in package detect so the
// standalone Go plugin binary built by the master runs the exact same rules.
type drupalInstallerPlugin struct {
	name   string
	action string
}

func init() {
	RegisterPlugin("cve-2026-132165", drupalInstallerFactory("cve-2026-132165"))
	RegisterPlugin("cve-2026-136716", drupalInstallerFactory("cve-2026-136716"))
}

func drupalInstallerFactory(name string) PluginFactory {
	return func(cfg json.RawMessage) (Plugin, error) {
		p := &drupalInstallerPlugin{name: name, action: "block"}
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
}

func (p *drupalInstallerPlugin) Name() string { return p.name }

func (p *drupalInstallerPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule, hit := matchDrupalInstaller(requestPaths(r)); hit {
			log.Printf("%s plugin: action=%s request from %s %s %q (rule=%s)",
				p.name, p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func matchDrupalInstaller(paths []string) (string, bool) {
	return detect.MatchDrupalInstaller(paths)
}
