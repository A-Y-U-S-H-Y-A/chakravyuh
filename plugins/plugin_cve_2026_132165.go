package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path"
	"strings"
)

// CVE-2026-132165 "Fail2Install" (CVSS 9.8, CISA KEV, exploited from
// 2026-11-19): unauthenticated site takeover/RCE via the Drupal core
// installer, which under some conditions lets an attacker reinstall an
// existing site. CVE-2026-136716 is the follow-up for the same installer in
// unusual/incomplete install states. Drupal's own interim mitigation is to
// block remote access to /core/install.php — which is exactly this plugin.
// The real fix is updating Drupal core and running update.php.
//
// Production sites never legitimately serve the installer; fresh installs
// through this proxy are the one deliberate casualty (use "log" mode then).

type drupalInstallerPlugin struct {
	name   string
	action string // "block" (default) or "log"
}

func init() {
	RegisterPlugin("cve-2026-132165", drupalInstallerFactory("cve-2026-132165"))
	// Follow-up CVE, same installer path and same mitigation: registering the
	// same factory under its own name so each CVE can be enabled by name.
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
	for _, p := range paths {
		decoded := strings.ReplaceAll(foldForMatch(decodeRounds(p)), `\`, "/")
		// Per-segment normalization for forms Apache/PHP still executes as
		// install.php (verified against Drupal 11.4.12/Apache):
		//   PATH_INFO        /core/install.php/x        (prefix match below)
		//   path parameter   /core/install.php;.css     (;... stripped)
		//   trailing dot     /core/install.php.         (. / space stripped)
		//   ADS suffix       /core/install.php::$DATA   (:... stripped)
		//   NUL suffix       /core/install.php%00.txt   (cut at NUL)
		segs := strings.Split(decoded, "/")
		for i, seg := range segs {
			if j := strings.IndexAny(seg, ";:\x00"); j >= 0 {
				seg = seg[:j]
			}
			segs[i] = strings.TrimRight(seg, ". ")
		}
		cleaned := path.Clean("/" + strings.Join(segs, "/"))
		switch {
		// Suffix (any mount prefix, as before) or PATH_INFO continuation.
		case strings.HasSuffix(cleaned, "/core/install.php") || strings.Contains(cleaned, "/core/install.php/"):
			return "drupal-installer", true
		case cleaned == "/install.php" || strings.HasPrefix(cleaned, "/install.php/"):
			return "drupal-installer-root", true
		}
	}
	return "", false
}
