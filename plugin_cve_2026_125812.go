package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// CVE-2026-125812 (CVSS 9.8, mass exploitation from 2026-11-25, public PoC):
// unauthenticated RCE in WP Rocket < 3.24.2 when "LazyLoad for CSS
// background images" or "Host Fonts Locally" is enabled. WP Rocket's
// browser beacon POSTs measurement results to
// /wp-admin/admin-ajax.php?action=rocket_beacon and the plugin downloads
// reported URLs without strict validation — attackers report URLs to .php
// files on their own server (e.g. "evil.example/js.php?rel=stylesheet" in
// the results JSON) and get them saved as PHP on the victim site.
//
// This plugin inspects beacon/check requests to admin-ajax.php and blocks
// when the payload carries a .php URL — legitimate beacons report
// fonts.googleapis.com origins and image/css asset URLs. It does not block
// the beacon action wholesale, so patched sites keep the feature. The full
// body is streamed through the scan at any size (see scanBodyFully).
// The real fix is WP Rocket >= 3.24.2.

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

var wpRocketPHPURL = regexp.MustCompile(`\.php(\?rel=|["'\s<>]|%3f)`)

func matchWPRocket(r *http.Request) (string, bool) {
	isAjax := false
	for _, p := range requestPaths(r) {
		if path.Base(strings.ReplaceAll(foldForMatch(decodeRounds(p)), `\`, "/")) == "admin-ajax.php" {
			isAjax = true
			break
		}
	}
	if !isAjax {
		return "", false
	}
	scan := func(s string) (beacon, phpURL bool) {
		w := strings.ToLower(foldForMatch(decodeRounds(s)))
		return strings.Contains(w, "rocket_beacon"), wpRocketPHPURL.MatchString(w)
	}
	beacon, phpURL := scan(r.URL.RawQuery)
	if r.Method == http.MethodPost {
		err := scanBodyFully(r, config.Server.MaxScanBytes, func(window string) bool {
			b, p := scan(window)
			beacon = beacon || b
			phpURL = phpURL || p
			return beacon && phpURL
		})
		if err != nil {
			log.Printf("cve-2026-125812 plugin: body scan error: %v", err)
			return "", false
		}
	}
	// rocket_check_beacon recon probes (foreign-url checks) also contain
	// "rocket_beacon"; the exploit itself is the beacon carrying .php URLs.
	if beacon && phpURL {
		return "rocket-beacon-php-url", true
	}
	return "", false
}
