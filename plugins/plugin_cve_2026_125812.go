package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
)

// CVE-2026-125812 (CVSS 9.8, mass exploitation from 2026-11-25, public PoC):
// unauthenticated RCE in WP Rocket < 3.24.2 when "LazyLoad for CSS
// background images" or "Host Fonts Locally" is enabled. WP Rocket's
// browser beacon POSTs measurement results to
// /wp-admin/admin-ajax.php?action=rocket_beacon and the plugin downloads
// reported URLs without strict validation.
//
// The published exploit (joshuavanderpoll/CVE-2026-125812) does NOT put a
// .php URL in the beacon: it reports a preload font of
// "<callback>//fonts.googleapis.com/css2/x.woff2" — the real host is the
// attacker's callback, and "fonts.googleapis.com" only appears in the
// path. WP Rocket fetches it, receives attacker CSS whose src is a
// traversal to wp-content/uploads/shell.php, and writes the attacker's
// PHP there. (Verified end-to-end against WP 6.6 + WP Rocket 3.24.1.)
//
// This plugin therefore blocks beacons to admin-ajax.php (in any form
// Apache executes it, including PATH_INFO) when the payload carries:
//   - a .php URL (the originally-assumed shape), or
//   - a "fonts.googleapis.com" reference that is not the host of an
//     absolute http(s) URL (the public PoC shape), or
//   - a ".." path segment in a reported URL (traversal shape).
// Legitimate beacons report https://fonts.googleapis.com/... URLs, bare
// domain lists, and same-site asset URLs — all still pass. The beacon
// action is not blocked wholesale, so patched sites keep the feature.
// The full body is streamed through the scan at any size (see scanBody).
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

var wpRocketPHPURL = regexp.MustCompile(`\.php(\?rel=|[?/"'\s<>#]|$)`)

// wpBeaconScan reports whether a text fragment (query or body window) shows
// a rocket beacon carrying an exploit-shaped URL: a .php URL, a
// fonts.googleapis.com reference that is not the host of an absolute URL
// (the public PoC's "<callback>//fonts.googleapis.com/..." trick), or a
// ".." traversal segment in a reported URL.
func wpBeaconScan(s string) (beacon, phpURL, suspicious bool) {
	w := strings.ToLower(foldForMatch(decodeRounds(s)))
	// JSON bodies escape slashes (https:\/\/...); normalize so host
	// positions are visible either way, in every window.
	norm := strings.ReplaceAll(w, `\/`, "/")
	return strings.Contains(norm, "rocket_beacon"),
		wpRocketPHPURL.MatchString(norm),
		wpSuspiciousFontRef(norm)
}

// wpSuspiciousFontRef looks for "fonts.googleapis.com" used as something
// other than a URL host, or a ".." segment anywhere in the fragment.
// Legitimate forms that pass: "https://fonts.googleapis.com/..." (host
// position, preceded by "://") and bare domain entries in quotes
// ("fonts.googleapis.com" as a preconnect-domain list item).
func wpSuspiciousFontRef(w string) bool {
	const dom = "fonts.googleapis.com"
	for i := 0; ; {
		j := strings.Index(w[i:], dom)
		if j < 0 {
			break
		}
		idx := i + j
		legit := false
		if idx >= 3 && w[idx-3:idx] == "://" {
			legit = true // https://fonts.googleapis.com/...
		} else if idx >= 1 && (w[idx-1] == '"' || w[idx-1] == '\'' || w[idx-1] == '[' || w[idx-1] == '(') {
			legit = true // bare domain entry, e.g. "fonts.googleapis.com"
		}
		if !legit {
			return true
		}
		i = idx + len(dom)
	}
	// Traversal segments in any reported URL.
	for _, seg := range strings.FieldsFunc(w, func(r rune) bool {
		return r == '/' || r == '"' || r == '\'' || r == '\\' || r == '?' || r == '&' || r == '=' || r == ' ' || r == '<' || r == '>' || r == '(' || r == ')'
	}) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func matchWPRocket(r *http.Request) (string, bool) {
	isAjax := false
	for _, p := range requestPaths(r) {
		decoded := strings.ReplaceAll(foldForMatch(decodeRounds(p)), `\`, "/")
		for _, seg := range strings.Split(decoded, "/") {
			if j := strings.IndexByte(seg, ';'); j >= 0 {
				seg = seg[:j]
			}
			// Any segment position: /wp-admin/admin-ajax.php/x (PATH_INFO)
			// still executes admin-ajax.php under Apache.
			if strings.TrimRight(seg, ". ") == "admin-ajax.php" {
				isAjax = true
				break
			}
		}
		if isAjax {
			break
		}
	}
	if !isAjax {
		return "", false
	}
	beacon, phpURL, suspicious := wpBeaconScan(r.URL.RawQuery)
	if r.Method == http.MethodPost {
		err := scanBody(r, MaxScanBytes(), func(window string) bool {
			b, p, s := wpBeaconScan(window)
			beacon = beacon || b
			phpURL = phpURL || p
			suspicious = suspicious || s
			return beacon && (phpURL || suspicious)
		})
		if err != nil {
			log.Printf("cve-2026-125812 plugin: body scan error: %v", err)
			return "", false
		}
	}
	// rocket_check_beacon recon probes (foreign-url checks) also contain
	// "rocket_beacon"; the exploit itself is the beacon carrying an
	// exploit-shaped URL (.php destination or foreign-host font trick).
	if beacon && phpURL {
		return "rocket-beacon-php-url", true
	}
	if beacon && suspicious {
		return "rocket-beacon-foreign-font-url", true
	}
	return "", false
}
