package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
)

// CVE-2026-142748 ("NemesIIS", CVSS 9.8, CWE-94): code injection in the
// ASP.NET (classic .NET Framework) runtime-compilation pipeline. Specially
// crafted characters in the request path -- encoded quotation marks, commas,
// digits and a line separator -- break out of a compiler directive in the
// source ASP.NET generates, so attacker code is compiled and run as the app
// pool. No auth needed. .NET Core / .NET 5+ are not affected; the real fix
// is Microsoft's December 2026 .NET Framework update. This plugin is the
// virtual-patch equivalent of Microsoft's Azure WAF mitigation: it blocks
// the known exploit shape at the proxy while patching catches up. It does
// not replace patching.
//
// Bypasses target decoders that only look once, so detection normalizes
// first: repeated %uXXXX (IIS) and %XX decoding (catches double-encoding),
// then folding fullwidth / curly-quote / line-separator codepoints
// (U+FF01-U+FF5E, U+201C/U+201D, U+2028/U+2029, U+0085, raw 0x93/0x94) to
// ASCII, then matching Microsoft's WAF pattern shape in RE2 form:
//
//	quote \s* , \s* digits+ [a-z%&^_]* \s* ) \s* line-separator
//
// (trailer widened from Microsoft's single [sil] char to a letter run, so
// suffix variants of the PoC still match; the full shape is required)

type cve2026142748Plugin struct {
	action string // "block" (default) or "log" (detect-only rollout)
}

type cve2026142748Config struct {
	Action string `json:"action"`
}

func init() {
	RegisterPlugin("cve-2026-142748", newCVE2026142748Plugin)
}

func newCVE2026142748Plugin(cfg json.RawMessage) (Plugin, error) {
	p := &cve2026142748Plugin{action: "block"}
	if len(cfg) > 0 {
		var c cve2026142748Config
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
			// Defence in depth: the CVE is path-delivered, but the full
			// exploit pattern (or the WinSxS/default.aspx target shape) in
			// the query string is never a legitimate request either.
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

// matchCVE2026142748 reports the first rule hit ("", false) if clean. Rules,
// most specific first:
//   - "exploit-pattern": the Microsoft WAF shape (quote , digits trailer ) line-sep)
//   - "winsxs-default-aspx": Talos hunt indicator for this CVE's PoC target path
//   - "line-separator-in-path": decoded CR/LF/NUL/NEL/LS/PS never occurs in a
//     legitimate URL path, and is a required ingredient of the exploit
func matchCVE2026142748(paths []string) (string, bool) {
	for _, p := range paths {
		folded := foldForMatch(decodeRounds(p))
		switch {
		case cvePattern.MatchString(folded):
			return "exploit-pattern", true
		case strings.Contains(folded, "winsxs") && strings.Contains(folded, "default.aspx"):
			return "winsxs-default-aspx", true
		case strings.ContainsAny(folded, "\r\n\x00"):
			return "line-separator-in-path", true
		}
	}
	return "", false
}

// After folding, U+2028/U+2029/U+0085 have become \n, hence the short class.
var cvePattern = regexp.MustCompile(`"\s*,\s*[0-9]+[a-z%&^_]*\s*\)\s*[\x00\r\n]`)

// matchCVE2026142748Query applies only the two high-confidence rules
// (exploit pattern, WinSxS target) to a query string. The
// line-separator rule stays path-only: encoded newlines in legitimate
// search text must not trip it.
func matchCVE2026142748Query(q string) (string, bool) {
	folded := foldForMatch(decodeRounds(q))
	switch {
	case cvePattern.MatchString(folded):
		return "exploit-pattern-query", true
	case strings.Contains(folded, "winsxs") && strings.Contains(folded, "default.aspx"):
		return "winsxs-default-aspx-query", true
	}
	return "", false
}
