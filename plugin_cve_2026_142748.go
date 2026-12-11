package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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
		if rule, blocked := matchCVE2026142748(requestPaths(r)); blocked {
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

// requestPaths returns every form of the path an attacker controls: the raw
// RequestURI path (preserves %uXXXX and double-encoding Go already decoded
// once) and the decoded URL path.
func requestPaths(r *http.Request) []string {
	paths := []string{r.URL.Path}
	raw := r.RequestURI
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, "://"); i >= 0 { // absolute-form
		if j := strings.IndexByte(raw[i+3:], '/'); j >= 0 {
			raw = raw[i+3+j:]
		} else {
			raw = "/"
		}
	}
	if raw != "" && raw != r.URL.Path {
		paths = append(paths, raw)
	}
	return paths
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

// decodeRounds repeatedly applies %uXXXX and %XX decoding (max 3 rounds, or
// until stable) so single- and double-encoded payloads converge. This is
// detection-only normalization; the forwarded request is untouched.
func decodeRounds(s string) string {
	for i := 0; i < 3; i++ {
		prev := s
		s = percentURe.ReplaceAllStringFunc(s, func(m string) string {
			n, err := strconv.ParseInt(m[2:], 16, 32)
			if err != nil {
				return m
			}
			return string(rune(n))
		})
		if d, err := url.PathUnescape(s); err == nil {
			s = d
		}
		if s == prev {
			break
		}
	}
	return s
}

var percentURe = regexp.MustCompile(`(?i)%u[0-9a-f]{4}`)

// foldForMatch folds look-alike codepoints to the ASCII the ASP.NET compiler
// would see, and lowercases (mirroring Azure WAF's UrlDecode+Lowercase).
func foldForMatch(s string) string {
	// Raw Windows-1252 smart-quote bytes (invalid UTF-8) before rune decoding.
	s = strings.ReplaceAll(s, "\x93", "\"")
	s = strings.ReplaceAll(s, "\x94", "\"")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\u201c' || r == '\u201d': // “ ”
			r = '"'
		case r == '\u2028' || r == '\u2029' || r == '\u0085': // LS, PS, NEL
			r = '\n'
		case r >= '\uff01' && r <= '\uff5e': // fullwidth ！～ -> ASCII (covers ＂ ， ） ０-９ ｉｌｓｕ)
			r -= 0xfee0
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
