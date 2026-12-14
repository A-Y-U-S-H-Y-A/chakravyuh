package detect

import (
	"net/http"
	"regexp"
	"strings"
)

// MatchNemesIIS detects the NemesIIS ASP.NET runtime-compilation exploit
// shape (CVE-2026-142748) in request paths and, defensively, query strings.
func MatchNemesIIS(r *http.Request) (string, bool) {
	if rule, hit := MatchNemesIISPaths(RequestPaths(r)); hit {
		return rule, true
	}
	if r.URL.RawQuery != "" {
		return MatchNemesIISQuery(r.URL.RawQuery)
	}
	return "", false
}

// MatchNemesIISPaths applies the path rules, most specific first.
func MatchNemesIISPaths(paths []string) (string, bool) {
	for _, p := range paths {
		folded := FoldForMatch(DecodeRounds(p))
		switch {
		case nemesPattern.MatchString(folded):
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
var nemesPattern = regexp.MustCompile(`"\s*,\s*[0-9]+[a-z%&^_]*\s*\)\s*[\x00\r\n]`)

// MatchNemesIISQuery applies only the two high-confidence rules (exploit
// pattern, WinSxS target) to a query string. The line-separator rule stays
// path-only: encoded newlines in legitimate search text must not trip it.
func MatchNemesIISQuery(q string) (string, bool) {
	folded := FoldForMatch(DecodeRounds(q))
	switch {
	case nemesPattern.MatchString(folded):
		return "exploit-pattern-query", true
	case strings.Contains(folded, "winsxs") && strings.Contains(folded, "default.aspx"):
		return "winsxs-default-aspx-query", true
	}
	return "", false
}
