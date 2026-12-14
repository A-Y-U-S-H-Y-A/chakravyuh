package detect

import (
	"net/http"
	"regexp"
	"strings"
)

// MatchWPRocket detects CVE-2026-125812: WP Rocket rocket_beacon requests
// carrying exploit-shaped URLs (.php destination, foreign-host
// fonts.googleapis.com trick, or a .. traversal).
func MatchWPRocket(r *http.Request, maxScan int64, scan Scanner) (string, bool) {
	isAjax := false
	for _, p := range RequestPaths(r) {
		decoded := strings.ReplaceAll(FoldForMatch(DecodeRounds(p)), `\`, "/")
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
	if r.Method == http.MethodPost && scan != nil {
		_ = scan(r, maxScan, func(window string) bool {
			b, p, s := wpBeaconScan(window)
			beacon = beacon || b
			phpURL = phpURL || p
			suspicious = suspicious || s
			return beacon && (phpURL || suspicious)
		})
	}
	// rocket_check_beacon recon probes (foreign-url checks) also contain
	// "rocket_beacon"; the exploit itself is the beacon carrying an
	// exploit-shaped URL.
	if beacon && phpURL {
		return "rocket-beacon-php-url", true
	}
	if beacon && suspicious {
		return "rocket-beacon-foreign-font-url", true
	}
	return "", false
}

var wpRocketPHPURL = regexp.MustCompile(`\.php(\?rel=|[?/"'\s<>#]|$)`)

// wpBeaconScan reports whether a text fragment (query or body window) shows
// a rocket beacon carrying an exploit-shaped URL.
func wpBeaconScan(s string) (beacon, phpURL, suspicious bool) {
	w := strings.ToLower(FoldForMatch(DecodeRounds(s)))
	// JSON bodies escape slashes (https:\/\/...); normalize so host
	// positions are visible either way, in every window.
	norm := strings.ReplaceAll(w, `\/`, "/")
	return strings.Contains(norm, "rocket_beacon"),
		wpRocketPHPURL.MatchString(norm),
		wpSuspiciousFontRef(norm)
}

// wpSuspiciousFontRef looks for "fonts.googleapis.com" used as something
// other than a URL host, or a ".." segment anywhere in the fragment.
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
	for _, seg := range strings.FieldsFunc(w, func(r rune) bool {
		return r == '/' || r == '"' || r == '\'' || r == '\\' || r == '?' || r == '&' || r == '=' || r == ' ' || r == '<' || r == '>' || r == '(' || r == ')'
	}) {
		if seg == ".." {
			return true
		}
	}
	return false
}
