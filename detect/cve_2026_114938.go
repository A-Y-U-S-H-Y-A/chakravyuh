package detect

import (
	"net/http"
	"regexp"
	"strings"
)

// MatchJava4Shell detects the Base64 memory-corruption trigger shape used by
// CVE-2026-114938 in headers, query, path and (gzip/deflate) bodies.
func MatchJava4Shell(r *http.Request, maxScan int64, scan Scanner) (string, bool) {
	needle := func(s string) bool {
		folded := FoldForMatch(DecodeRounds(s))
		if java4ShellTrigger.MatchString(folded) {
			return true
		}
		// MIME-style decoders ignore whitespace: a trigger split by
		// spaces/tabs/newlines still reaches the intrinsic.
		return java4ShellTrigger.MatchString(StripWhitespace(folded))
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			if needle(v) {
				return "base64-trigger", true
			}
		}
	}
	if needle(r.URL.RawQuery) {
		return "base64-trigger", true
	}
	for _, p := range RequestPaths(r) {
		if needle(p) {
			return "base64-trigger", true
		}
	}
	if r.Body != nil && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		hit := false
		if scan != nil {
			_ = scan(r, maxScan, func(window string) bool {
				if !hit && needle(window) {
					hit = true
				}
				return hit
			})
		}
		if hit {
			return "base64-trigger", true
		}
		// Encoded bodies: a servlet/filter that gunzips before the app
		// decodes base64 would hand the trigger straight to the intrinsic.
		if javaBodyEncodingNeedsDecode(r) && javaDecodedBodyHit(r, needle, maxScan) {
			return "base64-trigger", true
		}
	}
	return "", false
}

var java4ShellTrigger = regexp.MustCompile(`a{64,}={1,2}`)

func javaBodyEncodingNeedsDecode(r *http.Request) bool {
	enc := strings.ToLower(strings.Join(r.Header.Values("Content-Encoding"), ","))
	return strings.Contains(enc, "gzip") || strings.Contains(enc, "deflate")
}
