// Package detect holds the request-inspection logic for the CVE plugins.
//
// It is deliberately free of any Chakravyuh internals: the same functions run
// in-process (the legacy compiled-in plugins in package plugins) and inside the
// standalone Go plugin binaries that the master builds and distributes. That
// keeps one hardened implementation, not two divergent copies.
package detect

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Scanner streams a request body through visit in overlapping windows and
// leaves r.Body replayable for the caller. The proxy injects its spooling
// scanner (so max_request_bytes is enforced and large bodies never sit in
// memory); the standalone plugin SDK injects a file-backed equivalent.
type Scanner func(r *http.Request, maxScan int64, visit func(window string) bool) error

const (
	BodyScanChunk   = 32 * 1024
	BodyScanOverlap = 4096
)

// RequestPaths returns every form of the path an attacker controls: the raw
// RequestURI path (preserves %uXXXX and double-encoding Go already decoded
// once) and the decoded URL path.
func RequestPaths(r *http.Request) []string {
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

// DecodeRounds repeatedly applies %uXXXX and %XX decoding (max 3 rounds, or
// until stable) so single- and double-encoded payloads converge. This is
// detection-only normalization; the forwarded request is untouched.
func DecodeRounds(s string) string {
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

// FoldForMatch folds look-alike codepoints to the ASCII the ASP.NET compiler
// would see, and lowercases (mirroring Azure WAF's UrlDecode+Lowercase).
func FoldForMatch(s string) string {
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
		case r >= '\uff01' && r <= '\uff5e': // fullwidth ！～ -> ASCII
			r -= 0xfee0
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// Truncate shortens s for log lines.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ScanInMemory is the fallback scanner for tests and any caller that has no
// spooling implementation. Production paths inject their own scanner.
func ScanInMemory(r *http.Request, maxScan int64, visit func(window string) bool) error {
	if r.Body == nil {
		return nil
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	var scanned int64
	stopped := false
	for end := 0; end < len(data) && !stopped; {
		next := end + BodyScanChunk
		if next > len(data) {
			next = len(data)
		}
		if maxScan <= 0 || scanned < maxScan {
			start := 0
			if end > BodyScanOverlap {
				start = end - BodyScanOverlap
			}
			if visit(string(data[start:next])) {
				stopped = true
			}
		}
		scanned += int64(next - end)
		end = next
	}
	return nil
}

// StripWhitespace removes spaces, tabs and newlines. MIME-style Base64
// decoders ignore them, so a split trigger still reaches the sink.
func StripWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
