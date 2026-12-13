package plugins

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Shared detection helpers for the compiled-in CVE plugins. The main package
// (hot rules plugins) wraps the exported forms; plugin code here uses the
// short unexported aliases below.

const (
	bodyScanChunk   = 32 * 1024
	bodyScanOverlap = 4096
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

func requestPaths(r *http.Request) []string { return RequestPaths(r) }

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

func decodeRounds(s string) string { return DecodeRounds(s) }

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
		case r >= '\uff01' && r <= '\uff5e': // fullwidth ！～ -> ASCII (covers ＂ ， ） ０-９ ｉｌｓｕ)
			r -= 0xfee0
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

func foldForMatch(s string) string { return FoldForMatch(s) }

// Truncate shortens s for log lines.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func truncate(s string, n int) string { return Truncate(s, n) }

// scanBody streams the request body through visit in overlapping windows and
// leaves r.Body replayable for the next handler. It delegates to the main
// package's spooling scanner when BodyScanner is installed (production);
// the in-memory fallback exists for unit tests of this package.
func scanBody(r *http.Request, maxScan int64, visit func(window string) bool) error {
	if BodyScanner != nil {
		return BodyScanner(r, maxScan, visit)
	}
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
		next := end + bodyScanChunk
		if next > len(data) {
			next = len(data)
		}
		if maxScan <= 0 || scanned < maxScan {
			start := 0
			if end > bodyScanOverlap {
				start = end - bodyScanOverlap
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
