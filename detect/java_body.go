package detect

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
)

// javaDecodedBodyHit reads the (already spool-restored) body, decompresses
// gzip/deflate up to a bounded size, scans for the trigger, and puts the
// original compressed body back for downstream handlers.
func javaDecodedBodyHit(r *http.Request, needle func(string) bool, maxScan int64) bool {
	if r.Body == nil {
		return false
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	enc := strings.ToLower(strings.Join(r.Header.Values("Content-Encoding"), ","))
	var zr io.ReadCloser
	if strings.Contains(enc, "gzip") {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return false
		}
		defer gz.Close()
		zr = gz
	} else {
		fr := flate.NewReader(bytes.NewReader(data))
		defer fr.Close()
		zr = fr
	}
	limit := maxScan
	if limit <= 0 {
		limit = 32 << 20 // 32 MiB decompressed cap when unbounded
	}
	decoded, err := io.ReadAll(io.LimitReader(zr, limit))
	if err != nil && len(decoded) == 0 {
		return false
	}
	// Scan in overlapping windows (trigger needs 67+ chars).
	const win = 32768
	for end := 0; end < len(decoded); {
		next := end + win
		if next > len(decoded) {
			next = len(decoded)
		}
		start := 0
		if end > 256 {
			start = end - 256
		}
		if needle(string(decoded[start:next])) {
			return true
		}
		end = next
	}
	return false
}
