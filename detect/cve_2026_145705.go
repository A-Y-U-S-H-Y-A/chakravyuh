package detect

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// MatchIIS2Bleed detects the request-side shape of CVE-2026-145705:
// 8.3 short-name probes and multipart/inverted Range requests.
func MatchIIS2Bleed(r *http.Request) (string, bool) {
	for _, p := range RequestPaths(r) {
		decoded := strings.ReplaceAll(FoldForMatch(DecodeRounds(p)), `\`, "/")
		for _, seg := range strings.Split(decoded, "/") {
			// Normalize forms Windows/IIS still resolves to the same 8.3
			// alias: trailing dot/space, ADS suffix, and ;path-params.
			if j := strings.IndexAny(seg, ";:\x00"); j >= 0 {
				seg = seg[:j]
			}
			seg = strings.TrimRight(seg, ". ")
			if shortNameSegment.MatchString(seg) {
				return "short-name", true
			}
		}
	}
	ranges := r.Header.Values("Range")
	if len(ranges) == 0 {
		return "", false
	}
	joined := strings.Join(ranges, ",")
	if strings.Count(joined, ",") >= 1 && rangePartCount(joined) > 1 {
		return "multipart-range", true
	}
	for _, part := range strings.Split(joined[strings.Index(joined, "=")+1:], ",") {
		part = strings.TrimSpace(part)
		dash := strings.IndexByte(part, '-')
		if dash <= 0 || dash == len(part)-1 {
			continue // open-ended or suffix range: fine
		}
		start, err1 := strconv.ParseInt(part[:dash], 10, 64)
		end, err2 := strconv.ParseInt(part[dash+1:], 10, 64)
		if err1 == nil && err2 == nil && end < start {
			return "inverted-range", true
		}
	}
	return "", false
}

// 8.3 generated short names look like WEB~1.CON (<=6 chars, ~, 1-2 digits,
// optional .ext<=3) — anchored so report~2024.pdf does not match.
var shortNameSegment = regexp.MustCompile(`^[a-z0-9_!#$&'()\[\]{}-]{1,6}~\d{1,2}(\.[a-z0-9]{1,3})?$`)

// rangePartCount counts comma-separated ranges after "bytes=".
func rangePartCount(joined string) int {
	return len(strings.Split(joined[strings.Index(joined, "=")+1:], ","))
}
