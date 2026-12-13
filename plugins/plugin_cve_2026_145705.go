package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// CVE-2026-145705 "IIS2Bleed" (CVSS 7.5, CWE-125): out-of-bounds read in
// Windows HTTP.sys. A crafted HTTP/2 or HTTP/3 multipart byte-range request
// (several ranges, one unsatisfiable) makes the reply builder keep a stale
// range count and emit an extra part read from worker-process memory —
// allowing web.config/machineKey disclosure and crashes (BSOD). The known
// route to web.config first requests it by its 8.3 short name (WEB~1.CON)
// to get it cached by IIS.
//
// This plugin blocks the request-side shape of that technique:
//   - "short-name": an 8.3-style segment (name~digit[.ext]) in the path
//   - "multipart-range": Range header with more than one range (the
//     technique requires multiple ranges; HTTP/1.1 is unaffected by the
//     bug, but the proxy cannot rely on the backend speaking 1.1 forever)
//   - "inverted-range": a Range part whose end precedes its start
//
// Caveats: this does not fix HTTP.sys (patch Windows), and blocking "~"
// short names alone does not close the over-read/crash — the range rules
// are what break the trigger. Single-range requests (media streaming)
// pass. Note Chakravyuh forwards HTTP/1.1 to the backend, so in the
// default topology HTTP.sys never sees HTTP/2/3 ranges from this proxy.

type iis2bleedPlugin struct{ action string }

func init() { RegisterPlugin("cve-2026-145705", newIIS2BleedPlugin) }

func newIIS2BleedPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &iis2bleedPlugin{action: "block"}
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

func (p *iis2bleedPlugin) Name() string { return "cve-2026-145705" }

func (p *iis2bleedPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule, hit := matchIIS2Bleed(r); hit {
			log.Printf("cve-2026-145705 plugin: action=%s request from %s %s %q (rule=%s)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// 8.3 generated short names look like WEB~1.CON (<=6 chars, ~, 1-2 digits,
// optional .ext<=3) — anchored so report~2024.pdf does not match.
var shortNameSegment = regexp.MustCompile(`^[a-z0-9_!#$&'()\[\]{}-]{1,6}~\d{1,2}(\.[a-z0-9]{1,3})?$`)

func matchIIS2Bleed(r *http.Request) (string, bool) {
	for _, p := range requestPaths(r) {
		decoded := strings.ReplaceAll(foldForMatch(decodeRounds(p)), `\`, "/")
		for _, seg := range strings.Split(decoded, "/") {
			// Normalize forms Windows/IIS still resolves to the same 8.3
			// alias: trailing dot/space (Win32 strips them), ADS suffix
			// (seg::$DATA), and ;path-params.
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

// rangePartCount counts comma-separated ranges after "bytes=".
func rangePartCount(joined string) int {
	return len(strings.Split(joined[strings.Index(joined, "=")+1:], ","))
}
