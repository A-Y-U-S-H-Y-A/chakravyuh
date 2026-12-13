package plugins

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
)

// CVE-2026-114938 "Java4Shell" (Oracle CVSS 8.1 / Calif CVSS 9.2): memory
// corruption in OpenJDK's AVX-512-accelerated Base64 decoder (x86-64 only).
// The researcher-published corruption trigger is 64 "A" characters followed
// by "=" (128 "A"s + "=" on OpenJDK 17), delivered wherever an app decodes
// attacker-controlled Base64 — HTTP Basic auth, JWTs, cookies, query
// parameters. Demonstrated pre-auth RCE in Keycloak, Jira, Confluence,
// Jenkins and others on affected JVMs/CPUs.
//
// This plugin blocks that trigger shape wherever a proxy can see it —
// every header value (Authorization, Cookie, and any custom auth header an
// app might base64-decode), query, path, and (streamed, see scanBody)
// request bodies such as uploads and SAML POSTs, including gzip/deflate
// Content-Encoding bodies after decompression:
//   - "base64-trigger": 64+ consecutive "A"s followed by padding "="
//
// A run of 64 identical characters ending in padding essentially never
// occurs in a legitimate credential/token (Basic auth of "AAAA…", JWT
// segments, session cookies). The real fix is still patching the JVM
// (17.0.21.1 / 21.0.13.1 / 25.0.5.1+) or disabling the intrinsic
// (-XX:-UseBASE64Intrinsics).

type java4ShellPlugin struct{ action string }

func init() { RegisterPlugin("cve-2026-114938", newJava4ShellPlugin) }

func newJava4ShellPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &java4ShellPlugin{action: "block"}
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

func (p *java4ShellPlugin) Name() string { return "cve-2026-114938" }

func (p *java4ShellPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if matchJava4Shell(r) {
			log.Printf("cve-2026-114938 plugin: action=%s request from %s %s %q (rule=base64-trigger)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300))
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

var java4ShellTrigger = regexp.MustCompile(`a{64,}={1,2}`)

func matchJava4Shell(r *http.Request) bool {
	needle := func(s string) bool {
		folded := foldForMatch(decodeRounds(s))
		if java4ShellTrigger.MatchString(folded) {
			return true
		}
		// MIME-style decoders ignore whitespace: a trigger split by
		// spaces/tabs/newlines still reaches the intrinsic. Check the
		// whitespace-stripped form too (headers/query/cookies).
		return java4ShellTrigger.MatchString(stripWS(folded))
	}
	// Every header value: Authorization and Cookie are the common carriers,
	// but any custom header an application base64-decodes (X-Api-Key,
	// X-Auth-Token, SAML-related, ...) reaches the same sink.
	for _, vals := range r.Header {
		for _, v := range vals {
			if needle(v) {
				return true
			}
		}
	}
	if needle(r.URL.RawQuery) {
		return true
	}
	for _, p := range requestPaths(r) {
		if needle(p) {
			return true
		}
	}
	// Body-carried triggers (uploads, SAML POSTs): streamed at any size.
	if r.Body != nil && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		hit := false
		err := scanBody(r, MaxScanBytes(), func(window string) bool {
			if !hit && needle(window) {
				hit = true
			}
			return hit
		})
		if err != nil {
			// Availability first: a temporary I/O error must not turn the
			// proxy into a site-wide outage.
			log.Printf("cve-2026-114938 plugin: body scan error: %v", err)
			return hit
		}
		if hit {
			return true
		}
		// Encoded bodies: a servlet/filter that gunzips before the app
		// decodes base64 would hand the trigger straight to the intrinsic.
		// Decompress (bounded) and scan that form too. Brotli has no
		// stdlib decoder and is not covered here.
		if javaBodyEncodingNeedsDecode(r) {
			if javaDecodedBodyHit(r, needle) {
				return true
			}
		}
	}
	return false
}

func stripWS(s string) string {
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

func javaBodyEncodingNeedsDecode(r *http.Request) bool {
	enc := strings.ToLower(strings.Join(r.Header.Values("Content-Encoding"), ","))
	return strings.Contains(enc, "gzip") || strings.Contains(enc, "deflate")
}

// javaDecodedBodyHit reads the (already spool-restored) body, decompresses
// gzip/deflate up to a bounded size, scans for the trigger, and puts the
// original compressed body back for downstream handlers.
func javaDecodedBodyHit(r *http.Request, needle func(string) bool) bool {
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
		zr = flate.NewReader(bytes.NewReader(data))
		defer zr.Close()
	}
	limit := MaxScanBytes()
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
