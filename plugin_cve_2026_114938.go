package main

import (
	"encoding/json"
	"fmt"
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
// Authorization/Cookie headers, query, path, and (streamed, see
// scanBodyFully) request bodies such as uploads and SAML POSTs:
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
		return java4ShellTrigger.MatchString(foldForMatch(decodeRounds(s)))
	}
	for _, v := range r.Header.Values("Authorization") {
		if needle(v) {
			return true
		}
	}
	for _, c := range r.Cookies() {
		if needle(c.Value) {
			return true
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
		err := scanBodyFully(r, config.Server.MaxScanBytes, func(window string) bool {
			if !hit && needle(window) {
				hit = true
			}
			return hit
		})
		if err != nil {
			// Availability first: a temporary I/O error must not turn the
			// proxy into a site-wide outage.
			log.Printf("cve-2026-114938 plugin: body scan error: %v", err)
			return false
		}
		return hit
	}
	return false
}
