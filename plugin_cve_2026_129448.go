package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// CVE-2026-129448 (CVSS 9.8, CISA KEV, actively exploited) / CVE-2026-82384:
// unauthenticated deserialization RCE in Apache Roller < 6.1.6. Roller's
// XML-RPC servlet at /roller-services/xmlrpc enabled Apache XML-RPC vendor
// extensions, so an attacker POST carrying an ex:serializable Java object
// is deserialized before any authentication (even when XML-RPC is disabled
// in the admin UI — that check ran too late).
//
// This plugin targets that endpoint:
//   - "xmlrpc-extension": body contains extension markers (ex:serializable,
//     the ws.apache.org/xmlrpc extensions namespace, or the base64 Java
//     serialization magic "rO0AB") — legitimate XML-RPC calls pass.
//   - "xmlrpc-endpoint" (only when config "block_xmlrpc_endpoint": true):
//     block every request to the endpoint, mirroring Apache's workaround
//     of removing the servlet mapping.
//
// The full body is streamed through the scan at any size (see
// scanBodyFully). The real fix is Roller >= 6.1.6.

type rollerPlugin struct {
	action              string // "block" (default) or "log"
	blockXMLRPCEndpoint bool
}

type rollerConfig struct {
	Action              string `json:"action"`
	BlockXMLRPCEndpoint bool   `json:"block_xmlrpc_endpoint"`
}

func init() { RegisterPlugin("cve-2026-129448", newRollerPlugin) }

func newRollerPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &rollerPlugin{action: "block"}
	if len(cfg) > 0 {
		var c rollerConfig
		if err := json.Unmarshal(cfg, &c); err != nil {
			return nil, fmt.Errorf("bad config: %w", err)
		}
		if c.Action != "" {
			p.action = strings.ToLower(c.Action)
		}
		p.blockXMLRPCEndpoint = c.BlockXMLRPCEndpoint
	}
	if p.action != "block" && p.action != "log" {
		return nil, fmt.Errorf("invalid action %q, want \"block\" or \"log\"", p.action)
	}
	return p, nil
}

func (p *rollerPlugin) Name() string { return "cve-2026-129448" }

func (p *rollerPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule, hit := p.match(r); hit {
			log.Printf("cve-2026-129448 plugin: action=%s request from %s %s %q (rule=%s)",
				p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *rollerPlugin) match(r *http.Request) (string, bool) {
	isXMLRPC := false
	for _, raw := range requestPaths(r) {
		decoded := strings.ReplaceAll(foldForMatch(decodeRounds(raw)), `\`, "/")
		if strings.HasSuffix(decoded, "/roller-services/xmlrpc") {
			isXMLRPC = true
			break
		}
	}
	if !isXMLRPC {
		return "", false
	}
	if p.blockXMLRPCEndpoint {
		return "xmlrpc-endpoint", true
	}
	if r.Method != http.MethodPost {
		return "", false
	}
	found := false
	err := scanBodyFully(r, config.Server.MaxScanBytes, func(window string) bool {
		if found {
			return true
		}
		w := strings.ToLower(foldForMatch(decodeRounds(window)))
		for _, marker := range []string{
			"ex:serializable",
			"ws.apache.org/xmlrpc/namespaces/extensions",
			"ro0ab", // base64 of Java serialization magic AC ED 00 05 (lowercased)
		} {
			if strings.Contains(w, marker) {
				found = true
				return true
			}
		}
		return false
	})
	if err != nil {
		log.Printf("cve-2026-129448 plugin: body scan error: %v", err)
		return "", false
	}
	if found {
		return "xmlrpc-extension", true
	}
	return "", false
}
