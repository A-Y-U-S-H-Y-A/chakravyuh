package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"chakravyuh/detect"
)

// CVE-2026-129448 / CVE-2026-82384: Apache Roller XML-RPC deserialization.
// Detection lives in package detect (shared with the standalone Go binary).
type rollerPlugin struct {
	action              string
	blockXMLRPCEndpoint bool
}

func init() { RegisterPlugin("cve-2026-129448", newRollerPlugin) }

func newRollerPlugin(cfg json.RawMessage) (Plugin, error) {
	p := &rollerPlugin{action: "block"}
	if len(cfg) > 0 {
		var c struct {
			Action              string `json:"action"`
			BlockXMLRPCEndpoint bool   `json:"block_xmlrpc_endpoint"`
		}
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
	return detect.MatchRoller(r, detect.RollerConfig{BlockXMLRPCEndpoint: p.blockXMLRPCEndpoint}, MaxScanBytes(), scanBody)
}
