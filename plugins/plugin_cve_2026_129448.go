package plugins

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path"
	"regexp"
	"strconv"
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

// normalizeXMLRPCPath folds a request path to the form Tomcat's servlet
// mapping sees: backslash separators, ;path-params stripped per segment
// (e.g. xmlrpc;jsessionid=x still maps to the servlet), trailing dots and
// slashes removed, then path-cleaned.
func normalizeXMLRPCPath(s string) string {
	decoded := strings.ReplaceAll(foldForMatch(decodeRounds(s)), `\`, "/")
	segs := strings.Split(decoded, "/")
	for i, seg := range segs {
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		segs[i] = strings.TrimRight(seg, ". ")
	}
	return path.Clean("/" + strings.Join(segs, "/"))
}

// xmlCharRefRe matches decimal and hex XML character references.
var xmlCharRefRe = regexp.MustCompile(`&#(?:x([0-9a-fA-F]+)|(\d+));`)

// decodeXMLCharRefs resolves XML character references (&#111; / &#x6f;),
// which the XML parser expands before the XML-RPC layer sees the text —
// an attacker can hide any marker letter behind one (extensi&#111;ns,
// rO0A&#66;...). Two rounds catch nested references.
func decodeXMLCharRefs(s string) string {
	for round := 0; round < 2; round++ {
		prev := s
		s = xmlCharRefRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := xmlCharRefRe.FindStringSubmatch(m)
			hex, dec := parts[1], parts[2]
			var n int64
			var err error
			if hex != "" {
				n, err = strconv.ParseInt(hex, 16, 32)
			} else {
				n, err = strconv.ParseInt(dec, 10, 32)
			}
			if err != nil || n <= 0 || n > 0x10ffff {
				return m
			}
			return string(rune(n))
		})
		if s == prev {
			break
		}
	}
	return s
}

func (p *rollerPlugin) match(r *http.Request) (string, bool) {
	isXMLRPC := false
	for _, raw := range requestPaths(r) {
		if strings.HasSuffix(normalizeXMLRPCPath(raw), "/roller-services/xmlrpc") {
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
	err := scanBody(r, MaxScanBytes(), func(window string) bool {
		if found {
			return true
		}
		if rollerBodyHit(window) {
			found = true
			return true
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

// rollerBodyHit reports whether a body window carries an XML-RPC extension
// marker after the normalization a real XML parser + base64 decoder would
// apply: character references resolved, percent-decoding folded, lowercased.
// Prefix-independent: any prefix on the serializable element, the
// extensions namespace URI, or the base64 serialization magic (which may
// be whitespace-wrapped) all hit. A UTF-16-ish window (NUL between every
// byte) is also checked with NULs removed.
func rollerBodyHit(window string) bool {
	variants := []string{window}
	if strings.Contains(window, "\x00") {
		variants = append(variants, strings.ReplaceAll(window, "\x00", ""))
	}
	markers := []string{
		":serializable", // any prefix: <ex:...>, <x:...>, ...
		"ws.apache.org/xmlrpc/namespaces/extensions",
		"ro0ab", // base64 of Java serialization magic AC ED 00 05 (lowercased)
	}
	for _, v := range variants {
		w := strings.ToLower(foldForMatch(decodeRounds(decodeXMLCharRefs(v))))
		forms := []string{w, stripWhitespace(w)}
		for _, form := range forms {
			for _, marker := range markers {
				if strings.Contains(form, marker) {
					return true
				}
			}
		}
	}
	return false
}

func stripWhitespace(s string) string {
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
