package detect

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// RollerConfig controls the XML-RPC matcher.
type RollerConfig struct {
	BlockXMLRPCEndpoint bool
}

// MatchRoller detects CVE-2026-129448 / CVE-2026-82384: the Apache Roller
// XML-RPC deserialization endpoint and its ex:serializable payload markers.
func MatchRoller(r *http.Request, cfg RollerConfig, maxScan int64, scan Scanner) (string, bool) {
	isXMLRPC := false
	for _, raw := range RequestPaths(r) {
		if strings.HasSuffix(normalizeXMLRPCPath(raw), "/roller-services/xmlrpc") {
			isXMLRPC = true
			break
		}
	}
	if !isXMLRPC {
		return "", false
	}
	if cfg.BlockXMLRPCEndpoint {
		return "xmlrpc-endpoint", true
	}
	if r.Method != http.MethodPost {
		return "", false
	}
	found := false
	if scan != nil {
		_ = scan(r, maxScan, func(window string) bool {
			if found {
				return true
			}
			if rollerBodyHit(window) {
				found = true
				return true
			}
			return false
		})
	}
	if found {
		return "xmlrpc-extension", true
	}
	return "", false
}

// normalizeXMLRPCPath folds a request path to the form Tomcat's servlet
// mapping sees: backslash separators, ;path-params stripped per segment,
// trailing dots and slashes removed, then path-cleaned.
func normalizeXMLRPCPath(s string) string {
	decoded := strings.ReplaceAll(FoldForMatch(DecodeRounds(s)), `\`, "/")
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
// which the XML parser expands before the XML-RPC layer sees the text.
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

// rollerBodyHit reports whether a body window carries an XML-RPC extension
// marker after the normalization a real XML parser + base64 decoder would
// apply.
func rollerBodyHit(window string) bool {
	variants := []string{window}
	if strings.Contains(window, "\x00") {
		variants = append(variants, strings.ReplaceAll(window, "\x00", ""))
	}
	markers := []string{
		":serializable",
		"ws.apache.org/xmlrpc/namespaces/extensions",
		"ro0ab",
	}
	for _, v := range variants {
		w := strings.ToLower(FoldForMatch(DecodeRounds(decodeXMLCharRefs(v))))
		forms := []string{w, StripWhitespace(w)}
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

// RollerConfigFromJSON parses the plugin's JSON config object.
func RollerConfigFromJSON(raw []byte) (RollerConfig, error) {
	var cfg RollerConfig
	if len(raw) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("bad config: %w", err)
	}
	return cfg, nil
}
