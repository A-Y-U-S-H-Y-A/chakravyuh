package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hot (drop-in) plugins.
//
// Go's dynamic plugin package does not work on Windows, so drop-in plugins
// are described by JSON files in the directory named by "plugins_dir". A
// polling watcher reloads them atomically — neither Chakravyuh nor the
// protected app restarts. Invalid descriptors are logged and skipped; the
// last good chain stays live until a valid replacement is built.
//
// Two descriptor types:
//
//	rules    — declarative matchers, no runtime, no dependencies:
//	           {"name":"block-installer","type":"rules",
//	            "rules":[{"field":"path","op":"contains","value":"/core/install.php"}]}
//
//	external — your own program (any language, standard library only is
//	           enough) speaking JSON over HTTP. Chakravyuh starts it
//	           (command/args/env, no shell), POSTs a request descriptor to
//	           it, and applies its verdict:
//	           {"name":"mine","type":"external","command":"python",
//	            "args":["plugins/mine.py"],"port":18099,"env":{"PORT":"18099"}}
//	           Request:  {"method","path","request_uri","raw_query",
//	                      "headers":{...},"remote_addr","body_file","body_size"}
//	           Response: {"action":"allow"|"block","reason":"..."}
//
// Availability rules: external calls have a short timeout, a concurrency
// cap, and a circuit breaker. If a plugin is slow, saturated or down, the
// request is allowed through instead of being queued or blocked (configurable
// with "fail_mode":"closed"). The proxy never throttles the site because of
// a plugin.
//
// Directory plugins run before the static config "plugins" chain; within
// the directory, ascending "priority" (then name). External programs are
// trusted code.

type pluginDescriptor struct {
	Name          string            `json:"name"`
	Type          string            `json:"type"` // "rules" | "external"
	Enabled       *bool             `json:"enabled,omitempty"`
	Priority      int               `json:"priority,omitempty"`
	Action        string            `json:"action,omitempty"`    // rules: block(default)|log
	FailMode      string            `json:"fail_mode,omitempty"` // open(default)|closed
	Rules         []pluginRuleSpec  `json:"rules,omitempty"`
	Command       string            `json:"command,omitempty"`
	Args          []string          `json:"args,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	URL           string            `json:"url,omitempty"`
	Port          int               `json:"port,omitempty"`
	AddrFile      string            `json:"addr_file,omitempty"` // read the bound address from here when port is 0
	Endpoint      string            `json:"endpoint,omitempty"`
	TimeoutMs     int               `json:"timeout_ms,omitempty"`
	MaxConcurrent int               `json:"max_concurrent,omitempty"`
}

func (d *pluginDescriptor) isEnabled() bool { return d.Enabled == nil || *d.Enabled }

type pluginRuleSpec struct {
	Field         string `json:"field"` // path|query|header:<name>|cookie|body
	Op            string `json:"op"`    // contains|equals|regex
	Value         string `json:"value"`
	CaseSensitive bool   `json:"case_sensitive,omitempty"`
}

type compiledRule struct {
	field         string // normalized: path|query|cookie|body|header:<lower-name>
	op            string
	value         string // lowercased unless case-sensitive
	caseSensitive bool
	re            *regexp.Regexp
}

func compileRule(spec pluginRuleSpec) (compiledRule, error) {
	field := strings.ToLower(strings.TrimSpace(spec.Field))
	switch {
	case field == "path" || field == "query" || field == "cookie" || field == "body",
		strings.HasPrefix(field, "header:") && len(field) > len("header:"):
	default:
		return compiledRule{}, fmt.Errorf("invalid field %q", spec.Field)
	}
	cr := compiledRule{
		field: field, op: strings.ToLower(spec.Op),
		value: spec.Value, caseSensitive: spec.CaseSensitive,
	}
	if !spec.CaseSensitive {
		cr.value = strings.ToLower(spec.Value)
	}
	switch cr.op {
	case "contains", "equals":
	case "regex":
		pat := spec.Value
		if !spec.CaseSensitive {
			pat = "(?i)" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return compiledRule{}, fmt.Errorf("bad regex: %w", err)
		}
		cr.re = re
	default:
		return compiledRule{}, fmt.Errorf("invalid op %q", spec.Op)
	}
	if field == "body" && cr.op == "equals" {
		return compiledRule{}, fmt.Errorf("equals is not supported for body (streaming scan)")
	}
	return cr, nil
}

func (cr compiledRule) matches(subject string) bool {
	if !cr.caseSensitive {
		subject = strings.ToLower(subject)
	}
	switch cr.op {
	case "contains":
		return strings.Contains(subject, cr.value)
	case "equals":
		return subject == cr.value
	case "regex":
		return cr.re.MatchString(subject)
	}
	return false
}

const (
	bodyScanChunk   = 32 * 1024
	bodyScanOverlap = 4096
)

// errBodyTooLarge is returned when a body would exceed max_request_bytes
// while being spooled for inspection. The request is rejected with 413 by
// the proxy handler instead of filling the temp disk. It is deliberately a
// distinct value: plugins fail open for ordinary errors, but a body that
// cannot be replayed intact must never reach the backend truncated.
var errBodyTooLarge = errors.New("request body exceeds max_request_bytes")

type bodyTooLargeKey struct{}

// markBodyTooLarge records the condition on the request so the outer proxy
// handler can return a clean 413 even after plugins have passed the request.
func markBodyTooLarge(r *http.Request) {
	*r = *r.WithContext(context.WithValue(r.Context(), bodyTooLargeKey{}, true))
}

// bodyTooLarge reports whether a body-scanning plugin hit max_request_bytes.
func bodyTooLarge(r *http.Request) bool {
	v, _ := r.Context().Value(bodyTooLargeKey{}).(bool)
	return v
}

// bodySpoolLimit caps how much of a request body plugins may spool to disk.
// 0 (max_request_bytes disabled) means no cap.
func bodySpoolLimit() int64 {
	if config.Server.MaxRequestBytes > 0 {
		return config.Server.MaxRequestBytes
	}
	return 0
}

// scanBodyFully streams the ENTIRE request body (bounded memory) through
// visit in overlapping windows, spooling to a temp file so the body can be
// replayed intact downstream. Overlap means markers or regexes split across
// a chunk boundary are still seen. visit returns true to stop scanning; the
// remaining bytes are still spooled and forwarded untouched.
//
// maxScan > 0 stops inspecting after that many bytes (forwarding is
// unaffected). 0 means inspect everything.
//
// The spool is capped at max_request_bytes. Beyond that the request is
// marked too large and rejected, so an oversized chunked upload cannot fill
// the temp disk before the body limit is enforced.
func scanBodyFully(r *http.Request, maxScan int64, visit func(window string) bool) error {
	if r.Body == nil {
		return nil
	}
	tmp, err := os.CreateTemp("", "chakravyuh-body-*")
	if err != nil {
		return err
	}
	cleanup := func(err error) error {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	var tail []byte
	var scanned, total int64
	stopped := false
	limit := bodySpoolLimit()
	var readErr error
	buf := make([]byte, bodyScanChunk)
readLoop:
	for {
		n, rerr := r.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if limit > 0 && total > limit {
				markBodyTooLarge(r)
				readErr = errBodyTooLarge
				break readLoop
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				return cleanup(werr)
			}
			if !stopped && (maxScan <= 0 || scanned < maxScan) {
				window := make([]byte, 0, len(tail)+n)
				window = append(window, tail...)
				window = append(window, buf[:n]...)
				if visit(string(window)) {
					stopped = true
				}
				if len(window) > bodyScanOverlap {
					tail = append([]byte{}, window[len(window)-bodyScanOverlap:]...)
				} else {
					tail = append([]byte{}, window...)
				}
			}
			scanned += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			readErr = rerr
			break
		}
	}
	// Replay whatever was spooled, even on a read error, so a plugin error
	// never silently truncates the body handed to the backend. When the
	// limit was exceeded the request is rejected anyway.
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return cleanup(err)
	}
	r.Body = &tempReadCloser{File: tmp}
	return readErr
}

type tempReadCloser struct{ *os.File }

func (t *tempReadCloser) Close() error {
	name := t.Name()
	err := t.File.Close()
	if rerr := os.Remove(name); err == nil {
		err = rerr
	}
	return err
}

// --- rules plugin ---

type rulesPlugin struct {
	name     string
	action   string
	failMode string
	scanMax  int64
	rules    []compiledRule
}

func (p *rulesPlugin) Name() string { return p.name }

func (p *rulesPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rule, hit, err := p.match(r)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			log.Printf("%s plugin: scan error (%v) — fail_mode=%s", p.name, err, p.failMode)
			if p.failMode == "closed" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if hit {
			log.Printf("%s plugin: action=%s request from %s %s %q (rule=%s)",
				p.name, p.action, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 300), rule)
			if p.action == "block" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *rulesPlugin) match(r *http.Request) (string, bool, error) {
	var bodyRules []compiledRule
	for _, cr := range p.rules {
		if cr.field == "body" {
			bodyRules = append(bodyRules, cr)
			continue
		}
		for _, subject := range ruleSubjects(r, cr.field) {
			if cr.matches(subject) {
				return cr.field + ":" + cr.op, true, nil
			}
		}
	}
	if len(bodyRules) > 0 && r.Body != nil && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		var hitRule string
		err := scanBodyFully(r, p.scanMax, func(window string) bool {
			decoded := foldForMatch(decodeRounds(window))
			for _, cr := range bodyRules {
				if cr.matches(decoded) {
					hitRule = cr.field + ":" + cr.op
					return true
				}
			}
			return false
		})
		if err != nil {
			return "body-scan-error", false, err
		}
		if hitRule != "" {
			return hitRule, true, nil
		}
	}
	return "", false, nil
}

func ruleSubjects(r *http.Request, field string) []string {
	fold := func(s string) string { return foldForMatch(decodeRounds(s)) }
	switch {
	case field == "path":
		out := make([]string, 0, 2)
		for _, p := range requestPaths(r) {
			out = append(out, fold(p))
		}
		return out
	case field == "query":
		return []string{fold(r.URL.RawQuery)}
	case field == "cookie":
		out := []string{fold(r.Header.Get("Cookie"))}
		for _, c := range r.Cookies() {
			out = append(out, fold(c.Value))
		}
		return out
	case strings.HasPrefix(field, "header:"):
		return []string{fold(r.Header.Get(field[len("header:"):]))}
	}
	return nil
}

// --- external plugin ---

type externalPlugin struct {
	name     string
	baseURL  string
	endpoint string
	failOpen bool
	client   *http.Client
	sem      chan struct{}

	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

const (
	pluginBreakerThreshold = 3
	pluginBreakerCooldown  = 30 * time.Second
)

func (p *externalPlugin) Name() string { return p.name }

type externalRequest struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	RequestURI string              `json:"request_uri"`
	RawQuery   string              `json:"raw_query"`
	Headers    map[string][]string `json:"headers"`
	RemoteAddr string              `json:"remote_addr"`
	BodyFile   string              `json:"body_file,omitempty"`
	BodySize   int64               `json:"body_size,omitempty"`
}

type externalResponse struct {
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// spoolBodyPath ensures the body is spooled to a temp file (via
// scanBodyFully, which restores r.Body to that file) and returns its path.
// The file is deleted when the HTTP server closes r.Body after the handler.
func spoolBodyPath(r *http.Request) (string, int64, error) {
	if tc, ok := r.Body.(*tempReadCloser); ok {
		info, err := tc.Stat()
		if err != nil {
			return "", 0, err
		}
		return tc.Name(), info.Size(), nil
	}
	if err := scanBodyFully(r, 0, func(string) bool { return false }); err != nil {
		return "", 0, err
	}
	tc, ok := r.Body.(*tempReadCloser)
	if !ok || tc == nil {
		return "", 0, nil
	}
	info, err := tc.Stat()
	if err != nil {
		return "", 0, err
	}
	return tc.Name(), info.Size(), nil
}

func (p *externalPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verdict, reason, err := p.check(r)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			log.Printf("%s plugin: error from %s %s %q: %v", p.name, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 200), err)
			if !p.failOpen {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		} else if verdict == "block" {
			log.Printf("%s plugin: blocked %s %s %q (reason=%s)", p.name, r.RemoteAddr, r.Method, truncate(r.URL.EscapedPath(), 200), truncate(reason, 200))
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// breakerOpen reports whether the circuit is currently open. It is cheap
// and lock-protected; no request ever waits on it.
func (p *externalPlugin) breakerOpen() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.openUntil)
}

func (p *externalPlugin) record(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		p.failures = 0
		p.openUntil = time.Time{}
		return
	}
	p.failures++
	if p.failures >= pluginBreakerThreshold {
		p.openUntil = time.Now().Add(pluginBreakerCooldown)
		log.Printf("%s plugin: circuit open for %s after %d consecutive failures", p.name, pluginBreakerCooldown, p.failures)
	}
}

func (p *externalPlugin) check(r *http.Request) (string, string, error) {
	if p.breakerOpen() {
		// Surface this as an error so the plugin's fail_mode decides:
		// fail-open keeps the site up, fail-closed keeps it protected.
		return "", "", fmt.Errorf("circuit breaker open after repeated failures")
	}
	// Never queue: if the plugin is saturated, let fail_mode decide rather
	// than making requests wait behind it.
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		return "", "", fmt.Errorf("concurrency limit reached")
	}

	payload := externalRequest{
		Method: r.Method, Path: r.URL.Path, RequestURI: r.RequestURI,
		RawQuery: r.URL.RawQuery, Headers: map[string][]string(r.Header),
		RemoteAddr: r.RemoteAddr,
	}
	if r.Body != nil && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		path, size, err := spoolBodyPath(r)
		if err != nil {
			p.record(err)
			return "", "", fmt.Errorf("spooling body: %w", err)
		}
		payload.BodyFile = path
		payload.BodySize = size
	}
	data, err := json.Marshal(payload)
	if err != nil {
		p.record(err)
		return "", "", err
	}
	req, err := http.NewRequest(http.MethodPost, p.baseURL+p.endpoint, bytes.NewReader(data))
	if err != nil {
		p.record(err)
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		p.record(err)
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		err := fmt.Errorf("plugin returned HTTP %d", resp.StatusCode)
		p.record(err)
		return "", "", err
	}
	var out externalResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&out); err != nil {
		p.record(err)
		return "", "", fmt.Errorf("decoding plugin verdict: %w", err)
	}
	if out.Action != "allow" && out.Action != "block" {
		err := fmt.Errorf("plugin returned invalid action %q", out.Action)
		p.record(err)
		return "", "", err
	}
	p.record(nil)
	return out.Action, out.Reason, nil
}

// --- validation ---

// validatePluginCommand enforces the external-plugin executable allowlist.
// A human with UI/master access could otherwise turn a descriptor into
// arbitrary code execution.
func validatePluginCommand(command string) error {
	if command == "" {
		return nil
	}
	cfg := currentServerConfig()
	if cfg.AllowArbitraryPluginCommands {
		return nil
	}
	if isInstalledPluginCommand(command) {
		return nil
	}
	base := strings.TrimSuffix(filepath.Base(command), ".exe")
	base = strings.ToLower(base)
	if allowedPluginExecutables[base] {
		return nil
	}
	for _, extra := range cfg.AllowedPluginCommands {
		if strings.EqualFold(strings.TrimSuffix(filepath.Base(extra), ".exe"), base) {
			return nil
		}
	}
	return fmt.Errorf("plugin command %q is not allowed (add it to server.allowed_plugin_commands or set server.allow_arbitrary_plugin_commands)", command)
}

// isInstalledPluginCommand accepts only executables the master agent itself
// installed under <plugins_dir>/bin. That lets signed hot binaries run without
// opening the allowlist to arbitrary absolute paths a descriptor could name.
func isInstalledPluginCommand(command string) bool {
	if !filepath.IsAbs(command) {
		return false
	}
	dir := effectivePluginsDir()
	binDir, err := filepath.Abs(filepath.Join(dir, "bin"))
	if err != nil {
		return false
	}
	target, err := filepath.Abs(command)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(binDir, target)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return false
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return true
}

// effectivePluginsDir resolves plugins_dir the way the running proxy will:
// the loaded global config first, then the config file on disk (UI mode).
func effectivePluginsDir() string {
	if config.PluginsDir != "" {
		return config.PluginsDir
	}
	path := activeConfigPath
	if path == "" {
		path = uiOpts.uiConfigPath
	}
	if path == "" {
		path = "chakravyuh.json"
	}
	if data, err := os.ReadFile(path); err == nil {
		var mini struct {
			PluginsDir string `json:"plugins_dir"`
		}
		if json.Unmarshal(data, &mini) == nil && mini.PluginsDir != "" {
			return mini.PluginsDir
		}
	}
	return "plugins"
}

// currentServerConfig returns the loaded server settings. In UI management
// mode the proxy config has not been loaded into this process, so the file is
// read on demand; this keeps descriptor validation consistent with how the
// child proxy will run it.
func currentServerConfig() ServerConfig {
	if config.Server.PublicPort != 0 || config.Server.PrivatePort != 0 {
		return config.Server
	}
	path := activeConfigPath
	if path == "" {
		path = uiOpts.uiConfigPath
	}
	if path == "" {
		path = "chakravyuh.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return config.Server
	}
	var mini struct {
		Server ServerConfig `json:"server"`
	}
	if json.Unmarshal(data, &mini) != nil {
		return config.Server
	}
	return mini.Server
}

// validatePluginURL keeps descriptors from exfiltrating request metadata to
// arbitrary hosts unless explicitly allowed.
func validatePluginURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("plugin url must be an absolute http(s) URL")
	}
	if currentServerConfig().AllowRemotePluginURLs {
		return nil
	}
	if !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("plugin url %q is not loopback (set server.allow_remote_plugin_urls to allow)", raw)
	}
	return nil
}

// --- runtime: descriptor loading, process management, watching ---

type managedProc struct {
	sig  string
	cmd  *exec.Cmd
	done chan struct{}
}

func (m *managedProc) stop() {
	if m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	<-m.done
}

type pluginRuntime struct {
	next     http.Handler // static (builtin) chain, always live underneath
	dir      string
	current  atomic.Value // http.Handler: hot chain wrapping next
	mu       sync.Mutex
	snapshot map[string]string
	procs    map[string]*managedProc
	loaded   []string
}

func newPluginRuntime(next http.Handler, dir string) *pluginRuntime {
	rt := &pluginRuntime{next: next, dir: dir, procs: map[string]*managedProc{}}
	if dir != "" {
		rt.reload()
	}
	return rt
}

var hotRuntime *pluginRuntime // for cleanup from the supervisor shutdown handler

func (rt *pluginRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h, ok := rt.current.Load().(http.Handler); ok && h != nil {
		h.ServeHTTP(w, r)
		return
	}
	rt.next.ServeHTTP(w, r)
}

func (rt *pluginRuntime) loadedNames() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]string{}, rt.loaded...)
}

func (rt *pluginRuntime) stopAll() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for name, p := range rt.procs {
		p.stop()
		delete(rt.procs, name)
	}
}

// watch polls the plugins directory and reloads on change. Runs for the
// process lifetime.
func (rt *pluginRuntime) watch() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for range ticker.C {
		rt.reload()
	}
}

func snapshotDir(dir string) map[string]string {
	snap := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return snap
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		// Runtime state files (.master-state.json) are not descriptors.
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		// Do not follow symlinks out of the plugin directory.
		if e.Type()&os.ModeSymlink != 0 {
			log.Printf("hot plugins: skipping symlink %s", e.Name())
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		snap[e.Name()] = hex.EncodeToString(sum[:])
	}
	return snap
}

func snapshotsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// reload re-reads descriptors if the directory changed. Returns true when a
// new chain was built.
func (rt *pluginRuntime) reload() bool {
	if rt.dir == "" {
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	snap := snapshotDir(rt.dir)
	if rt.snapshot != nil && snapshotsEqual(snap, rt.snapshot) {
		return false
	}

	var descs []pluginDescriptor
	seen := map[string]bool{}
	for _, file := range sortedKeys(snap) {
		data, err := os.ReadFile(filepath.Join(rt.dir, file))
		if err != nil {
			log.Printf("hot plugins: reading %s: %v", file, err)
			continue
		}
		var d pluginDescriptor
		if err := json.Unmarshal(data, &d); err != nil {
			log.Printf("hot plugins: %s: invalid JSON (%v) — skipped", file, err)
			continue
		}
		if !d.isEnabled() {
			continue
		}
		if d.Name == "" || seen[d.Name] {
			log.Printf("hot plugins: %s: missing/duplicate plugin name %q — skipped", file, d.Name)
			continue
		}
		seen[d.Name] = true
		descs = append(descs, d)
	}
	sort.Slice(descs, func(i, j int) bool {
		if descs[i].Priority != descs[j].Priority {
			return descs[i].Priority < descs[j].Priority
		}
		return descs[i].Name < descs[j].Name
	})

	plugins, names := rt.buildPlugins(descs)
	rt.snapshot = snap
	rt.loaded = names
	rt.current.Store(wrapChain(rt.next, plugins))
	log.Printf("hot plugins: loaded [%s] from %s", strings.Join(names, ", "), rt.dir)
	return true
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// buildPlugins instantiates descriptors, starting/stopping external
// processes as needed. Caller holds rt.mu.
func (rt *pluginRuntime) buildPlugins(descs []pluginDescriptor) ([]Plugin, []string) {
	desired := map[string]string{}
	for _, d := range descs {
		if d.Type == "external" && d.Command != "" {
			desired[d.Name] = externalSig(d)
		}
	}
	for name, proc := range rt.procs {
		if sig, ok := desired[name]; !ok || sig != proc.sig {
			proc.stop()
			delete(rt.procs, name)
		}
	}

	var plugins []Plugin
	var names []string
	for _, d := range descs {
		p, failedToStart, err := rt.buildPlugin(d, desired)
		if err != nil {
			log.Printf("hot plugins: %q: %v — skipped", d.Name, err)
			continue
		}
		if failedToStart {
			continue
		}
		plugins = append(plugins, p)
		names = append(names, p.Name())
	}
	return plugins, names
}

func externalSig(d pluginDescriptor) string {
	envKeys := make([]string, 0, len(d.Env))
	for k := range d.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	var b strings.Builder
	b.WriteString(d.Command)
	for _, a := range d.Args {
		b.WriteString("\x00" + a)
	}
	for _, k := range envKeys {
		b.WriteString("\x00" + k + "=" + d.Env[k])
	}
	return b.String()
}

// buildPlugin returns (plugin, processFailedToStart, error).
func (rt *pluginRuntime) buildPlugin(d pluginDescriptor, desired map[string]string) (Plugin, bool, error) {
	failOpen := !strings.EqualFold(d.FailMode, "closed")
	switch d.Type {
	case "rules":
		action := strings.ToLower(d.Action)
		if action == "" {
			action = "block"
		}
		if action != "block" && action != "log" {
			return nil, false, fmt.Errorf("invalid action %q", d.Action)
		}
		if len(d.Rules) == 0 {
			return nil, false, fmt.Errorf("rules plugin needs at least one rule")
		}
		rp := &rulesPlugin{name: d.Name, action: action, failMode: "open", scanMax: config.Server.MaxScanBytes}
		if !failOpen {
			rp.failMode = "closed"
		}
		for _, spec := range d.Rules {
			cr, err := compileRule(spec)
			if err != nil {
				return nil, false, err
			}
			rp.rules = append(rp.rules, cr)
		}
		return rp, false, nil
	case "external":
		baseURL := strings.TrimSuffix(d.URL, "/")
		if baseURL == "" && d.Port != 0 {
			baseURL = fmt.Sprintf("http://127.0.0.1:%d", d.Port)
		}
		if baseURL == "" && d.AddrFile == "" {
			return nil, false, fmt.Errorf("external plugin needs url, port, or addr_file")
		}
		if baseURL != "" {
			if err := validatePluginURL(baseURL); err != nil {
				return nil, false, err
			}
		}
		if err := validatePluginCommand(d.Command); err != nil {
			return nil, false, err
		}
		endpoint := d.Endpoint
		if endpoint == "" {
			endpoint = "/check"
		}
		if !strings.HasPrefix(endpoint, "/") {
			endpoint = "/" + endpoint
		}
		timeout := d.TimeoutMs
		if timeout <= 0 {
			timeout = 1000
		}
		if timeout > 10000 {
			timeout = 10000
		}
		maxConc := d.MaxConcurrent
		if maxConc <= 0 {
			maxConc = 32
		}
		ep := &externalPlugin{
			name: d.Name, baseURL: baseURL, endpoint: endpoint,
			failOpen: failOpen,
			client: &http.Client{
				Timeout: time.Duration(timeout) * time.Millisecond,
				Transport: &http.Transport{
					DialContext:         (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext,
					MaxIdleConns:        64,
					MaxIdleConnsPerHost: 32,
					IdleConnTimeout:     60 * time.Second,
					ForceAttemptHTTP2:   false,
				},
			},
			sem: make(chan struct{}, maxConc),
		}
		if d.Command != "" {
			sig := desired[d.Name]
			if proc, ok := rt.procs[d.Name]; !ok || proc.sig != sig {
				if d.AddrFile != "" {
					_ = os.Remove(d.AddrFile)
				}
				proc, err := startManagedProc(d, sig)
				if err != nil {
					log.Printf("hot plugins: %q: starting %q: %v — plugin excluded this reload", d.Name, d.Command, err)
					return nil, true, nil
				}
				rt.procs[d.Name] = proc
				// Don't swap the chain until the program accepts
				// connections; the previous chain serves meanwhile.
				if d.AddrFile != "" {
					addr, err := waitExternalAddr(d.AddrFile, 5*time.Second)
					if err != nil {
						proc.stop()
						delete(rt.procs, d.Name)
						log.Printf("hot plugins: %q: %v — plugin excluded this reload", d.Name, err)
						return nil, true, nil
					}
					baseURL = "http://" + addr
					if err := validatePluginURL(baseURL); err != nil {
						proc.stop()
						delete(rt.procs, d.Name)
						return nil, false, err
					}
				} else {
					waitExternalReady(d.Port)
				}
			} else if d.AddrFile != "" && baseURL == "" {
				// Process is already running; recover its address.
				addr, err := readExternalAddr(d.AddrFile)
				if err != nil {
					return nil, true, nil
				}
				baseURL = "http://" + addr
			}
		}
		if baseURL == "" {
			return nil, false, fmt.Errorf("external plugin has no reachable address")
		}
		ep.baseURL = baseURL
		return ep, false, nil
	default:
		return nil, false, fmt.Errorf("invalid type %q (want rules|external)", d.Type)
	}
}

// waitExternalAddr polls for the address file a plugin writes after binding
// 127.0.0.1:0, then checks the port. Avoids fixed-port collisions between many
// hot plugins.
func waitExternalAddr(path string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error = fmt.Errorf("address file %s not written", path)
	for time.Now().Before(deadline) {
		addr, err := readExternalAddr(path)
		if err == nil {
			conn, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if derr == nil {
				conn.Close()
				return addr, nil
			}
			lastErr = derr
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "", fmt.Errorf("plugin address not available after %s: %v", timeout, lastErr)
}

func readExternalAddr(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	addr := strings.TrimSpace(string(data))
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("bad address %q in %s", addr, path)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("plugin bound non-loopback address %q", addr)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("bad port in %q", addr)
	}
	return addr, nil
}

// waitExternalReady polls the plugin's port for up to 3s. Best effort.
func waitExternalReady(port int) {
	if port == 0 {
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Printf("hot plugins: external plugin on port %d not accepting connections after 3s (continuing; calls fail open by default)", port)
}

// minimalEnv builds a small, explicit environment for plugin processes. It
// deliberately does not inherit the full parent environment (no secrets).
func minimalEnv(extra map[string]string) []string {
	env := []string{}
	for _, k := range []string{"PATH", "SystemRoot", "TEMP", "TMP", "HOME", "HOMEDRIVE", "HOMEPATH", "LANG", "LC_ALL"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+extra[k])
	}
	return env
}

func startManagedProc(d pluginDescriptor, sig string) (*managedProc, error) {
	cmd := exec.Command(d.Command, d.Args...)
	cmd.Env = minimalEnv(d.Env)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	m := &managedProc{sig: sig, cmd: cmd, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		close(m.done)
	}()
	return m, nil
}
