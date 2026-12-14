package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Central master server + agent connector.
//
// The master owns a small plugin library. Every connected proxy ("agent")
// polls /api/master/sync, receives the descriptors enabled for it, and
// applies them to its plugins_dir atomically. Adding, deleting, enabling or
// disabling a plugin in the master therefore changes every selected node
// within one poll interval — no restart of Chakravyuh or the protected app.
//
// Security: every agent request carries a shared bearer token compared in
// constant time. The master UI is loopback-only by default; for a remote
// bind, set --master-ui-token. Use HTTPS (a TLS-terminating reverse proxy is
// fine) whenever the master is not on loopback.

const (
	defaultMasterBind  = "127.0.0.1:9090"
	defaultMasterDir   = "master-plugins"
	masterStateVersion = 1
)

type masterCommand struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

type masterNode struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Addr      string            `json:"addr"`
	OS        string            `json:"os,omitempty"`
	Arch      string            `json:"arch,omitempty"`
	LastSeen  time.Time         `json:"last_seen"`
	Applied   []string          `json:"applied"`
	Installed map[string]string `json:"installed,omitempty"`
	Commands  []masterCommand   `json:"-"`
}

type masterPlugin struct {
	File    string   `json:"file"`
	Content string   `json:"content"`
	Enabled bool     `json:"enabled"`
	Nodes   []string `json:"nodes"` // ["*"] = every agent
	Updated string   `json:"updated"`
}

type masterState struct {
	mu       sync.Mutex
	dir      string
	nodes    map[string]*masterNode
	plugins  map[string]*masterPlugin
	activity *logRing
	started  time.Time
	binaries *masterBinaryManager
}

func newMasterState(dir string) *masterState {
	return &masterState{
		dir:   dir,
		nodes: map[string]*masterNode{}, plugins: map[string]*masterPlugin{},
		activity: newLogRing(500), started: time.Now(),
	}
}

func (m *masterState) logf(format string, args ...interface{}) {
	line := time.Now().Format("15:04:05") + "  " + fmt.Sprintf(format, args...)
	m.activity.Write([]byte(line + "\n"))
	log.Print("master: " + fmt.Sprintf(format, args...))
}

// --- persistence ---

type masterMeta struct {
	Version int                      `json:"version"`
	Plugins map[string]*masterPlugin `json:"plugins"`
	Nodes   map[string]*masterNode   `json:"nodes"`
}

func (m *masterState) load() error {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return err
	}
	// Descriptor files are the source of truth for content.
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.dir, e.Name()))
		if err != nil {
			continue
		}
		m.plugins[e.Name()] = &masterPlugin{
			File: e.Name(), Content: string(data), Enabled: true, Nodes: []string{"*"},
		}
	}
	// Metadata overlays enabled/targets and remembers nodes.
	if data, err := os.ReadFile(filepath.Join(m.dir, ".master-meta.json")); err == nil {
		var meta masterMeta
		if json.Unmarshal(data, &meta) == nil {
			for file, p := range meta.Plugins {
				if cur, ok := m.plugins[file]; ok {
					cur.Enabled = p.Enabled
					if len(p.Nodes) > 0 {
						cur.Nodes = p.Nodes
					}
					cur.Updated = p.Updated
				}
			}
			for id, n := range meta.Nodes {
				if n != nil && n.ID != "" {
					m.nodes[id] = n
				}
			}
		}
	}
	return nil
}

func (m *masterState) save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	meta := masterMeta{Version: masterStateVersion, Plugins: m.plugins, Nodes: m.nodes}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(filepath.Join(m.dir, ".master-meta.json"), data)
}

// --- HTTP: master ---

func requireToken(r *http.Request) bool {
	got := bearerToken(r)
	if got == "" {
		got = r.Header.Get("X-Chakravyuh-Token")
	}
	return constantTimeEqual(got, masterToken)
}

var (
	masterToken  string
	masterUIOnly string
)

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isLoopbackRequest(r *http.Request) bool {
	// A reverse proxy in front of the master makes every request look like
	// it came from 127.0.0.1. Forwarding headers mean we can no longer treat
	// the connection as a local console, so the UI token is required.
	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return isLoopbackHost(host)
}

// masterAuth protects agent endpoints with the shared token and UI endpoints
// with either loopback or the optional UI token.
func masterAuth(agent bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if agent {
			if !requireToken(r) {
				writeErr(w, http.StatusUnauthorized, "invalid master token")
				return
			}
		} else if !isLoopbackRequest(r) {
			got := bearerToken(r)
			if got == "" {
				got = r.Header.Get("X-Chakravyuh-Token")
			}
			if masterUIOnly == "" || !constantTimeEqual(got, masterUIOnly) {
				writeErr(w, http.StatusUnauthorized, "master UI is not available from this address")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := urlParse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeErr(w, http.StatusForbidden, "cross-site request blocked")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (m *masterState) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, masterHTML)
	})

	agentMux := http.NewServeMux()
	agentMux.HandleFunc("/api/master/sync", m.handleSync)
	agentMux.HandleFunc("/api/master/register", m.handleRegister)
	agentMux.HandleFunc("/api/master/artifact/", m.handleArtifact)
	mux.Handle("/api/master/sync", masterAuth(true, agentMux))
	mux.Handle("/api/master/register", masterAuth(true, agentMux))
	mux.Handle("/api/master/artifact/", masterAuth(true, agentMux))

	ui := http.NewServeMux()
	ui.HandleFunc("/api/master/status", m.handleStatus)
	ui.HandleFunc("/api/master/nodes", m.handleNodes)
	ui.HandleFunc("/api/master/plugins", m.handlePlugins)
	ui.HandleFunc("/api/master/plugins/", m.handlePluginAction)
	ui.HandleFunc("/api/master/nodes/", m.handleNodeAction)
	ui.HandleFunc("/api/master/logs", m.handleLogs)
	ui.HandleFunc("/api/master/binaries", m.handleBinaries)
	ui.HandleFunc("/api/master/binaries/", m.handleBinaryAction)
	mux.Handle("/api/master/status", masterAuth(false, ui))
	mux.Handle("/api/master/nodes", masterAuth(false, ui))
	mux.Handle("/api/master/plugins", masterAuth(false, ui))
	mux.Handle("/api/master/plugins/", masterAuth(false, ui))
	mux.Handle("/api/master/nodes/", masterAuth(false, ui))
	mux.Handle("/api/master/logs", masterAuth(false, ui))
	mux.Handle("/api/master/binaries", masterAuth(false, ui))
	mux.Handle("/api/master/binaries/", masterAuth(false, ui))

	return uiSecurityHeaders(mux)
}

func (m *masterState) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var rep agentReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&rep); err != nil {
		writeErr(w, http.StatusBadRequest, "bad report")
		return
	}
	if !validNodeID(rep.ID) {
		writeErr(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if _, isNew := m.touchNode(&rep, r); isNew {
		m.save()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
}

type agentReport struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Addr    string   `json:"addr"`
	OS      string   `json:"os,omitempty"`
	Arch    string   `json:"arch,omitempty"`
	Applied []string `json:"applied"`
	// Installed maps binary plugin name -> installed version so the master
	// console can show real rollout state, not just intent.
	Installed map[string]string `json:"installed,omitempty"`
}

// validNodeID keeps ids safe for API paths and UI rendering.
func validNodeID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

type masterSyncResponse struct {
	Plugins    []masterPlugin      `json:"plugins"`
	Commands   []masterCommand     `json:"commands"`
	Binaries   []binarySpec        `json:"binaries,omitempty"`
	Builds     []binaryBuildStatus `json:"builds,omitempty"`
	ServerTime string              `json:"server_time"`
}

func (m *masterState) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var rep agentReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&rep); err != nil {
		writeErr(w, http.StatusBadRequest, "bad report")
		return
	}
	if rep.ID == "" {
		writeErr(w, http.StatusBadRequest, "missing node id")
		return
	}
	if !validNodeID(rep.ID) {
		writeErr(w, http.StatusBadRequest, "invalid node id")
		return
	}
	node, isNew := m.touchNode(&rep, r)

	m.mu.Lock()
	var desired []masterPlugin
	for _, p := range m.plugins {
		if !p.Enabled || !pluginTargetsNode(p, node.ID) {
			continue
		}
		desired = append(desired, masterPlugin{File: p.File, Content: p.Content, Enabled: true})
	}
	sort.Slice(desired, func(i, j int) bool { return desired[i].File < desired[j].File })
	cmds := append([]masterCommand{}, node.Commands...)
	node.Commands = nil
	m.mu.Unlock()
	// Persist on first contact only. Heartbeats update LastSeen in memory;
	// writing the whole library on every poll would hammer the disk.
	if isNew {
		m.save()
	}

	var specs []binarySpec
	var builds []binaryBuildStatus
	if m.binaries != nil {
		specs, builds = m.binaries.sync(rep.ID, rep.OS, rep.Arch)
	}

	writeJSON(w, http.StatusOK, masterSyncResponse{
		Plugins: desired, Commands: cmds, Binaries: specs, Builds: builds,
		ServerTime: time.Now().UTC().Format(time.RFC3339),
	})
}

// handleArtifact serves a signed, hash-verified plugin executable to an
// authenticated agent. The path is name/version/os/arch; the file comes from
// the master's own store, never from a request-supplied path.
func (m *masterState) handleArtifact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if m.binaries == nil {
		writeErr(w, http.StatusNotFound, "binary plugins are not enabled on this master")
		return
	}
	nodeID := r.Header.Get("X-Chakravyuh-Node")
	if !validNodeID(nodeID) {
		writeErr(w, http.StatusBadRequest, "missing X-Chakravyuh-Node")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/master/artifact/")
	parts := strings.Split(rest, "/")
	if len(parts) != 4 {
		writeErr(w, http.StatusNotFound, "want /api/master/artifact/<name>/<version>/<os>/<arch>")
		return
	}
	name, ver, osName, arch := parts[0], parts[1], parts[2], parts[3]
	if !validPluginName(name) || !validVersion(ver) || !validPlatform(osName, arch) {
		writeErr(w, http.StatusBadRequest, "invalid artifact coordinates")
		return
	}
	art, ok := m.binaries.artifact(name, ver, osName, arch, nodeID)
	if !ok {
		writeErr(w, http.StatusNotFound, "artifact not built or not assigned to this node")
		return
	}
	f, err := os.Open(art.Path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "artifact unavailable")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeErr(w, http.StatusInternalServerError, "artifact unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+art.Man.Entrypoint+"\"")
	w.Header().Set("X-Chakravyuh-SHA256", art.Man.SHA256)
	w.Header().Set("X-Chakravyuh-Generation", strconv.FormatInt(art.Man.Generation, 10))
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, art.Man.Entrypoint, info.ModTime(), f)
}

func (m *masterState) handleBinaries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if m.binaries == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"enabled": false})
		return
	}
	fingerprint, pubkey, sourceHash := m.binaries.fingerprintInfo()
	osName, arch := defaultBuildPlatform()

	m.mu.Lock()
	nodePlatforms := map[string][]string{}
	for _, n := range m.nodes {
		if n.OS != "" && n.Arch != "" {
			key := n.OS + "/" + n.Arch
			nodePlatforms[key] = append(nodePlatforms[key], n.ID)
		}
	}
	m.mu.Unlock()
	platforms := make([]string, 0, len(nodePlatforms))
	for p := range nodePlatforms {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"enabled":      true,
		"fingerprint":  fingerprint,
		"pubkey":       pubkey,
		"source_hash":  sourceHash,
		"host_os":      osName,
		"host_arch":    arch,
		"platforms":    platforms,
		"plugins":      m.binaries.snapshot(osName, arch),
		"go_available": m.binaries.goAvailable(),
	})
}

func (m *masterState) handleBinaryAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if m.binaries == nil {
		writeErr(w, http.StatusNotFound, "binary plugins are not enabled on this master")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/master/binaries/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || !validPluginName(parts[0]) {
		writeErr(w, http.StatusBadRequest, "want /api/master/binaries/<name>/<action>")
		return
	}
	name, action := parts[0], parts[1]
	var err error
	switch action {
	case "enable":
		err = m.binaries.setEnabled(name, true)
	case "disable":
		err = m.binaries.setEnabled(name, false)
	case "remove":
		err = m.binaries.removePlugin(name)
	case "add":
		err = m.binaries.addBack(name)
	case "targets":
		var body struct {
			Nodes []string `json:"nodes"`
		}
		if derr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); derr != nil {
			writeErr(w, http.StatusBadRequest, "bad request: "+derr.Error())
			return
		}
		err = m.binaries.setTargets(name, body.Nodes)
	case "build":
		entry, ok := m.binaries.catalogEntry(name)
		if !ok {
			writeErr(w, http.StatusNotFound, "unknown plugin")
			return
		}
		osName, arch := defaultBuildPlatform()
		st := m.binaries.requestBuild(name, entry.Version, osName, arch)
		writeJSON(w, http.StatusOK, st)
		return
	default:
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	m.logf("binary plugin %q: %s", name, action)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func pluginTargetsNode(p *masterPlugin, nodeID string) bool {
	if len(p.Nodes) == 0 {
		return true
	}
	for _, n := range p.Nodes {
		if n == "*" || n == nodeID {
			return true
		}
	}
	return false
}

func (m *masterState) touchNode(rep *agentReport, r *http.Request) (*masterNode, bool) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[rep.ID]
	if !ok {
		n = &masterNode{ID: rep.ID, Commands: []masterCommand{}}
		m.nodes[rep.ID] = n
	}
	n.LastSeen = time.Now()
	if rep.Name != "" {
		n.Name = rep.Name
	}
	if rep.Version != "" {
		n.Version = rep.Version
	}
	if rep.Addr != "" {
		n.Addr = rep.Addr
	} else if ip != "" {
		n.Addr = ip
	}
	if rep.OS != "" {
		n.OS = rep.OS
	}
	if rep.Arch != "" {
		n.Arch = rep.Arch
	}
	if rep.Applied != nil {
		n.Applied = rep.Applied
	}
	if rep.Installed != nil {
		n.Installed = rep.Installed
	}
	// First registration is worth a log line; heartbeats are not.
	if !ok {
		m.logf("node registered: %s (%s) from %s", n.Name, n.ID, ip)
	}
	return n, !ok
}

func nodeOnline(n *masterNode) bool {
	return time.Since(n.LastSeen) < 90*time.Second
}

func (m *masterState) handleStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	online, total := 0, len(m.nodes)
	for _, n := range m.nodes {
		if nodeOnline(n) {
			online++
		}
	}
	pluginCount := len(m.plugins)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"version":      version,
		"build_date":   buildDate,
		"uptime_sec":   int(time.Since(m.started).Seconds()),
		"nodes_total":  total,
		"nodes_online": online,
		"plugins":      pluginCount,
		"bind":         masterBindAddr,
	})
}

var masterBindAddr string

func (m *masterState) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	m.mu.Lock()
	nodes := make([]map[string]interface{}, 0, len(m.nodes))
	for _, n := range m.nodes {
		nodes = append(nodes, map[string]interface{}{
			"id": n.ID, "name": n.Name, "version": n.Version, "addr": n.Addr,
			"os": n.OS, "arch": n.Arch, "installed": n.Installed,
			"online": nodeOnline(n), "last_seen": n.LastSeen.Format(time.RFC3339),
			"applied": n.Applied,
			"pending": len(n.Commands),
		})
	}
	m.mu.Unlock()
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i]["name"].(string) < nodes[j]["name"].(string)
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"nodes": nodes})
}

func (m *masterState) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"lines": m.activity.tail(300)})
}

func (m *masterState) handlePlugins(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		list := make([]masterPlugin, 0, len(m.plugins))
		for _, p := range m.plugins {
			list = append(list, *p)
		}
		m.mu.Unlock()
		sort.Slice(list, func(i, j int) bool { return list[i].File < list[j].File })
		writeJSON(w, http.StatusOK, map[string]interface{}{"plugins": list})
	case http.MethodPost:
		var body struct {
			File    string   `json:"file"`
			Content string   `json:"content"`
			Enabled *bool    `json:"enabled"`
			Nodes   []string `json:"nodes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
			return
		}
		if !pluginFileNameRe.MatchString(body.File) {
			writeErr(w, http.StatusBadRequest, "file must be a plain *.json filename")
			return
		}
		if err := validateDescriptorJSON(body.Content); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		enabled := true
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		nodes := body.Nodes
		if len(nodes) == 0 {
			nodes = []string{"*"}
		}
		if err := os.MkdirAll(m.dir, 0o755); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := writeFileAtomic(filepath.Join(m.dir, body.File), []byte(body.Content)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		m.mu.Lock()
		m.plugins[body.File] = &masterPlugin{
			File: body.File, Content: body.Content, Enabled: enabled,
			Nodes: nodes, Updated: time.Now().UTC().Format(time.RFC3339),
		}
		m.mu.Unlock()
		m.save()
		m.logf("plugin saved: %s (enabled=%v, nodes=%v)", body.File, enabled, nodes)
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (m *masterState) handlePluginAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/master/plugins/")
	if strings.HasSuffix(rest, "/toggle") {
		file := strings.TrimSuffix(rest, "/toggle")
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request")
			return
		}
		m.mu.Lock()
		p, ok := m.plugins[file]
		if ok {
			p.Enabled = body.Enabled
			p.Updated = time.Now().UTC().Format(time.RFC3339)
		}
		m.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		m.save()
		m.logf("plugin %s enabled=%v", file, body.Enabled)
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
		return
	}
	if r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	file := rest
	if !pluginFileNameRe.MatchString(file) {
		writeErr(w, http.StatusBadRequest, "bad file name")
		return
	}
	m.mu.Lock()
	_, ok := m.plugins[file]
	delete(m.plugins, file)
	m.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	_ = os.Remove(filepath.Join(m.dir, file))
	m.save()
	m.logf("plugin deleted: %s", file)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (m *masterState) handleNodeAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/master/nodes/")
	if !strings.HasSuffix(rest, "/command") {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	id := strings.TrimSuffix(rest, "/command")
	var body struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	switch body.Action {
	case "reload", "sync":
	default:
		writeErr(w, http.StatusBadRequest, "action must be reload or sync")
		return
	}
	m.mu.Lock()
	n, ok := m.nodes[id]
	if ok {
		n.Commands = append(n.Commands, masterCommand{
			ID: fmt.Sprintf("%d", time.Now().UnixNano()), Action: body.Action,
		})
	}
	m.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	m.save()
	m.logf("command queued for %s: %s", id, body.Action)
	writeJSON(w, http.StatusOK, map[string]string{"status": "queued"})
}

// runMaster starts the central server.
func runMaster(opts cliOptions) {
	installLogRing()

	token := opts.masterToken
	if token == "" {
		token = os.Getenv("CHAKRAVYUH_MASTER_TOKEN")
	}
	if len(token) < 16 {
		fmt.Println("❌ master mode requires --master-token (16+ characters) or CHAKRAVYUH_MASTER_TOKEN")
		os.Exit(2)
	}
	masterToken = token
	masterUIOnly = opts.masterUIToken

	bind := opts.masterBind
	if bind == "" {
		bind = defaultMasterBind
	}
	dir := opts.masterDir
	if dir == "" {
		dir = defaultMasterDir
	}

	host, _, err := net.SplitHostPort(bind)
	if err != nil {
		fmt.Printf("❌ invalid --master-bind: %v\n", err)
		os.Exit(2)
	}
	if !isLoopbackHost(host) && !opts.masterAllowAny && masterUIOnly == "" {
		fmt.Println("❌ refusing a non-loopback master bind without --master-ui-token (or pass --master-allow-any-bind)")
		os.Exit(2)
	}
	if !isLoopbackHost(host) {
		fmt.Println("⚠️  WARNING: master is bound to a non-loopback address over plain HTTP. Put it behind TLS.")
	}

	ms := newMasterState(dir)
	if err := ms.load(); err != nil {
		log.Fatalf("❌ loading master library: %v", err)
	}
	binMgr, err := newMasterBinaryManager(dir, opts)
	if err != nil {
		log.Fatalf("❌ preparing plugin binary store: %v", err)
	}
	ms.binaries = binMgr
	masterBindAddr = bind

	srv := &http.Server{
		Addr:              bind,
		Handler:           ms.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	fmt.Printf("🛡️  Chakravyuh master: http://%s\n", bind)
	fmt.Printf("   plugin library: %s (%d plugins, %d known nodes)\n", dir, len(ms.plugins), len(ms.nodes))
	fingerprint, pubkey, _ := binMgr.fingerprintInfo()
	fmt.Printf("   Go plugin binaries: %d bundled, signing key fingerprint %s\n", len(binMgr.order), fingerprint)
	fmt.Printf("   pin this on agents:  \"plugin_pubkey\": %q\n", pubkey)
	if !binMgr.goAvailable() {
		fmt.Println("   ⚠️  no Go toolchain found: agents will report build failures until `go` is installed here")
	}
	fmt.Println("   agents: point master.url at this address and use the same master token")

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("❌ master server error: %v", err)
	}
}

// --- agent side ---

type agentMasterStatus struct {
	mu          sync.Mutex
	lastSync    time.Time
	lastErr     string
	applied     []string
	files       []string
	builds      map[string]string
	buildErrors map[string]string
	installed   map[string]string
}

var (
	agentState  = &agentMasterStatus{}
	agentSyncMu sync.Mutex
	agentHTTP   = &http.Client{Timeout: 15 * time.Second}
)

func startMasterAgent() {
	loadAgentState()
	interval := time.Duration(config.Master.PollIntervalSec) * time.Second
	if interval < 2*time.Second {
		interval = 10 * time.Second
	}
	fmt.Printf("🔗 Master agent: %s as %s (every %s)\n", config.Master.URL, config.Master.NodeID, interval)
	go func() {
		if err := syncMasterOnce(); err != nil {
			log.Printf("master: initial sync failed: %v", err)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			if err := syncMasterOnce(); err != nil {
				log.Printf("master: sync failed: %v", err)
			}
		}
	}()
}

// masterStatusConfig returns the master settings to display. In management
// mode the proxy config has not been loaded, so the file is read on demand —
// otherwise the Fleet tab would always claim the master is off.
func masterStatusConfig() MasterConfig {
	if config.Master.Enabled || config.Master.URL != "" {
		return config.Master
	}
	path := activeConfigPath
	if path == "" {
		return config.Master
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return config.Master
	}
	var mini struct {
		Master MasterConfig `json:"master"`
	}
	if json.Unmarshal(data, &mini) != nil {
		return config.Master
	}
	return mini.Master
}

func agentStatusMap() map[string]interface{} {
	m := masterStatusConfig()
	agentState.mu.Lock()
	defer agentState.mu.Unlock()
	out := map[string]interface{}{
		"master_enabled":           m.Enabled,
		"master_url":               m.URL,
		"master_node_id":           m.NodeID,
		"master_node_name":         m.NodeName,
		"master_poll_sec":          m.PollIntervalSec,
		"master_applied":           agentState.applied,
		"master_last_error":        agentState.lastErr,
		"master_builds":            agentState.builds,
		"master_build_errors":      agentState.buildErrors,
		"master_installed":         agentState.installed,
		"master_plugin_key_pinned": strings.TrimSpace(m.PluginPubkey) != "",
	}
	if out["master_builds"] == nil {
		out["master_builds"] = map[string]string{}
	}
	if out["master_build_errors"] == nil {
		out["master_build_errors"] = map[string]string{}
	}
	if out["master_installed"] == nil {
		out["master_installed"] = map[string]string{}
	}
	if !agentState.lastSync.IsZero() {
		out["master_last_sync"] = agentState.lastSync.Format(time.RFC3339)
	}
	if out["master_applied"] == nil {
		out["master_applied"] = []string{}
	}
	return out
}

func syncMasterOnce() error {
	if !config.Master.Enabled {
		return fmt.Errorf("master is not enabled")
	}
	agentSyncMu.Lock()
	defer agentSyncMu.Unlock()

	agentState.mu.Lock()
	applied := append([]string{}, agentState.applied...)
	installed := map[string]string{}
	for k, v := range agentState.installed {
		installed[k] = v
	}
	agentState.mu.Unlock()

	rep := agentReport{
		ID: config.Master.NodeID, Name: config.Master.NodeName,
		Version: version, Addr: fmt.Sprintf(":%d", config.Server.PublicPort),
		OS: runtime.GOOS, Arch: runtime.GOARCH,
		Applied: applied, Installed: installed,
	}
	body, _ := json.Marshal(rep)
	endpoint := strings.TrimSuffix(config.Master.URL, "/") + "/api/master/sync"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return recordAgentError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.Master.Token)
	req.Header.Set("X-Chakravyuh-Node", config.Master.NodeID)

	resp, err := agentHTTP.Do(req)
	if err != nil {
		return recordAgentError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return recordAgentError(fmt.Errorf("master returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg))))
	}
	var out masterSyncResponse
	// Generous cap: a node may receive a library with many descriptors, but
	// still bounded so a hostile master cannot exhaust memory.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out); err != nil {
		return recordAgentError(err)
	}
	if err := applyMasterPlugins(out.Plugins); err != nil {
		return recordAgentError(err)
	}
	if err := applyMasterBinaries(out.Binaries, out.Builds); err != nil {
		return recordAgentError(err)
	}
	for _, c := range out.Commands {
		handleMasterCommand(c)
	}

	agentState.mu.Lock()
	agentState.lastSync = time.Now()
	agentState.lastErr = ""
	agentState.mu.Unlock()
	return nil
}

func recordAgentError(err error) error {
	agentState.mu.Lock()
	agentState.lastErr = err.Error()
	agentState.mu.Unlock()
	return err
}

func handleMasterCommand(c masterCommand) {
	log.Printf("master: command %q", c.Action)
	switch c.Action {
	case "reload":
		if attachedRuntime != nil {
			attachedRuntime.reload()
		}
	case "sync":
		// The next poll handles it.
	default:
		// Unknown/unsupported commands are logged, never acted on.
		log.Printf("master: %q is not actionable inside the proxy process", c.Action)
	}
}

// loadAgentState restores the list of files this agent wrote previously, so
// plugins deleted on the master while the agent was offline are cleaned up.
func loadAgentState() {
	dir := config.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	data, err := os.ReadFile(filepath.Join(dir, ".master-state.json"))
	if err != nil {
		return
	}
	var st struct {
		Files   []string `json:"files"`
		Applied []string `json:"applied"`
	}
	if json.Unmarshal(data, &st) != nil {
		return
	}
	agentState.mu.Lock()
	agentState.files = st.Files
	agentState.applied = st.Applied
	agentState.mu.Unlock()
}

// applyMasterPlugins writes the desired descriptors into the local plugin
// directory (prefix "master-"), removes stale ones, and reloads the chain.
func applyMasterPlugins(desired []masterPlugin) error {
	dir := config.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	statePath := filepath.Join(dir, ".master-state.json")

	agentState.mu.Lock()
	oldFiles := append([]string{}, agentState.files...)
	agentState.mu.Unlock()
	sort.Strings(oldFiles)

	want := map[string]bool{}
	var names []string
	changed := false
	for _, p := range desired {
		base := filepath.Base(p.File)
		if !pluginFileNameRe.MatchString(base) {
			log.Printf("master: ignoring invalid file name %q", p.File)
			continue
		}
		if err := validateDescriptorJSON(p.Content); err != nil {
			log.Printf("master: %s rejected: %v", base, err)
			continue
		}
		name := "master-" + base
		path := filepath.Join(dir, name)
		if existing, err := os.ReadFile(path); err != nil || string(existing) != p.Content {
			if err := writeFileAtomic(path, []byte(p.Content)); err != nil {
				log.Printf("master: writing %s: %v", name, err)
				continue
			}
			changed = true
		}
		want[name] = true
		var d pluginDescriptor
		if json.Unmarshal([]byte(p.Content), &d) == nil && d.Name != "" {
			names = append(names, d.Name)
		}
	}
	for _, old := range oldFiles {
		if !want[old] {
			if err := os.Remove(filepath.Join(dir, old)); err == nil {
				log.Printf("master: removed %s", old)
				changed = true
			}
		}
	}
	sort.Strings(names)

	files := sortedStringKeys(want)
	if !changed && sameStringSet(files, oldFiles) {
		// Heartbeat with no remote change: nothing to write or reload.
		return nil
	}

	st := struct {
		NodeID   string   `json:"node_id"`
		Files    []string `json:"files"`
		Applied  []string `json:"applied"`
		LastSync string   `json:"last_sync"`
	}{
		NodeID: config.Master.NodeID, Applied: names,
		Files: files, LastSync: time.Now().UTC().Format(time.RFC3339),
	}
	if data, err := json.MarshalIndent(st, "", "  "); err == nil {
		_ = writeFileAtomic(statePath, data)
	}

	agentState.mu.Lock()
	agentState.files = st.Files
	agentState.applied = names
	agentState.mu.Unlock()

	if attachedRuntime != nil {
		attachedRuntime.reload()
	}
	log.Printf("master: applied [%s]", strings.Join(names, ", "))
	return nil
}

func sortedStringKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sameStringSet compares two sorted string slices.
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
