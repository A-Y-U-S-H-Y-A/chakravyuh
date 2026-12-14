package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// The master builds standalone Go plugins on demand, signs every manifest
// with Ed25519, and serves the resulting executables to agents. Agents pin the
// public key; neither a spoofed master nor a tampered artifact can make an
// agent run code the key holder did not sign.

const (
	binarySchema        = 1
	maxArtifactBytes    = 64 << 20
	defaultBuildTimeout = 3 * time.Minute
)

type catalogEntry struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Package       string `json:"package"`
	Entrypoint    string `json:"entrypoint"`
	Description   string `json:"description"`
	FailMode      string `json:"fail_mode"`
	Action        string `json:"action"`
	TimeoutMS     int    `json:"timeout_ms"`
	MaxConcurrent int    `json:"max_concurrent"`
}

type pluginCatalog struct {
	Schema  int            `json:"schema"`
	Plugins []catalogEntry `json:"plugins"`
}

type binaryManifest struct {
	Schema        int    `json:"schema"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Generation    int64  `json:"generation"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Entrypoint    string `json:"entrypoint"`
	FailMode      string `json:"fail_mode"`
	Action        string `json:"action"`
	TimeoutMS     int    `json:"timeout_ms"`
	MaxConcurrent int    `json:"max_concurrent"`
	BuiltAt       string `json:"built_at"`
	SourceHash    string `json:"source_hash"`
}

type signedBinaryManifest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

type binaryKey struct {
	Name    string
	Version string
	OS      string
	Arch    string
}

func (k binaryKey) String() string {
	return k.Name + "/" + k.Version + "/" + k.OS + "/" + k.Arch
}

type binaryArtifact struct {
	Man    binaryManifest
	Path   string
	Signed []byte
}

type buildJob struct {
	Status    string
	Error     string
	Started   time.Time
	Finished  time.Time
	NextRetry time.Time
	ETA       time.Duration
}

type binaryLibraryEntry struct {
	Enabled bool     `json:"enabled"`
	Nodes   []string `json:"nodes"`
	Updated string   `json:"updated"`
}

type binaryLibrary struct {
	Schema     int                           `json:"schema"`
	Generation int64                         `json:"generation"`
	Plugins    map[string]binaryLibraryEntry `json:"plugins"`
	// Removed keeps names the operator deleted from the library. The catalog
	// is embedded, so without this marker a restart would silently re-add
	// them. Removing a plugin also deletes its built artifacts.
	Removed []string `json:"removed,omitempty"`
}

type masterBinaryManager struct {
	mu          sync.Mutex
	masterDir   string
	artifacts   string
	cache       string
	goBin       string
	source      string
	sourceHash  string
	catalog     map[string]catalogEntry
	order       []string
	library     binaryLibrary
	ready       map[binaryKey]binaryArtifact
	builds      map[binaryKey]*buildJob
	sem         chan struct{}
	srcMu       sync.Mutex // serializes source extraction (the tmp dir is shared)
	avgBuild    time.Duration
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	pubKeyB64   string
	fingerprint string
}

// binarySpec is what an agent receives for a ready artifact. Manifest is the
// signed wrapper (see signedBinaryManifest).
type binarySpec struct {
	Name     string          `json:"name"`
	Version  string          `json:"version"`
	OS       string          `json:"os"`
	Arch     string          `json:"arch"`
	Manifest json.RawMessage `json:"manifest"`
}

// binaryBuildStatus tells an agent a build is pending/failed and when to ask
// again.
type binaryBuildStatus struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Status        string `json:"status"`
	Error         string `json:"error,omitempty"`
	ETASec        int    `json:"eta_sec,omitempty"`
	RetryAfterSec int    `json:"retry_after_sec,omitempty"`
}

func newMasterBinaryManager(masterDir string, opts cliOptions) (*masterBinaryManager, error) {
	m := &masterBinaryManager{
		masterDir: masterDir,
		artifacts: opts.masterArtifactDir,
		cache:     opts.masterBuildCache,
		goBin:     opts.masterGo,
		catalog:   map[string]catalogEntry{},
		ready:     map[binaryKey]binaryArtifact{},
		builds:    map[binaryKey]*buildJob{},
		avgBuild:  30 * time.Second,
	}
	if m.artifacts == "" {
		m.artifacts = filepath.Join(masterDir, "artifacts")
	}
	if m.cache == "" {
		m.cache = filepath.Join(masterDir, "build-cache")
	}
	if m.goBin == "" {
		m.goBin = "go"
	}
	if opts.masterBuildJobs <= 0 {
		opts.masterBuildJobs = 1
	}
	m.sem = make(chan struct{}, opts.masterBuildJobs)

	catData, err := embeddedPluginFS.ReadFile("plugin-src/plugins.json")
	if err != nil {
		return nil, fmt.Errorf("reading embedded plugin catalog: %w", err)
	}
	var cat pluginCatalog
	if err := json.Unmarshal(catData, &cat); err != nil {
		return nil, fmt.Errorf("parsing embedded plugin catalog: %w", err)
	}
	for _, e := range cat.Plugins {
		if !validPluginName(e.Name) || !validVersion(e.Version) {
			return nil, fmt.Errorf("invalid catalog entry %q", e.Name)
		}
		m.catalog[e.Name] = e
		m.order = append(m.order, e.Name)
	}
	sort.Strings(m.order)

	if err := os.MkdirAll(m.artifacts, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.cache, 0o755); err != nil {
		return nil, err
	}
	m.sourceHash, err = embeddedSourceHash()
	if err != nil {
		return nil, err
	}
	keyPath := opts.masterSigningKey
	if keyPath == "" {
		keyPath = filepath.Join(masterDir, "plugin-signing.key")
	}
	if m.priv, m.pub, err = loadOrCreateSigningKey(keyPath); err != nil {
		return nil, err
	}
	m.pubKeyB64 = base64.StdEncoding.EncodeToString(m.pub)
	sum := sha256.Sum256(m.pub)
	m.fingerprint = hex.EncodeToString(sum[:])

	if err := m.loadLibrary(); err != nil {
		return nil, err
	}
	m.scanArtifacts()
	// Remove artifacts for names the operator deleted or disabled long ago.
	m.gcArtifacts()
	if _, err := exec.LookPath(m.goBin); err != nil {
		log.Printf("master binaries: %q not found on PATH; agents will get build errors until Go is installed on the master host", m.goBin)
	}
	return m, nil
}

func (m *masterBinaryManager) loadLibrary() error {
	path := filepath.Join(m.masterDir, "binary-plugins.json")
	data, err := os.ReadFile(path)
	if err == nil {
		var lib binaryLibrary
		if json.Unmarshal(data, &lib) == nil && lib.Plugins != nil {
			m.library = lib
			// Add newly embedded plugins, drop entries that no longer exist.
			changed := false
			removed := map[string]bool{}
			for _, name := range m.library.Removed {
				removed[name] = true
			}
			for _, name := range m.order {
				if _, ok := m.library.Plugins[name]; !ok && !removed[name] {
					m.library.Plugins[name] = binaryLibraryEntry{Enabled: true, Nodes: []string{"*"}}
					changed = true
				}
			}
			for name := range m.library.Plugins {
				if _, ok := m.catalog[name]; !ok {
					delete(m.library.Plugins, name)
					changed = true
				}
			}
			if m.library.Schema == 0 {
				m.library.Schema = binarySchema
				changed = true
			}
			if changed {
				return m.saveLibraryLocked()
			}
			return nil
		}
	}
	m.library = binaryLibrary{Schema: binarySchema, Generation: 1, Plugins: map[string]binaryLibraryEntry{}}
	for _, name := range m.order {
		m.library.Plugins[name] = binaryLibraryEntry{Enabled: true, Nodes: []string{"*"}}
	}
	return m.saveLibraryLocked()
}

func (m *masterBinaryManager) saveLibraryLocked() error {
	data, err := json.MarshalIndent(m.library, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.masterDir, 0o755); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(m.masterDir, "binary-plugins.json"), data)
}

func (m *masterBinaryManager) allocGeneration() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.library.Generation++
	gen := m.library.Generation
	_ = m.saveLibraryLocked()
	return gen
}

func (m *masterBinaryManager) pruneOldVersions(name, keep string) {
	base := filepath.Join(m.artifacts, name)
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && e.Name() != keep && validVersion(e.Name()) {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
}

func (m *masterBinaryManager) gcArtifacts() {
	m.mu.Lock()
	live := map[string]bool{}
	for name := range m.library.Plugins {
		live[name] = true
	}
	m.mu.Unlock()
	entries, err := os.ReadDir(m.artifacts)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || live[e.Name()] {
			continue
		}
		if validPluginName(e.Name()) {
			_ = os.RemoveAll(filepath.Join(m.artifacts, e.Name()))
			log.Printf("master binaries: removed artifacts for deleted plugin %q", e.Name())
		}
	}
}

// removePlugin deletes a plugin from the library and erases everything the
// master built for it: every version, OS and arch.
func (m *masterBinaryManager) removePlugin(name string) error {
	if !validPluginName(name) {
		return fmt.Errorf("invalid plugin name")
	}
	m.mu.Lock()
	delete(m.library.Plugins, name)
	found := false
	for _, n := range m.library.Removed {
		if n == name {
			found = true
			break
		}
	}
	if !found {
		m.library.Removed = append(m.library.Removed, name)
	}
	for key := range m.ready {
		if key.Name == name {
			delete(m.ready, key)
		}
	}
	for key := range m.builds {
		if key.Name == name {
			delete(m.builds, key)
		}
	}
	err := m.saveLibraryLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(m.artifacts, name)); err != nil {
		return err
	}
	log.Printf("master binaries: removed plugin %q and its artifacts", name)
	return nil
}

// setEnabled flips a plugin in the library. Disabling also erases artifacts:
// a disabled plugin must not be downloadable or buildable.
func (m *masterBinaryManager) setEnabled(name string, enabled bool) error {
	if !validPluginName(name) {
		return fmt.Errorf("invalid plugin name")
	}
	m.mu.Lock()
	entry, ok := m.library.Plugins[name]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("unknown plugin %q", name)
	}
	entry.Enabled = enabled
	entry.Updated = time.Now().UTC().Format(time.RFC3339)
	m.library.Plugins[name] = entry
	if !enabled {
		for key := range m.ready {
			if key.Name == name {
				delete(m.ready, key)
			}
		}
		for key := range m.builds {
			if key.Name == name {
				delete(m.builds, key)
			}
		}
	}
	err := m.saveLibraryLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if !enabled {
		return os.RemoveAll(filepath.Join(m.artifacts, name))
	}
	return nil
}

func (m *masterBinaryManager) setTargets(name string, nodes []string) error {
	if !validPluginName(name) {
		return fmt.Errorf("invalid plugin name")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.library.Plugins[name]
	if !ok {
		return fmt.Errorf("unknown plugin %q", name)
	}
	if len(nodes) == 0 {
		nodes = []string{"*"}
	}
	for _, n := range nodes {
		if n != "*" && !validNodeID(n) {
			return fmt.Errorf("invalid node id %q", n)
		}
	}
	entry.Nodes = nodes
	entry.Updated = time.Now().UTC().Format(time.RFC3339)
	m.library.Plugins[name] = entry
	return m.saveLibraryLocked()
}

// artifact returns a ready artifact, scoped to plugins enabled for nodeID.
func (m *masterBinaryManager) artifact(name, ver, osName, arch, nodeID string) (binaryArtifact, bool) {
	m.mu.Lock()
	entry, ok := m.library.Plugins[name]
	man, ready := m.ready[binaryKey{name, ver, osName, arch}]
	m.mu.Unlock()
	if !ok || !entry.Enabled || !binaryTargetsNode(entry.Nodes, nodeID) {
		return binaryArtifact{}, false
	}
	if !ready || man.Man.SourceHash != m.sourceHash || man.Man.Version != ver {
		return binaryArtifact{}, false
	}
	return man, true
}

type binaryView struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Description   string   `json:"description"`
	Entrypoint    string   `json:"entrypoint"`
	Enabled       bool     `json:"enabled"`
	Nodes         []string `json:"nodes"`
	Status        string   `json:"status"`
	Error         string   `json:"error,omitempty"`
	Generation    int64    `json:"generation,omitempty"`
	Size          int64    `json:"size,omitempty"`
	BuiltAt       string   `json:"built_at,omitempty"`
	ETASec        int      `json:"eta_sec,omitempty"`
	RetryAfterSec int      `json:"retry_after_sec,omitempty"`
	Platforms     []string `json:"platforms,omitempty"`
}

// snapshot describes the library for the console. Build state is for the
// platform asked about; artifact platforms list what is already built.
func (m *masterBinaryManager) snapshot(osName, arch string) []binaryView {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]binaryView, 0, len(m.order))
	for _, name := range m.order {
		entry := m.catalog[name]
		v := binaryView{
			Name: name, Version: entry.Version, Description: entry.Description,
			Entrypoint: entry.Entrypoint,
		}
		if lib, ok := m.library.Plugins[name]; ok {
			v.Enabled = lib.Enabled
			v.Nodes = append([]string{}, lib.Nodes...)
		} else {
			v.Status = "removed"
			out = append(out, v)
			continue
		}
		if art, ok := m.ready[binaryKey{name, entry.Version, osName, arch}]; ok && art.Man.SourceHash == m.sourceHash {
			v.Status = "ready"
			v.Generation = art.Man.Generation
			v.Size = art.Man.Size
			v.BuiltAt = art.Man.BuiltAt
		} else if job, ok := m.builds[binaryKey{name, entry.Version, osName, arch}]; ok {
			v.Status = job.Status
			v.Error = job.Error
			v.ETASec = remainingSeconds(job)
			if job.Status == "failed" && time.Now().Before(job.NextRetry) {
				v.RetryAfterSec = int(time.Until(job.NextRetry).Seconds()) + 1
			}
		} else {
			v.Status = "idle"
		}
		for key := range m.ready {
			if key.Name == name && m.ready[key].Man.SourceHash == m.sourceHash {
				v.Platforms = append(v.Platforms, key.OS+"/"+key.Arch)
			}
		}
		sort.Strings(v.Platforms)
		out = append(out, v)
	}
	return out
}

func (m *masterBinaryManager) fingerprintInfo() (string, string, string) {
	return m.fingerprint, m.pubKeyB64, m.sourceHash
}

func (m *masterBinaryManager) catalogEntry(name string) (catalogEntry, bool) {
	m.mu.Lock()
	entry, ok := m.catalog[name]
	m.mu.Unlock()
	return entry, ok
}

func (m *masterBinaryManager) goAvailable() bool {
	_, err := exec.LookPath(m.goBin)
	return err == nil
}

func (m *masterBinaryManager) addBack(name string) error {
	if !validPluginName(name) {
		return fmt.Errorf("invalid plugin name")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.catalog[name]; !ok {
		return fmt.Errorf("unknown plugin %q", name)
	}
	removed := m.library.Removed[:0]
	for _, n := range m.library.Removed {
		if n != name {
			removed = append(removed, n)
		}
	}
	m.library.Removed = removed
	m.library.Plugins[name] = binaryLibraryEntry{Enabled: true, Nodes: []string{"*"}, Updated: time.Now().UTC().Format(time.RFC3339)}
	return m.saveLibraryLocked()
}

func (m *masterBinaryManager) scanArtifacts() {
	_ = filepath.WalkDir(m.artifacts, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "manifest.json" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		man, raw, err := verifySignedManifest(m.pub, data)
		if err != nil {
			log.Printf("master binaries: ignoring %s: %v", path, err)
			return nil
		}
		if filepath.Base(man.Entrypoint) != man.Entrypoint || !validPluginName(man.Name) ||
			!validVersion(man.Version) || !validPlatform(man.OS, man.Arch) {
			log.Printf("master binaries: ignoring %s: manifest coordinates are invalid", path)
			return nil
		}
		rel, rerr := filepath.Rel(m.artifacts, filepath.Dir(path))
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if rerr != nil || len(parts) != 4 || parts[0] != man.Name || parts[1] != man.Version ||
			parts[2] != man.OS || parts[3] != man.Arch {
			log.Printf("master binaries: ignoring %s: manifest does not match its store location", path)
			return nil
		}
		binPath := filepath.Join(filepath.Dir(path), man.Entrypoint)
		sum, size, err := hashFile(binPath)
		if err != nil || sum != man.SHA256 || size != man.Size {
			log.Printf("master binaries: ignoring %s: artifact hash mismatch", binPath)
			return nil
		}
		key := binaryKey{man.Name, man.Version, man.OS, man.Arch}
		_ = raw
		m.ready[key] = binaryArtifact{Man: man, Path: binPath, Signed: data}
		return nil
	})
}

// requestBuild returns the current status and starts a background build when
// the artifact is missing, stale, or previous attempts are past their retry
// window.
func (m *masterBinaryManager) requestBuild(name, version, osName, arch string) binaryBuildStatus {
	st := binaryBuildStatus{Name: name, Version: version, OS: osName, Arch: arch}
	if !validPluginName(name) || !validVersion(version) || !validPlatform(osName, arch) {
		st.Status = "failed"
		st.Error = "invalid plugin name, version, or platform"
		return st
	}
	key := binaryKey{name, version, osName, arch}
	m.mu.Lock()
	if art, ok := m.ready[key]; ok && art.Man.SourceHash == m.sourceHash {
		m.mu.Unlock()
		st.Status = "ready"
		return st
	}
	if job, ok := m.builds[key]; ok {
		switch job.Status {
		case "building":
			m.mu.Unlock()
			st.Status = "building"
			st.ETASec = remainingSeconds(job)
			st.RetryAfterSec = retrySeconds(st.ETASec)
			return st
		case "failed":
			if time.Now().Before(job.NextRetry) {
				m.mu.Unlock()
				st.Status = "failed"
				st.Error = job.Error
				st.RetryAfterSec = int(time.Until(job.NextRetry).Seconds()) + 1
				return st
			}
		}
	}
	entry := m.catalog[name]
	job := &buildJob{Status: "building", Started: time.Now(), ETA: m.avgBuild}
	if job.ETA < 5*time.Second {
		job.ETA = 5 * time.Second
	}
	m.builds[key] = job
	m.mu.Unlock()

	go m.runBuild(key, entry, job)
	st.Status = "building"
	st.ETASec = int(job.ETA.Seconds())
	st.RetryAfterSec = retrySeconds(st.ETASec)
	return st
}

func remainingSeconds(job *buildJob) int {
	left := time.Until(job.Started.Add(job.ETA))
	if left < 0 {
		left = 0
	}
	return int(left.Seconds()) + 1
}

func retrySeconds(eta int) int {
	if eta <= 0 {
		return 3
	}
	n := eta / 3
	if n < 3 {
		return 3
	}
	if n > 15 {
		return 15
	}
	return n
}

func (m *masterBinaryManager) runBuild(key binaryKey, entry catalogEntry, job *buildJob) {
	m.sem <- struct{}{}
	defer func() { <-m.sem }()

	m.mu.Lock()
	job.Started = time.Now()
	job.ETA = m.avgBuild
	m.mu.Unlock()

	start := time.Now()
	art, err := m.build(key, entry)
	elapsed := time.Since(start)

	m.mu.Lock()
	if err != nil {
		job.Status = "failed"
		job.Error = err.Error()
		job.Finished = time.Now()
		job.NextRetry = time.Now().Add(30 * time.Second)
		m.mu.Unlock()
		log.Printf("master binaries: build %s failed: %v", key.String(), err)
		return
	}
	job.Status = "ready"
	job.Error = ""
	job.Finished = time.Now()
	m.ready[key] = art
	// A version bump makes the previous executable dead weight; erase it so
	// no agent can be fed a stale artifact.
	for k := range m.ready {
		if k.Name == key.Name && k.Version != key.Version {
			delete(m.ready, k)
		}
	}
	if m.avgBuild == 0 {
		m.avgBuild = elapsed
	} else {
		m.avgBuild = (m.avgBuild*4 + elapsed) / 5
	}
	m.mu.Unlock()
	m.pruneOldVersions(key.Name, key.Version) // filesystem work, outside the lock
	log.Printf("master binaries: built %s (%d bytes, %s)", key.String(), art.Man.Size, elapsed.Round(time.Millisecond))
}

func (m *masterBinaryManager) build(key binaryKey, entry catalogEntry) (binaryArtifact, error) {
	src, err := m.ensureSource()
	if err != nil {
		return binaryArtifact{}, err
	}
	if err := os.MkdirAll(filepath.Join(m.cache, "tmp"), 0o755); err != nil {
		return binaryArtifact{}, err
	}
	outName := entry.Entrypoint
	if key.OS == "windows" {
		outName += ".exe"
	}
	tmpOut, err := os.CreateTemp(filepath.Join(m.cache, "tmp"), "plugin-*")
	if err != nil {
		return binaryArtifact{}, err
	}
	tmpPath := tmpOut.Name()
	tmpOut.Close()
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), defaultBuildTimeout)
	defer cancel()
	args := []string{
		"build", "-trimpath", "-buildvcs=false",
		"-ldflags=-s -w -buildid=",
		"-o", tmpPath,
		entry.Package,
	}
	cmd := exec.CommandContext(ctx, m.goBin, args...)
	cmd.Dir = src
	env := map[string]string{
		"GOOS": key.OS, "GOARCH": key.Arch, "CGO_ENABLED": "0",
		"GOWORK": "off", "GOPROXY": "off", "GOFLAGS": "-mod=mod",
		"GOCACHE":  filepath.Join(m.cache, "gocache"),
		"GOTMPDIR": filepath.Join(m.cache, "tmp"),
	}
	if key.Arch == "amd64" {
		env["GOAMD64"] = "v1"
	}
	if key.Arch == "arm" {
		env["GOARM"] = "7"
	}
	cmd.Env = buildEnv(env)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return binaryArtifact{}, fmt.Errorf("go build timed out after %s", defaultBuildTimeout)
	}
	if err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return binaryArtifact{}, fmt.Errorf("go build: %v: %s", err, msg)
	}
	sum, size, err := hashFile(tmpPath)
	if err != nil {
		return binaryArtifact{}, err
	}
	if size <= 0 || size > maxArtifactBytes {
		return binaryArtifact{}, fmt.Errorf("built artifact has implausible size %d", size)
	}
	gen := m.allocGeneration()
	man := binaryManifest{
		Schema: binarySchema, Name: key.Name, Version: key.Version, Generation: gen,
		OS: key.OS, Arch: key.Arch, SHA256: sum, Size: size, Entrypoint: outName,
		FailMode: entry.FailMode, Action: entry.Action, TimeoutMS: entry.TimeoutMS,
		MaxConcurrent: entry.MaxConcurrent, BuiltAt: time.Now().UTC().Format(time.RFC3339),
		SourceHash: m.sourceHash,
	}
	if man.FailMode == "" {
		man.FailMode = "closed"
	}
	if man.Action == "" {
		man.Action = "block"
	}
	if man.TimeoutMS <= 0 {
		man.TimeoutMS = 1000
	}
	if man.MaxConcurrent <= 0 {
		man.MaxConcurrent = 32
	}
	signed, err := signManifest(m.priv, man)
	if err != nil {
		return binaryArtifact{}, err
	}
	dir := filepath.Join(m.artifacts, key.Name, key.Version, key.OS, key.Arch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return binaryArtifact{}, err
	}
	dst := filepath.Join(dir, outName)
	if err := copyFileAtomic(tmpPath, dst, 0o755); err != nil {
		return binaryArtifact{}, err
	}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), signed); err != nil {
		return binaryArtifact{}, err
	}
	return binaryArtifact{Man: man, Path: dst, Signed: signed}, nil
}

// ensureSource extracts the embedded module once and returns its path.
func (m *masterBinaryManager) ensureSource() (string, error) {
	m.srcMu.Lock()
	defer m.srcMu.Unlock()

	m.mu.Lock()
	if m.source != "" {
		src := m.source
		m.mu.Unlock()
		return src, nil
	}
	m.mu.Unlock()

	dir := filepath.Join(m.cache, "src-"+m.sourceHash[:12])
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		m.mu.Lock()
		m.source = dir
		m.mu.Unlock()
		return dir, nil
	}
	tmp := dir + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return "", err
	}
	err := fs.WalkDir(embeddedPluginFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !strings.HasPrefix(path, "detect/") && !strings.HasPrefix(path, "plugin-src/") {
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := embeddedPluginFS.ReadFile(path)
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module chakravyuh\n\ngo 1.21\n"), 0o644); err != nil {
		return "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	m.mu.Lock()
	m.source = dir
	m.mu.Unlock()
	return dir, nil
}

func embeddedSourceHash() (string, error) {
	h := sha256.New()
	var paths []string
	err := fs.WalkDir(embeddedPluginFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasPrefix(path, "detect/") || strings.HasPrefix(path, "plugin-src/") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	for _, p := range paths {
		data, err := embeddedPluginFS.ReadFile(p)
		if err != nil {
			return "", err
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *masterBinaryManager) sync(nodeID, osName, arch string) ([]binarySpec, []binaryBuildStatus) {
	m.mu.Lock()
	names := make([]string, 0, len(m.library.Plugins))
	for name, e := range m.library.Plugins {
		if e.Enabled && binaryTargetsNode(e.Nodes, nodeID) {
			names = append(names, name)
		}
	}
	m.mu.Unlock()
	sort.Strings(names)

	var specs []binarySpec
	var builds []binaryBuildStatus
	for _, name := range names {
		entry := m.catalog[name]
		status := m.requestBuild(name, entry.Version, osName, arch)
		if status.Status == "ready" {
			m.mu.Lock()
			art, ok := m.ready[binaryKey{name, entry.Version, osName, arch}]
			m.mu.Unlock()
			if ok && art.Man.SourceHash == m.sourceHash {
				specs = append(specs, binarySpec{
					Name: name, Version: entry.Version, OS: osName, Arch: arch,
					Manifest: art.Signed,
				})
				continue
			}
			status.Status = "building"
			status.ETASec = 15
			status.RetryAfterSec = 3
		}
		builds = append(builds, status)
	}
	return specs, builds
}

func binaryTargetsNode(nodes []string, nodeID string) bool {
	if len(nodes) == 0 {
		return true
	}
	for _, n := range nodes {
		if n == "*" || n == nodeID {
			return true
		}
	}
	return false
}

// --- signing ---

func signManifest(priv ed25519.PrivateKey, man binaryManifest) ([]byte, error) {
	raw, err := json.Marshal(man)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, raw)
	w := signedBinaryManifest{Manifest: raw, Signature: base64.StdEncoding.EncodeToString(sig)}
	return json.MarshalIndent(w, "", "  ")
}

// verifySignedManifest checks the signature and returns the decoded manifest
// plus its exact signed bytes. The signature is over the compact form of the
// manifest; whitespace (pretty-printed files, wire encoding) is normalized
// away before verification so both representations check identically.
func verifySignedManifest(pub ed25519.PublicKey, data []byte) (binaryManifest, json.RawMessage, error) {
	var w signedBinaryManifest
	if err := json.Unmarshal(data, &w); err != nil {
		return binaryManifest{}, nil, fmt.Errorf("invalid signed manifest: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(w.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return binaryManifest{}, nil, fmt.Errorf("invalid manifest signature encoding")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, w.Manifest); err != nil {
		return binaryManifest{}, nil, fmt.Errorf("invalid manifest payload")
	}
	signedBytes := compact.Bytes()
	if len(signedBytes) == 0 || !ed25519.Verify(pub, signedBytes, sig) {
		return binaryManifest{}, nil, fmt.Errorf("manifest signature verification failed")
	}
	var man binaryManifest
	if err := json.Unmarshal(signedBytes, &man); err != nil {
		return binaryManifest{}, nil, fmt.Errorf("invalid manifest: %w", err)
	}
	return man, json.RawMessage(append([]byte{}, signedBytes...)), nil
}

func loadOrCreateSigningKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, nil, fmt.Errorf("%s is not a PEM key", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("%s is not an Ed25519 key", path)
		}
		pub, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			return nil, nil, fmt.Errorf("deriving public key from %s", path)
		}
		return priv, pub, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pemData, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, nil, err
	}
	_ = os.Chmod(path, 0o600)
	log.Printf("master binaries: generated plugin signing key %s", path)
	return priv, pub, nil
}

// --- helpers ---

func validPluginName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return s[0] != '.' && !strings.Contains(s, "..")
}

func validVersion(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return s[0] != '.' && !strings.Contains(s, "..")
}

func validPlatform(osName, arch string) bool {
	switch osName {
	case "linux", "windows", "darwin", "freebsd", "openbsd", "netbsd":
	default:
		return false
	}
	switch arch {
	case "amd64", "arm64", "386", "arm", "ppc64le", "s390x", "riscv64":
		return true
	}
	return false
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxArtifactBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxArtifactBytes {
		return "", n, fmt.Errorf("file exceeds %d bytes", maxArtifactBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".chakravyuh-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, io.LimitReader(in, maxArtifactBytes+1)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, mode)
	return os.Rename(tmpName, dst)
}

func buildEnv(extra map[string]string) []string {
	blocked := map[string]bool{}
	for k := range extra {
		blocked[strings.ToUpper(k)] = true
	}
	// Never let the host's target leak into a cross-build.
	for _, k := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOWORK", "GOPROXY", "GOFLAGS", "GOCACHE", "GOTMPDIR", "GOAMD64", "GOARM"} {
		blocked[k] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if !blocked[strings.ToUpper(k)] {
			env = append(env, kv)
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

// defaultBuildPlatform is what the master console shows as "this host".
func defaultBuildPlatform() (string, string) { return runtime.GOOS, runtime.GOARCH }
