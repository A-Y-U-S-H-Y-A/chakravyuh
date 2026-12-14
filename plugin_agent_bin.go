package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Agent side of the signed hot-plugin pipeline.
//
// The master sends a signed manifest (Ed25519) and, separately, the matching
// executable. This file verifies the signature against a key pinned in the
// agent config, downloads the executable over the authenticated master link,
// re-hashes it, and installs it atomically. A descriptor is generated locally
// from the verified manifest, so the master can never name an arbitrary
// command to run. Removing a plugin from the master removes the executable,
// descriptor, address file and state record on the next poll.

const (
	agentBinarySchema  = 1
	agentMaxArtifact   = 64 << 20
	agentBinaryDirName = "bin"
	agentRecordFile    = ".master-binaries.json"
)

type agentBinaryRecord struct {
	Version     string `json:"version"`
	Generation  int64  `json:"generation"`
	SHA256      string `json:"sha256"`
	Entrypoint  string `json:"entrypoint"`
	Descriptor  string `json:"descriptor"`
	InstalledAt string `json:"installed_at"`
}

type agentBinaryState struct {
	Schema  int                          `json:"schema"`
	Plugins map[string]agentBinaryRecord `json:"plugins"`
}

var agentArtifactHTTP = &http.Client{Timeout: 5 * time.Minute}

func agentBinDir() string {
	dir := config.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	return filepath.Join(dir, agentBinaryDirName)
}

func agentStatePath() string {
	dir := config.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	return filepath.Join(dir, agentRecordFile)
}

func loadAgentBinaryState() agentBinaryState {
	st := agentBinaryState{Schema: agentBinarySchema, Plugins: map[string]agentBinaryRecord{}}
	data, err := os.ReadFile(agentStatePath())
	if err != nil {
		return st
	}
	var disk agentBinaryState
	if json.Unmarshal(data, &disk) != nil || disk.Plugins == nil {
		return st
	}
	st = disk
	// Drop records whose executable disappeared (manual cleanup, failed
	// upgrade), so the next sync reinstalls them cleanly.
	for name, rec := range st.Plugins {
		if info, err := os.Lstat(recordPath(rec)); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			delete(st.Plugins, name)
		}
	}
	return st
}

func saveAgentBinaryState(st agentBinaryState) error {
	st.Schema = agentBinarySchema
	if st.Plugins == nil {
		st.Plugins = map[string]agentBinaryRecord{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(agentStatePath()), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(agentStatePath(), data)
}

func recordPath(rec agentBinaryRecord) string {
	return filepath.Join(filepath.Dir(agentStatePath()), filepath.FromSlash(rec.Entrypoint))
}

// pinnedPluginKey parses the agent's configured master.plugin_pubkey. Without
// a key the agent refuses every binary: accepting a key from the wire would
// let a spoofed master sign its own plugins.
func pinnedPluginKey() (ed25519.PublicKey, error) {
	raw := strings.TrimSpace(config.Master.PluginPubkey)
	if raw == "" {
		return nil, fmt.Errorf("master.plugin_pubkey is not set; signed plugin binaries are disabled")
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, fmt.Errorf("master.plugin_pubkey must be a base64 or hex Ed25519 public key")
}

// applyMasterBinaries installs the desired binaries, keeps the last good one
// when a build is still pending, and deletes everything for plugins the
// master no longer sends.
func applyMasterBinaries(specs []binarySpec, builds []binaryBuildStatus) error {
	pub, keyErr := pinnedPluginKey()

	st := loadAgentBinaryState()

	statuses := map[string]string{}
	buildErrors := map[string]string{}
	// Plugins whose build is pending are still desired: the last good
	// executable keeps running until the new one is ready.
	building := map[string]bool{}
	for _, b := range builds {
		if b.Name == "" {
			continue
		}
		statuses[b.Name] = b.Status
		building[b.Name] = true
		if b.Error != "" {
			buildErrors[b.Name] = b.Error
		}
	}

	type verified struct {
		spec binarySpec
		man  binaryManifest
	}
	var install []verified
	want := map[string]bool{}
	for _, spec := range specs {
		if spec.Name == "" {
			continue
		}
		want[spec.Name] = true
		if keyErr != nil {
			statuses[spec.Name] = "untrusted"
			buildErrors[spec.Name] = keyErr.Error()
			continue
		}
		if !validPluginName(spec.Name) || !validVersion(spec.Version) {
			buildErrors[spec.Name] = "invalid name or version"
			continue
		}
		man, _, err := verifySignedManifest(pub, spec.Manifest)
		if err != nil {
			statuses[spec.Name] = "rejected"
			buildErrors[spec.Name] = err.Error()
			logfAgent("rejected manifest for %q: %v", spec.Name, err)
			continue
		}
		if err := checkManifestScope(man, spec); err != nil {
			statuses[spec.Name] = "rejected"
			buildErrors[spec.Name] = err.Error()
			logfAgent("rejected manifest for %q: %v", spec.Name, err)
			continue
		}
		if rec, ok := st.Plugins[spec.Name]; ok {
			if man.Generation < rec.Generation {
				statuses[spec.Name] = "rollback-blocked"
				buildErrors[spec.Name] = fmt.Sprintf("manifest generation %d is older than installed %d", man.Generation, rec.Generation)
				continue
			}
			if man.Generation == rec.Generation && !strings.EqualFold(man.SHA256, rec.SHA256) {
				statuses[spec.Name] = "rollback-blocked"
				buildErrors[spec.Name] = "same generation with a different hash"
				continue
			}
		}
		install = append(install, verified{spec: spec, man: man})
	}

	changed := false
	sort.Slice(install, func(i, j int) bool { return install[i].man.Name < install[j].man.Name })
	for _, v := range install {
		ok, err := installAgentBinary(st, v.spec, v.man)
		if err != nil {
			statuses[v.man.Name] = "install-failed"
			buildErrors[v.man.Name] = err.Error()
			logfAgent("install %q failed: %v", v.man.Name, err)
			continue
		}
		if ok {
			changed = true
		}
		statuses[v.man.Name] = "installed"
	}

	// Anything the master stopped sending must disappear completely.
	// Plugins with a build in flight (or a failed one) are not "stopped":
	// their last good install stays.
	var stale []string
	for name := range st.Plugins {
		if !want[name] && !building[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	for _, name := range stale {
		removeAgentBinary(st, name)
		changed = true
		statuses[name] = "removed"
		logfAgent("removed hot plugin %q", name)
	}
	if err := saveAgentBinaryState(st); err != nil {
		return err
	}

	agentState.mu.Lock()
	agentState.builds = statuses
	agentState.buildErrors = buildErrors
	installed := make(map[string]string, len(st.Plugins))
	for name, rec := range st.Plugins {
		installed[name] = rec.Version
	}
	agentState.installed = installed
	agentState.mu.Unlock()

	if changed {
		if attachedRuntime != nil {
			attachedRuntime.reload()
		}
		// Now that any superseded process is stopped, its files (which
		// Windows would not let us delete while it ran) can go.
		sweepAgentDirs(st)
	}
	return nil
}

func checkManifestScope(man binaryManifest, spec binarySpec) error {
	switch {
	case man.Schema != binarySchema:
		return fmt.Errorf("unsupported manifest schema %d", man.Schema)
	case man.Name != spec.Name || man.Version != spec.Version:
		return fmt.Errorf("manifest name/version does not match the offered plugin")
	case man.OS != spec.OS || man.Arch != spec.Arch:
		return fmt.Errorf("manifest platform does not match the offered artifact")
	case man.OS != runtime.GOOS || man.Arch != runtime.GOARCH:
		return fmt.Errorf("artifact is for %s/%s, this agent is %s/%s", man.OS, man.Arch, runtime.GOOS, runtime.GOARCH)
	case man.Entrypoint == "" || filepath.Base(man.Entrypoint) != man.Entrypoint || strings.ContainsAny(man.Entrypoint, `/\`) || man.Entrypoint == "." || man.Entrypoint == "..":
		return fmt.Errorf("invalid entrypoint %q", man.Entrypoint)
	case !isHexSHA256(man.SHA256):
		return fmt.Errorf("invalid sha256")
	case man.Size <= 0 || man.Size > agentMaxArtifact:
		return fmt.Errorf("invalid artifact size %d", man.Size)
	}
	return nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// installAgentBinary returns true when the on-disk state changed.
func installAgentBinary(st agentBinaryState, spec binarySpec, man binaryManifest) (bool, error) {
	rec, haveRec := st.Plugins[man.Name]
	if haveRec && rec.Version == man.Version && rec.Generation == man.Generation &&
		strings.EqualFold(rec.SHA256, man.SHA256) {
		// Already installed: trust it only if the bytes on disk still hash
		// to the signed digest. A tampered executable is re-downloaded.
		path := recordPath(rec)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			if sum, _, herr := hashFile(path); herr == nil && strings.EqualFold(sum, rec.SHA256) {
				if ensureAgentDescriptor(man, absPath(path)) {
					return true, nil
				}
				return false, nil
			}
			logfAgent("installed file for %q failed its hash check; reinstalling", man.Name)
		}
	}

	tmp, sum, n, err := downloadAgentArtifact(spec)
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp)
	if n != man.Size || !strings.EqualFold(sum, man.SHA256) {
		return false, fmt.Errorf("artifact hash mismatch (got %s/%d bytes, want %s/%d bytes)", sum, n, man.SHA256, man.Size)
	}

	dir := filepath.Join(agentBinDir(), man.Name, agentInstallDirName(man.Version, man.Generation))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	exePath := filepath.Join(dir, man.Entrypoint)
	if err := installFileAtomic(tmp, exePath, 0o755); err != nil {
		return false, err
	}
	defer os.Remove(tmp) // installFileAtomic copies; temp can go

	// Descriptor is generated locally: command and address file paths never
	// come from the master. The command must be absolute: the allowlist check
	// for installed binaries only accepts absolute paths under bin/.
	if err := writeAgentDescriptor(man, absPath(exePath)); err != nil {
		return false, err
	}

	rec = agentBinaryRecord{
		Version: man.Version, Generation: man.Generation, SHA256: man.SHA256,
		Entrypoint: filepath.ToSlash(filepath.Join(agentBinaryDirName, man.Name, agentInstallDirName(man.Version, man.Generation), man.Entrypoint)),
		Descriptor: agentDescriptorName(man.Name), InstalledAt: time.Now().UTC().Format(time.RFC3339),
	}
	st.Plugins[man.Name] = rec
	// Previous installs are pruned by sweepAgentDirs after the reload stops
	// the old process (its executable cannot be deleted while it runs).
	logfAgent("installed hot plugin %q %s (generation %d, %d bytes)", man.Name, man.Version, man.Generation, man.Size)
	return true, nil
}

// agentInstallDirName names one install generation. Including the generation
// means an upgrade never overwrites the executable of the still-running old
// process (which Windows forbids).
func agentInstallDirName(version string, generation int64) string {
	return fmt.Sprintf("%s-g%d", version, generation)
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func agentDescriptorName(name string) string {
	return "master-hot-" + name + ".json"
}

func agentDescriptorPath(name string) string {
	dir := config.PluginsDir
	if dir == "" {
		dir = "plugins"
	}
	return filepath.Join(dir, agentDescriptorName(name))
}

func agentAddrPath(name, version string, generation int64) string {
	return absPath(filepath.Join(agentBinDir(), name, agentInstallDirName(version, generation), "addr"))
}

// ensureAgentDescriptor rewrites the descriptor if it drifted. Returns true
// when it wrote.
func ensureAgentDescriptor(man binaryManifest, exePath string) bool {
	want := agentDescriptorBytes(man, exePath)
	data, err := os.ReadFile(agentDescriptorPath(man.Name))
	if err == nil && bytes.Equal(data, want) {
		return false
	}
	if err := writeFileAtomic(agentDescriptorPath(man.Name), want); err != nil {
		logfAgent("writing descriptor for %q: %v", man.Name, err)
		return false
	}
	return true
}

func writeAgentDescriptor(man binaryManifest, exePath string) error {
	if err := os.MkdirAll(filepath.Dir(agentDescriptorPath(man.Name)), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(agentDescriptorPath(man.Name), agentDescriptorBytes(man, exePath))
}

func agentDescriptorBytes(man binaryManifest, exePath string) []byte {
	action := man.Action
	if action == "" {
		action = "block"
	}
	failMode := man.FailMode
	if failMode == "" {
		failMode = "closed"
	}
	maxScan := currentServerConfig().MaxScanBytes
	env := map[string]string{"CHAKRAVYUH_ACTION": action}
	if maxScan > 0 {
		env["CHAKRAVYUH_MAX_SCAN_BYTES"] = strconv.FormatInt(maxScan, 10)
	}
	addr := agentAddrPath(man.Name, man.Version, man.Generation)
	d := pluginDescriptor{
		Name: man.Name, Type: "external", Priority: 10,
		Command:  exePath,
		Args:     []string{"--listen", "127.0.0.1:0", "--addr-file", addr},
		AddrFile: addr,
		FailMode: failMode, TimeoutMs: man.TimeoutMS, MaxConcurrent: man.MaxConcurrent,
		Env: env,
	}
	data, _ := json.MarshalIndent(d, "", "  ")
	return append(data, '\n')
}

// sweepAgentDirs deletes install directories that are no longer current:
// whole plugins that were removed, and superseded generations of plugins
// that were upgraded. Run after the reload, when old processes are stopped.
func sweepAgentDirs(st agentBinaryState) {
	entries, err := os.ReadDir(agentBinDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !validPluginName(e.Name()) {
			continue
		}
		base := filepath.Join(agentBinDir(), e.Name())
		rec, ok := st.Plugins[e.Name()]
		if !ok {
			_ = os.RemoveAll(base)
			continue
		}
		keep := filepath.Base(filepath.Dir(recordPath(rec)))
		subs, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, sub := range subs {
			if sub.IsDir() && sub.Name() != keep {
				_ = os.RemoveAll(filepath.Join(base, sub.Name()))
			}
		}
	}
}

// removeAgentBinary deletes the executable tree, descriptor, address file and
// state record. Nothing about the plugin survives.
func removeAgentBinary(st agentBinaryState, name string) {
	_ = os.Remove(agentDescriptorPath(name))
	_ = os.RemoveAll(filepath.Join(agentBinDir(), name))
	delete(st.Plugins, name)
}

func downloadAgentArtifact(spec binarySpec) (string, string, int64, error) {
	if !config.Master.Enabled {
		return "", "", 0, fmt.Errorf("master is not enabled")
	}
	endpoint := strings.TrimSuffix(config.Master.URL, "/") + "/api/master/artifact/" +
		spec.Name + "/" + spec.Version + "/" + spec.OS + "/" + spec.Arch
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+config.Master.Token)
	req.Header.Set("X-Chakravyuh-Node", config.Master.NodeID)
	resp, err := agentArtifactHTTP.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return "", "", 0, fmt.Errorf("artifact download returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	tmp, err := os.CreateTemp("", "chakravyuh-artifact-*")
	if err != nil {
		return "", "", 0, err
	}
	tmpName := tmp.Name()
	fail := func(err error) (string, string, int64, error) {
		tmp.Close()
		os.Remove(tmpName)
		return "", "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, agentMaxArtifact+1))
	if err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if n > agentMaxArtifact {
		os.Remove(tmpName)
		return "", "", 0, fmt.Errorf("artifact exceeds %d bytes", agentMaxArtifact)
	}
	return tmpName, hex.EncodeToString(h.Sum(nil)), n, nil
}

func installFileAtomic(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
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
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil && runtime.GOOS != "windows" {
		return err
	}
	// On Windows os.Rename replaces an existing file only if the target is
	// not open; the plugin process is stopped by the reload before this runs.
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(dst)
		if err2 := os.Rename(tmpName, dst); err2 != nil {
			return err
		}
	}
	return nil
}

func logfAgent(format string, args ...interface{}) {
	log.Printf("master binaries: "+format, args...)
}
