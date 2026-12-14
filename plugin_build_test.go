package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// signedManifestFor builds a signed manifest with the manager's key so tests
// can offer crafted generations/hashes to the agent logic.
func signedManifestFor(t *testing.T, mgr *masterBinaryManager, mutate func(*binaryManifest)) binarySpec {
	t.Helper()
	entry, ok := mgr.catalogEntry("cve-2026-142748")
	if !ok {
		t.Fatal("catalog entry missing")
	}
	man := binaryManifest{
		Schema: binarySchema, Name: entry.Name, Version: entry.Version, Generation: 1,
		OS: runtime.GOOS, Arch: runtime.GOARCH,
		SHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		Size:   10, Entrypoint: entry.Entrypoint + exeSuffix(runtime.GOOS),
		FailMode: "closed", Action: "block", TimeoutMS: 1000, MaxConcurrent: 32,
	}
	if mutate != nil {
		mutate(&man)
	}
	signed, err := signManifest(mgr.priv, man)
	if err != nil {
		t.Fatal(err)
	}
	return binarySpec{Name: entry.Name, Version: entry.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Manifest: signed}
}

func exeSuffix(goos string) string {
	if goos == "windows" {
		return ".exe"
	}
	return ""
}

func agentBuildStatus(t *testing.T, name string) string {
	t.Helper()
	agentState.mu.Lock()
	defer agentState.mu.Unlock()
	if agentState.builds == nil {
		return ""
	}
	return agentState.builds[name]
}

// TestMasterBinaryPipelineBuildSignInstallTamperRemove exercises the whole
// path: master cross-compiles and signs, agent verifies/downloads/installs,
// tampered downloads and forged/rolled-back manifests are rejected, and
// removal deletes every trace.
func TestMasterBinaryPipelineBuildSignInstallTamperRemove(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available; master cannot build plugins")
	}
	if !validPlatform(runtime.GOOS, runtime.GOARCH) {
		t.Skipf("unsupported test platform %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	dir := t.TempDir()
	mgr, err := newMasterBinaryManager(dir, cliOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const name = "cve-2026-142748"
	// Keep the test to one plugin so it builds a single artifact.
	for other := range mgr.catalog {
		if other != name {
			if err := mgr.setEnabled(other, false); err != nil {
				t.Fatal(err)
			}
		}
	}

	// --- build on demand, with the building/ETA contract ---
	entry, ok := mgr.catalogEntry(name)
	if !ok {
		t.Fatal("catalog entry missing")
	}
	st := mgr.requestBuild(name, entry.Version, runtime.GOOS, runtime.GOARCH)
	if st.Status != "building" {
		t.Fatalf("first requestBuild = %q (%s), want building", st.Status, st.Error)
	}
	if st.ETASec <= 0 || st.RetryAfterSec <= 0 {
		t.Fatalf("building status missing ETA/retry: %+v", st)
	}
	deadline := time.Now().Add(4 * time.Minute)
	for {
		st = mgr.requestBuild(name, entry.Version, runtime.GOOS, runtime.GOARCH)
		if st.Status == "ready" {
			break
		}
		if st.Status == "failed" {
			t.Fatalf("build failed: %s", st.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("build did not finish in time (last: %+v)", st)
		}
		time.Sleep(time.Second)
	}
	art, ok := mgr.artifact(name, entry.Version, runtime.GOOS, runtime.GOARCH, "test-node")
	if !ok {
		t.Fatal("built artifact not served by manager")
	}
	if _, _, err := verifySignedManifest(mgr.pub, art.Signed); err != nil {
		t.Fatalf("built manifest does not verify: %v", err)
	}
	goodBytes, err := os.ReadFile(art.Path)
	if err != nil {
		t.Fatal(err)
	}
	if sum, _, err := hashFile(art.Path); err != nil || sum != art.Man.SHA256 {
		t.Fatalf("artifact hash mismatch after build: %v", err)
	}

	// --- agent + master over HTTP ---
	ms := newMasterState(filepath.Join(dir, "lib"))
	if err := ms.load(); err != nil {
		t.Fatal(err)
	}
	ms.binaries = mgr

	savedConfig := config
	savedToken, savedUI := masterToken, masterUIOnly
	defer func() {
		config = savedConfig
		masterToken, masterUIOnly = savedToken, savedUI
	}()
	masterToken = "test-token-123456"
	masterUIOnly = ""

	srv := httptest.NewServer(ms.handler())
	defer srv.Close()
	config.Master.Enabled = true
	config.Master.URL = srv.URL
	config.Master.Token = masterToken
	config.Master.NodeID = "test-node"
	config.Master.PluginPubkey = mgr.pubKeyB64
	config.PluginsDir = filepath.Join(dir, "agent-plugins")
	if err := os.MkdirAll(config.PluginsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Tampered download: corrupt the stored artifact. The agent must
	//    refuse it (hash mismatch) and install nothing.
	if err := os.WriteFile(art.Path, []byte("tampered-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	specs, _ := mgr.sync("test-node", runtime.GOOS, runtime.GOARCH)
	if len(specs) != 1 {
		t.Fatalf("sync returned %d specs, want 1", len(specs))
	}
	if err := applyMasterBinaries(specs, nil); err != nil {
		t.Fatal(err)
	}
	if got := agentBuildStatus(t, name); got != "install-failed" {
		t.Fatalf("tampered download status = %q, want install-failed", got)
	}
	if _, err := os.Stat(recordPathForTest(name)); err == nil {
		t.Fatal("tampered artifact was installed")
	}

	// Restore the genuine bytes.
	if err := os.WriteFile(art.Path, goodBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := applyMasterBinaries(specs, nil); err != nil {
		t.Fatal(err)
	}
	if got := agentBuildStatus(t, name); got != "installed" {
		t.Fatalf("install status = %q, want installed", got)
	}
	exePath := recordPathForTest(name)
	if sum, _, err := hashFile(exePath); err != nil || sum != art.Man.SHA256 {
		t.Fatalf("installed exe hash mismatch: %v", err)
	}
	descPath := agentDescriptorPath(name)
	descData, err := os.ReadFile(descPath)
	if err != nil {
		t.Fatal(err)
	}
	var desc pluginDescriptor
	if err := json.Unmarshal(descData, &desc); err != nil {
		t.Fatal(err)
	}
	if desc.Type != "external" || !filepath.IsAbs(desc.Command) || desc.AddrFile == "" {
		t.Fatalf("generated descriptor is wrong: %+v", desc)
	}
	if err := validatePluginCommand(desc.Command); err != nil {
		t.Fatalf("generated descriptor command rejected by allowlist: %v", err)
	}

	// 2. Forged signature (attacker key): rejected, install retained.
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	forgedMan := art.Man
	forged, err := signManifest(attackerPriv, forgedMan)
	if err != nil {
		t.Fatal(err)
	}
	forgedSpec := binarySpec{Name: name, Version: entry.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Manifest: forged}
	if err := applyMasterBinaries([]binarySpec{forgedSpec}, nil); err != nil {
		t.Fatal(err)
	}
	if got := agentBuildStatus(t, name); got != "rejected" {
		t.Fatalf("forged manifest status = %q, want rejected", got)
	}
	if sum, _, err := hashFile(exePath); err != nil || sum != art.Man.SHA256 {
		t.Fatalf("install changed after forged manifest: %v", err)
	}

	// 3. Rollback: correctly signed but older generation.
	rollback := signedManifestFor(t, mgr, func(m *binaryManifest) {
		m.Generation = art.Man.Generation - 1
		m.SHA256 = art.Man.SHA256
		m.Size = art.Man.Size
	})
	if err := applyMasterBinaries([]binarySpec{rollback}, nil); err != nil {
		t.Fatal(err)
	}
	if got := agentBuildStatus(t, name); got != "rollback-blocked" {
		t.Fatalf("rollback status = %q, want rollback-blocked", got)
	}

	// 4. Tampered installed file: next sync must restore the genuine bytes.
	if err := os.WriteFile(exePath, []byte("evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := applyMasterBinaries(specs, nil); err != nil {
		t.Fatal(err)
	}
	if sum, _, err := hashFile(exePath); err != nil || sum != art.Man.SHA256 {
		t.Fatalf("tampered install was not restored: %v", err)
	}

	// 5. Removal at the master deletes everything on the agent.
	if err := mgr.removePlugin(name); err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.artifact(name, entry.Version, runtime.GOOS, runtime.GOARCH, "test-node"); ok {
		t.Fatal("removed plugin still served by master")
	}
	if _, err := os.Stat(art.Path); !os.IsNotExist(err) {
		t.Fatalf("removed plugin artifact still on master disk (err=%v)", err)
	}
	if err := applyMasterBinaries(nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(descPath); !os.IsNotExist(err) {
		t.Fatalf("descriptor survived removal on agent (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(agentBinDir(), name)); !os.IsNotExist(err) {
		t.Fatalf("executable tree survived removal on agent (err=%v)", err)
	}
	st2 := loadAgentBinaryState()
	if _, ok := st2.Plugins[name]; ok {
		t.Fatal("state record survived removal on agent")
	}
}

func recordPathForTest(name string) string {
	st := loadAgentBinaryState()
	rec, ok := st.Plugins[name]
	if !ok {
		// Fall back to the canonical location for the not-installed check.
		return filepath.Join(agentBinDir(), name, "does-not-matter")
	}
	return recordPath(rec)
}

func TestVerifySignedManifestTamper(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	man := binaryManifest{Schema: binarySchema, Name: "x", Version: "1.0.0", Generation: 3, SHA256: "abc"}
	signed, err := signManifest(priv, man)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifySignedManifest(pub, signed); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	// Flip a byte inside the signed manifest payload.
	tampered := append([]byte{}, signed...)
	i := 40
	for tampered[i] != 'x' {
		i++
	}
	tampered[i] = 'y'
	if _, _, err := verifySignedManifest(pub, tampered); err == nil {
		t.Fatal("tampered manifest verified")
	}
	// Wrong key.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := verifySignedManifest(otherPriv.Public().(ed25519.PublicKey), signed); err == nil {
		t.Fatal("manifest verified under wrong key")
	}
}

func TestPinnedPluginKeyParsing(t *testing.T) {
	saved := config
	defer func() { config = saved }()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	config.Master.PluginPubkey = ""
	if _, err := pinnedPluginKey(); err == nil {
		t.Fatal("empty pubkey accepted")
	}
	config.Master.PluginPubkey = base64.StdEncoding.EncodeToString(pub)
	if got, err := pinnedPluginKey(); err != nil || len(got) != ed25519.PublicKeySize {
		t.Fatalf("valid pubkey rejected: %v", err)
	}
	config.Master.PluginPubkey = "not-a-key"
	if _, err := pinnedPluginKey(); err == nil {
		t.Fatal("garbage pubkey accepted")
	}
}
