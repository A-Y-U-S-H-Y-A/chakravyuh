package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// --- Configuration Structure ---

type ServerConfig struct {
	PublicPort          int      `json:"public_port"`           // REQUIRED
	PrivatePort         int      `json:"private_port"`          // REQUIRED
	TargetExecutable    string   `json:"target_executable"`     // OPTIONAL (empty = Manual Mode)
	TargetArgs          []string `json:"target_args"`           // Optional
	UseHTTPS            bool     `json:"use_https"`             // Optional
	CertFile            string   `json:"cert_file"`             // Required if use_https is true
	KeyFile             string   `json:"key_file"`              // Required if use_https is true
	MaxRequestBytes     int64    `json:"max_request_bytes"`     // Optional (default: 10MB)
	HealthCheckRetries  int      `json:"health_check_retries"`  // Optional (default: 30)
	HealthCheckInterval int      `json:"health_check_interval"` // Optional seconds (default: 1)

	// Performance / availability tuning. Zero means "use the safe default".
	// These exist so a slow or streaming backend is never cut off by the
	// proxy itself.
	BackendHeaderTimeoutSec int   `json:"backend_header_timeout_sec"` // default 60, 0 = no limit
	MaxHeaderBytes          int   `json:"max_header_bytes"`           // default 1 MiB
	MaxScanBytes            int64 `json:"max_scan_bytes"`             // 0 = scan whole body (default)

	// Plugin command hardening: external plugin executables must be on this
	// list. Add explicit paths/names only if you trust the plugin directory.
	AllowArbitraryPluginCommands bool     `json:"allow_arbitrary_plugin_commands"` // default false
	AllowedPluginCommands        []string `json:"allowed_plugin_commands"`         // extra allowed names
	AllowRemotePluginURLs        bool     `json:"allow_remote_plugin_urls"`        // default false (loopback only)
}

type Config struct {
	Server     ServerConfig      `json:"server"`
	Headers    map[string]string `json:"headers"`
	Plugins    []PluginConfig    `json:"plugins"`     // compiled-in plugins, run order
	PluginsDir string            `json:"plugins_dir"` // hot-loadable plugin descriptors
	UI         UISpec            `json:"ui"`          // attached-UI settings
	Master     MasterConfig      `json:"master"`      // optional central master connection
}

// MasterConfig connects a proxy ("agent") to the central master server.
// The master can add, delete, enable/disable and reload plugins on every
// connected agent without restarting either side.
type MasterConfig struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"`               // e.g. https://master.example.com:9090
	Token           string `json:"token"`             // shared secret (>= 16 chars)
	NodeID          string `json:"node_id"`           // stable id; auto-derived when empty
	NodeName        string `json:"node_name"`         // friendly name shown in the UI
	PollIntervalSec int    `json:"poll_interval_sec"` // default 10
	// PluginPubkey pins the Ed25519 key that signs hot plugin manifests and
	// executables. Without it the agent refuses master-supplied binaries.
	PluginPubkey string `json:"plugin_pubkey"`
}

var config Config

// Set via -ldflags "-X main.version=... -X main.buildDate=..." (see CI).
var (
	version   string
	buildDate string
)

// Security: whitelist of executables allowed for supervisor mode.
var allowedExecutables = map[string]bool{
	"node": true, "python": true, "python3": true, "py": true,
	"dotnet": true, "java": true, "ruby": true, "php": true,
}

// Security: whitelist of executables allowed to be started as external
// plugins. Rules plugins need no runtime at all.
var allowedPluginExecutables = map[string]bool{
	"node": true, "python": true, "python3": true, "py": true,
	"dotnet": true, "java": true, "ruby": true, "php": true,
	"perl": true, "deno": true, "bun": true,
}

func main() {
	opts, perr := parseCLIArgs(os.Args[1:])
	if perr != nil {
		fmt.Printf("❌ Error: %v\n", perr)
		printUsage()
		os.Exit(2)
	}
	if opts.help {
		printUsage()
		return
	}
	uiOpts = opts

	if opts.master {
		runMaster(opts)
		return
	}

	if opts.configPath == "" {
		runUIManagement(opts)
		return
	}

	runProxy(opts)
}

// runProxy loads the config, starts the supervised child (if any), then
// serves the hardened proxy until a signal or a fatal listen error.
func runProxy(opts cliOptions) {
	configPath := opts.configPath
	activeConfigPath = configPath

	if err := validateConfigPath(configPath); err != nil {
		fmt.Printf("❌ Security Error: %v\n", err)
		os.Exit(1)
	}

	loadConfig(configPath)
	validateConfig()

	if config.Server.TargetExecutable != "" {
		fmt.Println("⚙️  Mode: SUPERVISOR (launching child process)")

		if err := validateExecutable(config.Server.TargetExecutable); err != nil {
			fmt.Printf("❌ Security Error: %v\n", err)
			os.Exit(1)
		}
		startChildProcess()

		fmt.Printf("⏳ Waiting for target to initialize on port %d...\n", config.Server.PrivatePort)
		if !waitForService() {
			fmt.Println("❌ Target service failed to start")
			os.Exit(1)
		}
		fmt.Println("✅ Target service is ready")
	} else {
		fmt.Println("⚙️  Mode: MANUAL (connecting to existing server)")
		fmt.Printf("⚠️  Ensure your web server is ALREADY running on port %d\n", config.Server.PrivatePort)
	}

	installLogRing()

	srv, errCh := startProxy()

	// Master agent: syncs plugin descriptors from the central master. Started
	// after the runtime exists and fully asynchronous, so an unreachable
	// master never delays the proxy from serving traffic.
	if config.Master.Enabled {
		startMasterAgent()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		fmt.Printf("\n🛑 %s received — shutting down gracefully...\n", s)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			// Long-lived SSE responses may still be open after the grace
			// period; force-close rather than hang the process.
			log.Printf("proxy shutdown: %v", err)
			_ = srv.Close()
		}
		stopChildProcess()
		if hotRuntime != nil {
			hotRuntime.stopAll()
		}
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("❌ Proxy server error: %v", err)
		}
		stopChildProcess()
	}
}

// --- Security functions ---

func validateConfigPath(path string) error {
	if strings.Contains(path, "..") {
		return fmt.Errorf("path traversal detected in config path")
	}
	if !strings.HasSuffix(strings.ToLower(path), ".json") {
		return fmt.Errorf("configuration file must be a .json file")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot access config file: %v", err)
	}
	if info.IsDir() {
		return fmt.Errorf("config path is a directory, not a file")
	}
	return nil
}

func validateExecutable(executable string) error {
	baseName := strings.TrimSuffix(filepath.Base(executable), ".exe")
	if !allowedExecutables[strings.ToLower(baseName)] {
		return fmt.Errorf("executable '%s' is not in the allowed list. Allowed: node, python, python3, dotnet, java, ruby, php", baseName)
	}
	return nil
}

func validateHeaders(headers map[string]string) error {
	for key, value := range headers {
		if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("invalid header detected: CRLF characters not allowed")
		}
		if key == "" {
			return fmt.Errorf("empty header name not allowed")
		}
	}
	return nil
}

func waitForService() bool {
	retries := config.Server.HealthCheckRetries
	if retries == 0 {
		retries = 30
	}
	interval := config.Server.HealthCheckInterval
	if interval == 0 {
		interval = 1
	}
	targetURL := fmt.Sprintf("http://127.0.0.1:%d", config.Server.PrivatePort)
	client := &http.Client{Timeout: 2 * time.Second}
	for i := 0; i < retries; i++ {
		resp, err := client.Get(targetURL)
		if err == nil {
			resp.Body.Close()
			return true
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
	return false
}

// --- Config loading / validation ---

func loadConfig(filename string) {
	file, err := os.Open(filename)
	if err != nil {
		log.Fatalf("❌ Error opening config file: %v", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&config); err != nil {
		log.Fatalf("❌ Error parsing JSON config: %v", err)
	}
	fmt.Printf("✅ Configuration loaded from %s\n", filename)
}

func validateConfig() {
	if config.Server.PublicPort == 0 || config.Server.PrivatePort == 0 {
		log.Fatal("❌ Configuration Error: 'public_port' and 'private_port' are required.")
	}
	if config.Server.PublicPort < 1 || config.Server.PublicPort > 65535 {
		log.Fatal("❌ Configuration Error: 'public_port' must be between 1 and 65535")
	}
	if config.Server.PrivatePort < 1 || config.Server.PrivatePort > 65535 {
		log.Fatal("❌ Configuration Error: 'private_port' must be between 1 and 65535")
	}
	if config.Server.PublicPort == config.Server.PrivatePort {
		log.Fatal("❌ Configuration Error: 'public_port' and 'private_port' must differ")
	}
	if config.Server.UseHTTPS {
		if config.Server.CertFile == "" || config.Server.KeyFile == "" {
			log.Fatal("❌ Configuration Error: HTTPS is true, but 'cert_file' or 'key_file' is missing.")
		}
		for _, f := range []string{config.Server.CertFile, config.Server.KeyFile} {
			if _, err := os.Stat(f); err != nil {
				log.Fatalf("❌ Configuration Error: TLS file %q is not readable: %v", f, err)
			}
		}
	}
	if err := validateHeaders(config.Headers); err != nil {
		log.Fatalf("❌ Configuration Error: %v", err)
	}
	if err := validatePlugins(); err != nil {
		log.Fatalf("❌ Configuration Error: %v", err)
	}
	if err := validateMasterConfig(&config.Master); err != nil {
		log.Fatalf("❌ Configuration Error: %v", err)
	}

	if config.Server.MaxRequestBytes == 0 {
		config.Server.MaxRequestBytes = 10 * 1024 * 1024
	}
	if config.Server.MaxRequestBytes < 0 {
		log.Fatal("❌ Configuration Error: 'max_request_bytes' cannot be negative")
	}
	if config.Server.MaxHeaderBytes == 0 {
		config.Server.MaxHeaderBytes = 1 << 20
	}
	if config.Server.BackendHeaderTimeoutSec == 0 {
		config.Server.BackendHeaderTimeoutSec = 60
	}
}

// validateMasterConfig checks the agent-side master settings.
func validateMasterConfig(m *MasterConfig) error {
	if !m.Enabled {
		return nil
	}
	if m.URL == "" {
		return fmt.Errorf("master.enabled is true but master.url is empty")
	}
	u, err := url.Parse(m.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("master.url must be an absolute http(s) URL")
	}
	if len(m.Token) < 16 {
		return fmt.Errorf("master.token must be at least 16 characters")
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("master.url must use https when the master is not on loopback")
	}
	if m.PollIntervalSec <= 0 {
		m.PollIntervalSec = 10
	}
	if m.PollIntervalSec < 2 {
		m.PollIntervalSec = 2
	}
	if m.NodeID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "node"
		}
		m.NodeID = fmt.Sprintf("%s-%d", sanitizeID(host), config.Server.PublicPort)
	} else {
		// Keep the id URL-safe: the master builds API paths from it.
		m.NodeID = sanitizeID(m.NodeID)
		if m.NodeID == "" {
			return fmt.Errorf("master.node_id contains no usable characters")
		}
	}
	if m.NodeName == "" {
		m.NodeName = m.NodeID
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// --- Child process supervision ---

var (
	childCmd  *exec.Cmd
	childDone chan struct{}
)

func startChildProcess() {
	fmt.Printf("🚀 Launching target: %s\n", config.Server.TargetExecutable)

	cmd := exec.Command(config.Server.TargetExecutable, config.Server.TargetArgs...)
	// Clean environment: do not leak the parent's secrets to the app.
	cmd.Env = []string{
		fmt.Sprintf("PORT=%d", config.Server.PrivatePort),
		fmt.Sprintf("ASPNETCORE_URLS=http://localhost:%d", config.Server.PrivatePort),
		"PATH=" + os.Getenv("PATH"),
	}
	if v := os.Getenv("SystemRoot"); v != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+v)
	}
	if v := os.Getenv("TEMP"); v != "" {
		cmd.Env = append(cmd.Env, "TEMP="+v)
	}
	if v := os.Getenv("TMP"); v != "" {
		cmd.Env = append(cmd.Env, "TMP="+v)
	}

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		log.Fatalf("❌ Failed to start target executable: %v", err)
	}
	childCmd = cmd
	childDone = make(chan struct{})
	go func() {
		defer close(childDone)
		if err := cmd.Wait(); err != nil && !strings.Contains(err.Error(), "signal: killed") {
			fmt.Printf("⚠️  Child process exited: %v\n", err)
		}
	}()
}

// stopChildProcess asks the child to stop, then kills it after a grace
// period. Safe to call when no child was started.
func stopChildProcess() {
	if childCmd == nil || childCmd.Process == nil {
		return
	}
	fmt.Println("⏳ Stopping child process...")
	_ = childCmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-childDone:
		fmt.Println("✅ Child process terminated gracefully")
	case <-time.After(5 * time.Second):
		fmt.Println("⚠️  Graceful shutdown timeout, forcing kill...")
		_ = childCmd.Process.Kill()
	}
}

// --- Proxy ---

// newBackendTransport builds the transport used to reach the local backend.
// The backend always lives on loopback, so environment proxy settings are
// deliberately ignored (Proxy: nil) — HTTP(S)_PROXY must never reroute or
// observe backend traffic.
//
// There is no total response timeout: large downloads and long-lived streams
// must not be cut off by the proxy. ResponseHeaderTimeout only bounds the wait
// for the backend's first response byte and can be disabled with
// backend_header_timeout_sec: 0 for long-poll endpoints.
func newBackendTransport() *http.Transport {
	t := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// The proxy itself completes the client's Expect: 100-continue
		// handshake, so do not wait a second time before streaming the body
		// upstream (0 sends the body immediately).
		ExpectContinueTimeout: 0,
		// Pass Content-Encoding through untouched. Without this, the transport
		// would add Accept-Encoding: gzip when the client sent none and
		// transparently decompress the response — which can delay SSE/streamed
		// bytes and changes Content-Length/Content-Encoding semantics.
		DisableCompression: true,
		// The backend is HTTP/1.1 on loopback. WebSocket and generic protocol
		// upgrades require HTTP/1.1 end-to-end, so h2 is not attempted here.
		ForceAttemptHTTP2: false,
	}
	if config.Server.BackendHeaderTimeoutSec > 0 {
		t.ResponseHeaderTimeout = time.Duration(config.Server.BackendHeaderTimeoutSec) * time.Second
	}
	return t
}

// newReverseProxy builds the reverse proxy that forwards to targetURL.
//
// Response handling is delegated to net/http/httputil, which already covers
// the protocol surface a backend may use:
//   - SSE (text/event-stream) and any response without a Content-Length are
//     flushed after every write, so events arrive immediately;
//   - chunked and long-lived streaming responses are never buffered to
//     completion and have no proxy write deadline;
//   - HTTP/1.1 protocol upgrades (WebSocket, generic "Upgrade:") are tunnelled
//     by hijacking the client connection, so messages flow both ways;
//   - request/response RPC (JSON-RPC, XML-RPC, plain POST) is passed through;
//   - response trailers (after chunked bodies) are forwarded.
//
// The proxy never imposes an overall request/response timeout.
func newReverseProxy(targetURL *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			// Forwarding headers describe the client, not the backend.
			// Drop anything the client supplied so it cannot spoof its own
			// origin, then set values the proxy actually observed.
			req.Header.Del("X-Forwarded-For")
			req.Header.Del("X-Forwarded-Host")
			req.Header.Del("X-Forwarded-Proto")
			clientHost := req.Host
			req.Header.Set("X-Forwarded-Host", clientHost)
			// X-Forwarded-For is added by httputil.ReverseProxy from the
			// observed RemoteAddr; the client-supplied value was just
			// stripped above so it cannot spoof its origin.
			if req.TLS != nil {
				req.Header.Set("X-Forwarded-Proto", "https")
			} else {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
			req.URL.Scheme = targetURL.Scheme
			req.URL.Host = targetURL.Host
			req.Host = targetURL.Host
		},
		Transport: newBackendTransport(),
		// SSE and unknown-length responses flush immediately regardless of
		// this value; it only bounds buffering for known-length responses.
		FlushInterval: 100 * time.Millisecond,
		ModifyResponse: func(r *http.Response) error {
			for key, value := range config.Headers {
				r.Header.Set(key, value)
			}
			r.Header.Del("Server")
			r.Header.Del("X-Powered-By")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// A client that hung up (or a cancelled request) is not a proxy
			// failure, and there is nobody left to answer.
			if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
				return
			}
			log.Printf("proxy: backend error for %s %s from %s: %v", r.Method, r.URL.Path, r.RemoteAddr, err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}

// newPublicServer builds the listener configuration. There is deliberately no
// ReadTimeout/WriteTimeout: a slow upload or a long download is the
// client's/backend's business, not a reason for the proxy to cut the
// connection. Slowloris is covered by ReadHeaderTimeout plus
// max_request_bytes. IdleTimeout only applies between requests, so long-lived
// SSE responses and hijacked WebSocket connections are unaffected.
func newPublicServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    config.Server.MaxHeaderBytes,
		ErrorLog:          log.New(os.Stderr, "http: ", log.LstdFlags),
	}
}

// newServerTLSConfig returns the public TLS policy. All listed suites are
// AEAD/ECDHE and are valid for HTTP/2, which net/http enables automatically on
// ServeTLS/ListenAndServeTLS unless TLSNextProto is overridden.
func newServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		PreferServerCipherSuites: true,
	}
}

func startProxy() (*http.Server, chan error) {
	targetURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(config.Server.PrivatePort))

	if config.Server.TargetExecutable == "" {
		checkConnection(targetURL)
	}

	proxy := newReverseProxy(targetURL)

	limitedProxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A body-scanning plugin may have hit max_request_bytes while
		// spooling. Reject cleanly instead of forwarding a truncated body.
		if bodyTooLarge(r) {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		if config.Server.MaxRequestBytes > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, config.Server.MaxRequestBytes)
		}
		proxy.ServeHTTP(w, r)
	})

	guardedProxy, loadedPlugins, perr := applyPlugins(limitedProxy)
	if perr != nil {
		log.Fatalf("❌ Plugin Error: %v", perr)
	}
	if len(loadedPlugins) > 0 {
		fmt.Printf("🔌 Plugins loaded: %s\n", strings.Join(loadedPlugins, ", "))
	}

	hotRT := newPluginRuntime(guardedProxy, config.PluginsDir)
	hotRuntime = hotRT
	attachedBuiltin = loadedPlugins
	attachedRuntime = hotRT
	if config.PluginsDir != "" {
		fmt.Printf("🔌 Hot plugins dir: %s (loaded: [%s])\n", config.PluginsDir, strings.Join(hotRT.loadedNames(), ", "))
		go hotRT.watch()
	}

	if uiEnabled, uiBind := resolveUI(); uiEnabled {
		fmt.Printf("🖥️  UI: http://%s\n", uiBind)
		go serveUIBestEffort(uiBind, &uiState{mode: "attached", configPath: activeConfigPath})
	}

	addr := ":" + strconv.Itoa(config.Server.PublicPort)
	fmt.Printf("🛡️  Secure proxy active: http://localhost%s -> port %d\n", addr, config.Server.PrivatePort)
	fmt.Printf("📊 Max request size: %d MB\n", config.Server.MaxRequestBytes/(1024*1024))

	srv := newPublicServer(hotRT)
	srv.Addr = addr

	errCh := make(chan error, 1)
	go func() {
		var err error
		if config.Server.UseHTTPS {
			srv.TLSConfig = newServerTLSConfig()
			fmt.Println("🔒 TLS: 1.2+ with AEAD cipher suites (HTTP/2 enabled)")
			err = srv.ListenAndServeTLS(config.Server.CertFile, config.Server.KeyFile)
		} else {
			err = srv.ListenAndServe()
		}
		errCh <- err
	}()
	return srv, errCh
}

func checkConnection(target *url.URL) {
	fmt.Println("🔍 Checking connection to target server...")
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(target.String())
	if err != nil {
		fmt.Printf("⚠️  Warning: could not connect to %s. Is your server running?\n", target.String())
		return
	}
	resp.Body.Close()
	fmt.Println("✅ Connection successful.")
}
