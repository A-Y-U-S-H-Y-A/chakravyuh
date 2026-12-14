package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UI by default, CLI-only when asked.
//
// Modes:
//   Chakravyuh                       UI management mode (default, no config arg)
//   Chakravyuh config.json           proxy + attached UI (default)
//   Chakravyuh config.json --no-ui   CLI-only proxy
//   Chakravyuh config.json --ui      proxy + attached UI (explicit)
//   Chakravyuh master ...            central master server (fleet + plugin push)
//
// Extra flags: --ui-bind=127.0.0.1:7878, --config=path (UI-mode config file).
// The UI binds loopback by default; binding elsewhere is opt-in and warns.

const defaultUIBind = "127.0.0.1:7878"

// UISpec is the optional "ui" block in config.json.
type UISpec struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Bind    string `json:"bind,omitempty"`
	Token   string `json:"token,omitempty"` // optional; required when binding off-loopback
}

type cliOptions struct {
	configPath   string // positional proxy config
	uiConfigPath string // --config (UI management mode's editable file)
	ui           *bool  // nil = auto (config/default)
	uiBind       string
	help         bool

	master            bool
	masterBind        string
	masterToken       string
	masterDir         string
	masterUIToken     string
	masterAllowAny    bool
	masterArtifactDir string
	masterBuildCache  string
	masterGo          string
	masterBuildJobs   int
	masterSigningKey  string
}

var (
	uiOpts           cliOptions
	activeConfigPath string
	attachedBuiltin  []string
	attachedRuntime  *pluginRuntime
	processStart     = time.Now()
	uiRing           = newLogRing(500)
	pluginFileNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+\.json$`)
)

func boolPtr(b bool) *bool { return &b }

func parseCLIArgs(args []string) (cliOptions, error) {
	var o cliOptions
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		switch name {
		case "-h", "--help", "-help":
			o.help = true
		case "master", "--master":
			o.master = true
		case "--master-bind":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterBind = val
		case "--master-token":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterToken = val
		case "--master-dir":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterDir = val
		case "--master-ui-token":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterUIToken = val
		case "--master-allow-any-bind":
			o.masterAllowAny = true
		case "--master-artifacts":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterArtifactDir = val
		case "--master-build-cache":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterBuildCache = val
		case "--master-go":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterGo = val
		case "--master-build-jobs":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 16 {
				return o, fmt.Errorf("--master-build-jobs must be 1-16")
			}
			o.masterBuildJobs = n
		case "--master-signing-key":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("%s needs a value", name)
			}
			o.masterSigningKey = val
		case "--ui":
			if hasVal {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return o, fmt.Errorf("invalid value for --ui: %q", val)
				}
				o.ui = boolPtr(b)
			} else {
				o.ui = boolPtr(true)
			}
		case "--no-ui", "--cli":
			o.ui = boolPtr(false)
		case "--ui-bind":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("--ui-bind needs a value")
			}
			o.uiBind = val
		case "--config":
			val, i, hasVal = nextValue(args, i, hasVal, name)
			if !hasVal {
				return o, fmt.Errorf("--config needs a value")
			}
			if o.uiConfigPath != "" {
				return o, fmt.Errorf("--config specified twice")
			}
			o.uiConfigPath = val
		default:
			if strings.HasPrefix(a, "-") {
				return o, fmt.Errorf("unknown flag %q", a)
			}
			if o.master {
				return o, fmt.Errorf("unexpected argument %q after master", a)
			}
			if o.configPath != "" {
				return o, fmt.Errorf("unexpected argument %q", a)
			}
			o.configPath = a
		}
	}
	if o.configPath != "" && o.uiConfigPath != "" {
		return o, fmt.Errorf("config specified both positionally and via --config")
	}
	if o.master && (o.configPath != "" || o.uiConfigPath != "") {
		return o, fmt.Errorf("master mode does not take a config file")
	}
	return o, nil
}

func nextValue(args []string, i int, hasVal bool, _ string) (string, int, bool) {
	if hasVal {
		return args[i][strings.IndexByte(args[i], '=')+1:], i, true
	}
	if i+1 >= len(args) {
		return "", i, false
	}
	return args[i+1], i + 1, true
}

func printUsage() {
	fmt.Println("Chakravyuh — hardened reverse proxy with live plugins")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  Chakravyuh                              UI management mode (default)")
	fmt.Println("  Chakravyuh <config.json>                proxy + attached UI")
	fmt.Println("  Chakravyuh <config.json> --no-ui        CLI-only proxy")
	fmt.Println("  Chakravyuh master [flags]               central master server")
	fmt.Println()
	fmt.Println("Proxy flags:")
	fmt.Println("  --ui, --no-ui/--cli, --ui-bind=<addr>, --config=<path>, -h/--help")
	fmt.Println()
	fmt.Println("Master flags:")
	fmt.Println("  --master-bind=<addr>      listen address (default 127.0.0.1:9090)")
	fmt.Println("  --master-token=<secret>   agent token (also CHAKRAVYUH_MASTER_TOKEN)")
	fmt.Println("  --master-dir=<path>       plugin library dir (default master-plugins)")
	fmt.Println("  --master-ui-token=<tok>   extra token for the master UI")
	fmt.Println("  --master-allow-any-bind   allow a non-loopback bind without TLS")
	fmt.Println("  --master-go=<path>        Go binary used to build plugins (default: go on PATH)")
	fmt.Println("  --master-build-jobs=<n>   parallel plugin builds (1-16, default 1)")
	fmt.Println("  --master-artifacts=<dir>  built plugin store (default <master-dir>/artifacts)")
	fmt.Println("  --master-build-cache=<d>  build cache dir (default <master-dir>/build-cache)")
	fmt.Println("  --master-signing-key=<f>  Ed25519 signing key (default <master-dir>/plugin-signing.key)")
}

// resolveUI decides attached-UI enablement/bind in proxy mode:
// flag beats config beats default (enabled, loopback).
func resolveUI() (bool, string) {
	bind := defaultUIBind
	enabled := true
	if config.UI.Bind != "" {
		bind = config.UI.Bind
	}
	if config.UI.Enabled != nil {
		enabled = *config.UI.Enabled
	}
	if uiOpts.ui != nil {
		enabled = *uiOpts.ui
	}
	if uiOpts.uiBind != "" {
		bind = uiOpts.uiBind
	}
	return enabled, bind
}

// --- log ring buffer (for the UI log view) ---

type logRing struct {
	mu    sync.Mutex
	lines []string
	cap   int
}

func newLogRing(capacity int) *logRing { return &logRing{cap: capacity} }

func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		r.lines = append(r.lines, line)
		if len(r.lines) > r.cap {
			r.lines = r.lines[len(r.lines)-r.cap:]
		}
	}
	return len(p), nil
}

func (r *logRing) tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > len(r.lines) {
		n = len(r.lines)
	}
	out := make([]string, n)
	copy(out, r.lines[len(r.lines)-n:])
	return out
}

func installLogRing() {
	log.SetOutput(io.MultiWriter(os.Stderr, uiRing))
}

// --- UI state and handlers ---

type uiState struct {
	mode               string // "manage" | "attached"
	configPath         string
	pluginsDirOverride string // tests / manage-mode default resolution

	mu           sync.Mutex
	child        *exec.Cmd
	running      bool
	stopping     bool
	childStarted time.Time
	accumulated  time.Duration
	lastExit     string
}

func (s *uiState) pluginsDir() string {
	if s.pluginsDirOverride != "" {
		return s.pluginsDirOverride
	}
	if s.mode == "attached" {
		return config.PluginsDir
	}
	if data, err := os.ReadFile(s.configPath); err == nil {
		var mini struct {
			PluginsDir string `json:"plugins_dir"`
		}
		if json.Unmarshal(data, &mini) == nil && mini.PluginsDir != "" {
			return mini.PluginsDir
		}
	}
	return "plugins"
}

func (s *uiState) status() map[string]interface{} {
	s.mu.Lock()
	running := s.mode == "attached" || s.running
	pid := 0
	startedAt := ""
	if s.mode == "attached" {
		pid = os.Getpid()
		startedAt = processStart.Format(time.RFC3339)
	} else if s.running && s.child != nil && s.child.Process != nil {
		pid = s.child.Process.Pid
		if !s.childStarted.IsZero() {
			startedAt = s.childStarted.Format(time.RFC3339)
		}
	}
	lastExit := s.lastExit
	accumulated := s.accumulated
	childStarted := s.childStarted
	s.mu.Unlock()

	var proxyUptime time.Duration
	if s.mode == "attached" {
		proxyUptime = time.Since(processStart)
	} else if running && !childStarted.IsZero() {
		proxyUptime = time.Since(childStarted)
	}
	totalUptime := proxyUptime
	if s.mode != "attached" {
		totalUptime += accumulated
	}

	var hot []string
	if attachedRuntime != nil {
		hot = attachedRuntime.loadedNames()
	}
	st := map[string]interface{}{
		"mode":                   s.mode,
		"running":                running,
		"pid":                    pid,
		"started_at":             startedAt,
		"proxy_started_at":       startedAt,
		"uptime_sec":             int(proxyUptime.Seconds()),
		"proxy_uptime_sec":       int(proxyUptime.Seconds()),
		"proxy_total_uptime_sec": int(totalUptime.Seconds()),
		"config_path":            s.configPath,
		"plugins_dir":            s.pluginsDir(),
		"plugins_builtin":        attachedBuiltin,
		"plugins_hot":            hot,
		"last_exit":              lastExit,
	}
	if st["plugins_builtin"] == nil {
		st["plugins_builtin"] = []string{}
	}
	if st["plugins_hot"] == nil {
		st["plugins_hot"] = []string{}
	}
	for k, v := range agentStatusMap() {
		st[k] = v
	}
	return st
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// uiSecurityHeaders hardens every UI response.
func uiSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// csrfGuard blocks cross-site state changes. Browsers always send Origin on
// cross-origin POST/PUT/DELETE; same-origin requests either match or (older
// clients) omit it. An optional bearer token adds defence in depth for
// off-loopback binds.
func csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := urlParse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeErr(w, http.StatusForbidden, "cross-site request blocked")
					return
				}
			}
			if tok := uiToken(); tok != "" && !constantTimeEqual(r.Header.Get("X-Chakravyuh-Token"), tok) &&
				!constantTimeEqual(bearerToken(r), tok) {
				writeErr(w, http.StatusUnauthorized, "missing or invalid UI token")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func uiToken() string {
	if uiOpts.masterUIToken != "" {
		return uiOpts.masterUIToken
	}
	if config.UI.Token != "" {
		return config.UI.Token
	}
	// Management mode: the proxy config is not loaded here, but the operator
	// may still have set ui.token in the file being edited.
	if path := activeConfigPath; path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var mini struct {
				UI UISpec `json:"ui"`
			}
			if json.Unmarshal(data, &mini) == nil {
				return mini.UI.Token
			}
		}
	}
	return ""
}

func uiHandler(s *uiState) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, indexHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.status())
	})
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		n := 200
		if v, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil && v > 0 && v <= uiRing.cap {
			n = v
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"lines": uiRing.tail(n)})
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			data, err := os.ReadFile(s.configPath)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]interface{}{"path": s.configPath, "exists": false, "content": defaultConfigJSON})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{"path": s.configPath, "exists": true, "content": string(data)})
		case http.MethodPut:
			var body struct {
				Content string `json:"content"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
				writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
				return
			}
			if !json.Valid([]byte(body.Content)) {
				writeErr(w, http.StatusBadRequest, "config is not valid JSON")
				return
			}
			if err := writeFileAtomic(s.configPath, []byte(body.Content)); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
	mux.HandleFunc("/api/plugins/builtin", func(w http.ResponseWriter, r *http.Request) {
		names := registeredPluginNames()
		sort.Strings(names)
		writeJSON(w, http.StatusOK, map[string]interface{}{"plugins": names})
	})
	mux.HandleFunc("/api/plugins", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]interface{}{"plugins": listPluginFiles(s.pluginsDir())})
		case http.MethodPost:
			dir := s.pluginsDir()
			if dir == "" {
				writeErr(w, http.StatusBadRequest, "plugins_dir is not configured")
				return
			}
			var body struct {
				File    string `json:"file"`
				Content string `json:"content"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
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
			if err := os.MkdirAll(dir, 0o755); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := writeFileAtomic(filepath.Join(dir, body.File), []byte(body.Content)); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "file": body.File})
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
	mux.HandleFunc("/api/plugins/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		file := strings.TrimPrefix(r.URL.Path, "/api/plugins/")
		if !pluginFileNameRe.MatchString(file) {
			writeErr(w, http.StatusBadRequest, "file must be a plain *.json filename")
			return
		}
		dir := s.pluginsDir()
		if dir == "" {
			writeErr(w, http.StatusBadRequest, "plugins_dir is not configured")
			return
		}
		err := os.Remove(filepath.Join(dir, file))
		if os.IsNotExist(err) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	})
	mux.HandleFunc("/api/proxy/start", func(w http.ResponseWriter, r *http.Request) {
		s.startProxy(w, r)
	})
	mux.HandleFunc("/api/proxy/stop", func(w http.ResponseWriter, r *http.Request) {
		s.stopProxy(w, r)
	})
	mux.HandleFunc("/api/master/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !config.Master.Enabled {
			writeErr(w, http.StatusBadRequest, "master connection is not enabled in config")
			return
		}
		if err := syncMasterOnce(); err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
	})
	return uiSecurityHeaders(csrfGuard(mux))
}

func (s *uiState) startProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.mode == "attached" {
		writeErr(w, http.StatusConflict, "proxy is managed by this CLI process; stop it from the terminal")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		writeErr(w, http.StatusConflict, "proxy already running")
		return
	}
	if _, err := os.Stat(s.configPath); err != nil {
		writeErr(w, http.StatusBadRequest, "config file not found: "+s.configPath+" (save the config first)")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cmd := exec.Command(exe, s.configPath, "--no-ui")
	cmd.Stdout = uiRing
	cmd.Stderr = uiRing
	if err := cmd.Start(); err != nil {
		writeErr(w, http.StatusInternalServerError, "starting proxy: "+err.Error())
		return
	}
	s.child = cmd
	s.running = true
	s.childStarted = time.Now()
	s.lastExit = ""
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		s.running = false
		if !s.childStarted.IsZero() {
			s.accumulated += time.Since(s.childStarted)
		}
		switch {
		case s.stopping:
			s.stopping = false
			s.lastExit = "stopped"
		case err != nil:
			s.lastExit = err.Error()
		default:
			s.lastExit = "exited"
		}
		s.mu.Unlock()
	}()
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "started", "pid": cmd.Process.Pid})
}

func (s *uiState) stopProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.mode == "attached" {
		writeErr(w, http.StatusConflict, "proxy is managed by this CLI process; stop it from the terminal")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.child == nil || s.child.Process == nil {
		writeErr(w, http.StatusConflict, "proxy not running")
		return
	}
	s.stopping = true
	if err := s.child.Process.Kill(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopping"})
}

type pluginFileInfo struct {
	File    string `json:"file"`
	Content string `json:"content"`
	Error   string `json:"error,omitempty"`
}

func listPluginFiles(dir string) []pluginFileInfo {
	out := []pluginFileInfo{}
	if dir == "" {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info := pluginFileInfo{File: e.Name()}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			info.Error = err.Error()
		} else {
			info.Content = string(data)
			if verr := validateDescriptorJSON(info.Content); verr != nil {
				info.Error = verr.Error()
			}
		}
		out = append(out, info)
	}
	return out
}

func validateDescriptorJSON(content string) error {
	var d pluginDescriptor
	if err := json.Unmarshal([]byte(content), &d); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if d.Name == "" {
		return fmt.Errorf("descriptor needs a name")
	}
	switch d.Type {
	case "rules":
		if len(d.Rules) == 0 {
			return fmt.Errorf("rules descriptor needs at least one rule")
		}
		for _, spec := range d.Rules {
			if _, err := compileRule(spec); err != nil {
				return err
			}
		}
	case "external":
		if d.Command == "" && d.URL == "" && d.Port == 0 {
			return fmt.Errorf("external descriptor needs command, url, or port")
		}
		if err := validatePluginCommand(d.Command); err != nil {
			return err
		}
		if d.URL != "" {
			if err := validatePluginURL(d.URL); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("type must be rules or external")
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".chakravyuh-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

const defaultConfigJSON = `{
  "server": {
    "public_port": 3000,
    "private_port": 5000,
    "target_executable": "",
    "use_https": false
  },
  "headers": {},
  "plugins_dir": "plugins",
  "plugins": [],
  "ui": { "enabled": true, "bind": "127.0.0.1:7878" },
  "master": { "enabled": false, "plugin_pubkey": "" }
}
`

// serveUIBestEffort runs the UI in attached mode; failure to bind only
// disables the UI, never the proxy.
func serveUIBestEffort(bind string, s *uiState) {
	installLogRing()
	warnIfExposed(bind)
	server := &http.Server{
		Addr:              bind,
		Handler:           uiHandler(s),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		log.Printf("⚠️  UI disabled (bind %s failed): %v", bind, err)
	}
}

func warnIfExposed(bind string) {
	host, _, err := net.SplitHostPort(bind)
	if err != nil || host == "" || host == "0.0.0.0" || host == "::" {
		fmt.Printf("⚠️  WARNING: UI is bound to %s, which is reachable from the network. Set ui.token or firewall it.\n", bind)
		return
	}
	if !isLoopbackHost(host) {
		fmt.Printf("⚠️  WARNING: UI binding to %s (non-loopback). Anyone who can reach it can edit config and hot plugins. Keep it firewalled and set ui.token.\n", bind)
	}
}

// runUIManagement is the default mode when no config file is given.
func runUIManagement(opts cliOptions) {
	installLogRing()
	configPath := opts.uiConfigPath
	if configPath == "" {
		configPath = "chakravyuh.json"
	}
	activeConfigPath = configPath
	bind := opts.uiBind
	if bind == "" {
		bind = defaultUIBind
	}
	state := &uiState{mode: "manage", configPath: configPath}
	s := &http.Server{Addr: bind, Handler: uiHandler(state), ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("🛡️  Chakravyuh UI: http://%s  (config: %s)\n", bind, configPath)
	fmt.Println("   Edit the config, create hot plugins, then start the proxy. CLI-only: Chakravyuh <config.json> --no-ui")
	warnIfExposed(bind)
	log.Fatal(s.ListenAndServe())
}

// Same-origin helper kept local so ui.go has no extra imports in tests.
func urlParse(raw string) (parsedURL, error) {
	u := parsedURL{}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return u, fmt.Errorf("missing scheme")
	}
	u.Scheme = scheme
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	u.Host = rest
	return u, nil
}

type parsedURL struct {
	Scheme string
	Host   string
}

func bearerToken(r *http.Request) string {
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	return ""
}
