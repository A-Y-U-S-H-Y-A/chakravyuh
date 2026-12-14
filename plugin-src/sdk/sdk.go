// Package sdk implements the wire protocol for Chakravyuh's standalone Go
// plugins.
//
// A plugin binary is started by the proxy with --listen 127.0.0.1:<port>.
// For every request the proxy POSTs a JSON description to /check; the plugin
// runs its detector and answers {"action":"allow"|"block","reason":"..."}.
// The binary is a normal Go program: the proxy needs no Go runtime, no shared
// libraries and no Python/Node, only the executable itself.
package sdk

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"chakravyuh/detect"
)

// Check is the detector a plugin exposes. scan streams the request body in
// overlapping windows; maxScan comes from the proxy's max_scan_bytes setting
// (0 = scan the whole body).
type Check func(r *http.Request, maxScan int64, scan detect.Scanner) (rule string, hit bool)

type request struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	RequestURI string              `json:"request_uri"`
	RawQuery   string              `json:"raw_query"`
	Headers    map[string][]string `json:"headers"`
	RemoteAddr string              `json:"remote_addr"`
	BodyFile   string              `json:"body_file,omitempty"`
	BodySize   int64               `json:"body_size,omitempty"`
}

type response struct {
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// Main starts the plugin server and blocks until SIGINT/SIGTERM.
func Main(name string, check Check) {
	listen := flag.String("listen", "127.0.0.1:18099", "loopback address to serve on")
	addrFile := flag.String("addr-file", "", "write the bound address here (for --listen 127.0.0.1:0)")
	flag.Parse()

	action := strings.ToLower(strings.TrimSpace(os.Getenv("CHAKRAVYUH_ACTION")))
	if action == "" {
		action = "block"
	}
	if action != "block" && action != "log" {
		log.Fatalf("%s: invalid CHAKRAVYUH_ACTION %q (want block or log)", name, action)
	}
	maxScan := int64(0)
	if v := strings.TrimSpace(os.Getenv("CHAKRAVYUH_MAX_SCAN_BYTES")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			maxScan = n
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := decodeRequest(r)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		rule, hit := safeCheck(name, check, req, maxScan)
		if !hit {
			writeJSON(w, response{Action: "allow"})
			return
		}
		if action == "log" {
			log.Printf("%s plugin: action=log request from %s %s %q (rule=%s)",
				name, req.RemoteAddr, req.Method, detect.Truncate(req.URL.EscapedPath(), 300), rule)
			writeJSON(w, response{Action: "allow", Reason: rule})
			return
		}
		log.Printf("%s plugin: action=block request from %s %s %q (rule=%s)",
			name, req.RemoteAddr, req.Method, detect.Truncate(req.URL.EscapedPath(), 300), rule)
		writeJSON(w, response{Action: "block", Reason: rule})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("%s: listen %s: %v", name, *listen, err)
	}
	if *addrFile != "" {
		addr := ln.Addr().String()
		if err := writeAddrFile(*addrFile, addr); err != nil {
			log.Fatalf("%s: writing addr file: %v", name, err)
		}
		defer os.Remove(*addrFile)
	}
	log.Printf("%s plugin: listening on %s (action=%s max_scan=%d)", name, ln.Addr(), action, maxScan)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("%s: serve: %v", name, err)
	}
}

func safeCheck(name string, check Check, req *http.Request, maxScan int64) (rule string, hit bool) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("%s plugin: panic in detector: %v", name, rec)
			rule, hit = "", false
		}
	}()
	return check(req, maxScan, scanBodyFile)
}

func decodeRequest(r *http.Request) (*http.Request, error) {
	var in request
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	if in.Method == "" || in.Path == "" {
		return nil, fmt.Errorf("method and path are required")
	}
	uri := in.RequestURI
	if uri == "" {
		uri = in.Path
		if in.RawQuery != "" {
			uri += "?" + in.RawQuery
		}
	}
	req := &http.Request{
		Method:     in.Method,
		RequestURI: uri,
		RemoteAddr: in.RemoteAddr,
		Header:     make(http.Header, len(in.Headers)),
		URL:        &url.URL{Path: in.Path, RawQuery: in.RawQuery},
	}
	for k, vals := range in.Headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if in.BodyFile != "" {
		f, err := os.Open(in.BodyFile)
		if err != nil {
			return nil, fmt.Errorf("open body_file: %w", err)
		}
		req.Body = f
		req.ContentLength = in.BodySize
	} else {
		req.Body = http.NoBody
	}
	return req, nil
}

// scanBodyFile streams r.Body through visit in overlapping windows. The proxy
// already spooled the body to a temp file and will replay it; the plugin may
// consume its own handle freely.
func scanBodyFile(r *http.Request, maxScan int64, visit func(window string) bool) error {
	if r.Body == nil {
		return nil
	}
	var prev []byte
	buf := make([]byte, detect.BodyScanChunk)
	var read int64
	stopped := false
	for !stopped {
		n, err := r.Body.Read(buf)
		if n > 0 {
			window := make([]byte, 0, len(prev)+n)
			window = append(window, prev...)
			window = append(window, buf[:n]...)
			if maxScan <= 0 || read < maxScan {
				if visit(string(window)) {
					stopped = true
				}
			}
			read += int64(n)
			keep := detect.BodyScanOverlap
			if keep > len(window) {
				keep = len(window)
			}
			prev = append(prev[:0], window[len(window)-keep:]...)
		}
		if err == io.EOF || err != nil {
			break
		}
	}
	if s, ok := r.Body.(io.Seeker); ok {
		_, _ = s.Seek(0, io.SeekStart)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// writeAddrFile publishes the bound address atomically so the proxy never
// reads a half-written file.
func writeAddrFile(path, addr string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".addr-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(addr + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
