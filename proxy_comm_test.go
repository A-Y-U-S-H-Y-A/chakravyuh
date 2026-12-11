package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// passthroughPlugin is a minimal Plugin used to prove the middleware chain
// does not break connection hijacking (WebSocket upgrades).
type passthroughPlugin struct{}

func (passthroughPlugin) Name() string { return "passthrough" }
func (passthroughPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

// TestReverseProxyWebSocketUpgrade proves an HTTP/1.1 Upgrade (WebSocket) is
// tunnelled end to end, including through the plugin chain: the client and the
// backend exchange bytes over the same hijacked connection.
func TestReverseProxyWebSocketUpgrade(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected upgrade", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		line, err := brw.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = brw.WriteString("echo:" + line)
		_ = brw.Flush()
	}))
	defer backend.Close()

	handler := wrapChain(newReverseProxy(mustParseURL(t, backend.URL)), []Plugin{passthroughPlugin{}})
	front := httptest.NewServer(handler)
	defer front.Close()

	addr := strings.TrimPrefix(front.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	_, _ = fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", addr)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := io.WriteString(conn, "hello\n"); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	echo, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if echo != "echo:hello\n" {
		t.Fatalf("tunnel echo = %q, want %q", echo, "echo:hello\n")
	}
}

// TestReverseProxySSEStreamsIncrementally proves an SSE event reaches the
// client before the backend finishes the response. If the proxy buffered the
// whole response, the request would block until the context deadline.
func TestReverseProxySSEStreamsIncrementally(t *testing.T) {
	allowSecond := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: first\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-allowSecond
		_, _ = io.WriteString(w, "data: second\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer backend.Close()

	front := httptest.NewServer(newReverseProxy(mustParseURL(t, backend.URL)))
	defer front.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q", ct)
	}

	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("first event: %v", err)
	}
	if !strings.Contains(first, "data: first") {
		t.Fatalf("first event = %q", first)
	}
	// The first event arrived while the backend is still blocked. Release it.
	close(allowSecond)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("second event: %v", err)
		}
		if strings.Contains(line, "data: second") {
			break
		}
	}
}

// TestReverseProxyChunkedStreamsIncrementally covers generic streaming without
// a Content-Length (chunked), which a plain HTTP RPC or file stream may use.
func TestReverseProxyChunkedStreamsIncrementally(t *testing.T) {
	allowSecond := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "part-one\n")
		if fl != nil {
			fl.Flush()
		}
		<-allowSecond
		_, _ = io.WriteString(w, "part-two\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer backend.Close()

	front := httptest.NewServer(newReverseProxy(mustParseURL(t, backend.URL)))
	defer front.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.ContentLength != -1 {
		t.Fatalf("expected unknown length, got %d", resp.ContentLength)
	}

	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("first chunk: %v", err)
	}
	if first != "part-one\n" {
		t.Fatalf("first chunk = %q", first)
	}
	close(allowSecond)
	second, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("second chunk: %v", err)
	}
	if second != "part-two\n" {
		t.Fatalf("second chunk = %q", second)
	}
}

// TestReverseProxyForwardsTrailers verifies HTTP trailers set after a chunked
// response body are passed to the client (used by gRPC-style and checksum RPCs).
func TestReverseProxyForwardsTrailers(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "payload")
		w.Header().Set("X-Checksum", "abc123")
	}))
	defer backend.Close()

	front := httptest.NewServer(newReverseProxy(mustParseURL(t, backend.URL)))
	defer front.Close()

	resp, err := http.Get(front.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "payload" {
		t.Fatalf("body = %q", body)
	}
	if got := resp.Trailer.Get("X-Checksum"); got != "abc123" {
		t.Fatalf("trailer X-Checksum = %q, want abc123", got)
	}
}

// TestReverseProxyHTTP2Client ensures the same handler serves HTTP/2 clients
// (negotiated over TLS) while talking HTTP/1.1 to the backend.
func TestReverseProxyHTTP2Client(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	front := httptest.NewUnstartedServer(newReverseProxy(mustParseURL(t, backend.URL)))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()

	resp, err := front.Client().Get(front.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
}

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	certOut, err := os.Create(certPath)
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	_ = certOut.Close()

	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyOut, err := os.Create(keyPath)
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	_ = keyOut.Close()
	return certPath, keyPath
}

// TestPublicServerNegotiatesHTTP2 exercises the real production listener path
// (AcceptTLS through ServeTLS) and proves HTTP/2 is enabled by default over TLS.
func TestPublicServerNegotiatesHTTP2(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := newPublicServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLSConfig = newServerTLSConfig()

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ServeTLS(ln, certFile, keyFile) }()
	defer func() {
		_ = srv.Close()
		<-serveErr
	}()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	resp, err := client.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
}

// TestReverseProxyPassesEncodingThrough proves the proxy is transparent about
// Content-Encoding and never injects Accept-Encoding on the client's behalf.
func TestReverseProxyPassesEncodingThrough(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("hello"))
		_ = gz.Close()
	}))
	defer backend.Close()

	front := httptest.NewServer(newReverseProxy(mustParseURL(t, backend.URL)))
	defer front.Close()

	// A client that sends no Accept-Encoding (DisableCompression stops the
	// client transport from adding one, and must not be confused with the
	// proxy transport's setting).
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := client.Get(front.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Got-Accept-Encoding"); got != "" {
		t.Fatalf("proxy injected Accept-Encoding %q", got)
	}
	if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	gzr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	body, err := io.ReadAll(gzr)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	if string(body) != "hello" {
		t.Fatalf("decoded body = %q", body)
	}
}
