package plugins

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postRequestFor(target, body string) *http.Request {
	r := requestFor(target)
	r.Method = http.MethodPost
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	return r
}

func wrapStatus(t *testing.T, p Plugin, r *http.Request) int {
	t.Helper()
	var gotBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	p.Wrap(next).ServeHTTP(rec, r)
	if rec.Code == http.StatusOK && r.Body != nil {
		_ = gotBody // body-restore is asserted explicitly where it matters
	}
	return rec.Code
}

func TestDrupalInstallerPlugin(t *testing.T) {
	for _, p := range []string{
		"/core/install.php",
		"/CORE/INSTALL.PHP",
		"/core/%69nstall.php",
		"/x/../core/install.php",
		"/core/%2569nstall.php", // double-encoded
		"/%5ccore%5cinstall.php",
		"/core/install.php/x",      // PATH_INFO (verified vs real Apache/Drupal)
		"/core/install.php.",       // trailing dot
		"/core/install.php;.css",   // path parameter
		"/core/install.php/.css",   // PATH_INFO with extension-looking suffix
		"/core/install.php::$DATA", // NTFS ADS spelling
		"/sub/core/install.php/x",  // subdirectory mount + PATH_INFO
	} {
		if rule, hit := matchDrupalInstaller(requestPaths(requestFor(p))); !hit {
			t.Errorf("%q: want block, got pass (rule=%q)", p, rule)
		}
	}
	for _, p := range []string{"/", "/core/update.php", "/node/1", "/installers.php", "/core/install.php.bak"} {
		if rule, hit := matchDrupalInstaller(requestPaths(requestFor(p))); hit {
			t.Errorf("%q: want pass, got block (%q)", p, rule)
		}
	}
	// Follow-up CVE registers under its own name, same behaviour.
	factory, ok := Lookup("cve-2026-136716")
	if !ok || factory == nil {
		t.Fatal("cve-2026-136716 not registered")
	}
	p, err := factory(nil)
	if err != nil || p.Name() != "cve-2026-136716" {
		t.Fatalf("alias factory: plugin=%v err=%v", p, err)
	}
	if code := wrapStatus(t, p, requestFor("/core/install.php")); code != http.StatusForbidden {
		t.Errorf("installer wrap: got %d, want 403", code)
	}
}

func TestIIS2BleedPlugin(t *testing.T) {
	cases := []struct {
		name, path, rangeHdr, rule string
	}{
		{"shortname", "/WEB~1.CON", "", "short-name"},
		{"shortname-sub", "/foo/bar~2.txt", "", "short-name"},
		{"shortname-trailing-dot", "/WEB~1.CON.", "", "short-name"},
		{"shortname-ads", "/WEB~1.CON::$DATA", "", "short-name"},
		{"shortname-backslash", `/foo\WEB~1.CON`, "", "short-name"},
		{"shortname-pathparam", "/WEB~1.CON;x", "", "short-name"},
		{"multipart", "/file.mp4", "bytes=0-99,200-299", "multipart-range"},
		{"multipart-open-ended", "/file.mp4", "bytes=999999-,0-99", "multipart-range"},
		{"inverted", "/file.mp4", "bytes=500-100", "inverted-range"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := requestFor(tc.path)
			if tc.rangeHdr != "" {
				r.Header.Set("Range", tc.rangeHdr)
			}
			rule, hit := matchIIS2Bleed(r)
			if !hit || rule != tc.rule {
				t.Errorf("got (%q,%v), want (%q,true)", rule, hit, tc.rule)
			}
		})
	}
	for _, tc := range []struct{ path, rangeHdr string }{
		{"/", ""},
		{"/file.mp4", "bytes=0-99"},
		{"/file.mp4", "bytes=1024-"},
		{"/file.mp4", "bytes=-500"},
		{"/~alice/", ""},
		{"/report~2024.pdf", ""},
		{"/file~name.txt", ""},
	} {
		r := requestFor(tc.path)
		if tc.rangeHdr != "" {
			r.Header.Set("Range", tc.rangeHdr)
		}
		if rule, hit := matchIIS2Bleed(r); hit {
			t.Errorf("path=%q range=%q: want pass, got block (%q)", tc.path, tc.rangeHdr, rule)
		}
	}
}

func TestJava4ShellPlugin(t *testing.T) {
	a64 := strings.Repeat("A", 64) + "="
	block := []func(r *http.Request){
		func(r *http.Request) { r.Header.Set("Authorization", "Basic "+a64) },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 128)+"=") },
		func(r *http.Request) { r.Header.Set("Cookie", "session="+strings.Repeat("A", 70)+"==") },
		func(r *http.Request) { r.URL.RawQuery = "token=" + a64 },
		func(r *http.Request) { r.URL.RawQuery = "token=" + strings.Repeat("A", 64) + "%3D" },
		// Any header an app might base64-decode, not just Authorization.
		func(r *http.Request) { r.Header.Set("X-Api-Key", a64) },
		func(r *http.Request) { r.Header.Set("X-Auth-Token", "Basic "+a64) },
		func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic "+a64) },
		// Whitespace-split trigger (MIME-style decoders ignore whitespace).
		func(r *http.Request) {
			r.Header.Set("Authorization", "Basic "+strings.Repeat("A", 32)+" "+strings.Repeat("A", 32)+"=")
		},
	}
	for i, mutate := range block {
		r := requestFor("/")
		mutate(r)
		if !matchJava4Shell(r) {
			t.Errorf("case %d: want block, got pass", i)
		}
	}
	allow := []func(r *http.Request){
		func(r *http.Request) { r.Header.Set("Authorization", "Basic dXNlcjpwYXNz") }, // user:pass
		func(r *http.Request) { r.Header.Set("Cookie", "session=abc123def456") },
		func(r *http.Request) { r.URL.RawQuery = "token=" + strings.Repeat("A", 63) + "=" }, // just below trigger
		func(r *http.Request) { r.URL.RawQuery = "name=AAA" },
	}
	for i, mutate := range allow {
		r := requestFor("/")
		mutate(r)
		if matchJava4Shell(r) {
			t.Errorf("case %d: want pass, got block", i)
		}
	}

	// Gzipped body carrying the trigger (app/filter gunzips before decoding).
	var gzbuf bytes.Buffer
	gzw := gzip.NewWriter(&gzbuf)
	_, _ = gzw.Write([]byte("prefix" + a64 + "suffix"))
	_ = gzw.Close()
	r := postRequestFor("/upload", gzbuf.String())
	r.Header.Set("Content-Encoding", "gzip")
	if !matchJava4Shell(r) {
		t.Error("gzip body trigger: want block, got pass")
	}
	// Body must be restored byte-intact after the decoded scan.
	restored, _ := io.ReadAll(r.Body)
	if string(restored) != gzbuf.String() {
		t.Error("gzip body not restored intact after scan")
	}
}

func TestWPRocketPlugin(t *testing.T) {
	exploit := `action=rocket_beacon&rocket_beacon_nonce=abc&url=https://victim.example&results={"preconnect_external_domain":["evil.example/js.php?rel=stylesheet","evil.example/css.css.php?rel=stylesheet"]}`
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", exploit)); !hit {
		t.Errorf("exploit: want block, got pass (rule=%q)", rule)
	}
	// The actual public PoC shape (joshuavanderpoll): no .php in the
	// beacon; the callback host hides in front of //fonts.googleapis.com.
	publicPoC := `action=rocket_beacon&rocket_beacon_nonce=abc&url=https://victim.example/&is_mobile=false&status=success&results={"preload_fonts":["https://callback.example//fonts.googleapis.com/css2/x.woff2"]}`
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", publicPoC)); !hit {
		t.Errorf("public PoC beacon: want block, got pass (rule=%q)", rule)
	}
	// Same PoC delivered via PATH_INFO on admin-ajax.php.
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php/x", publicPoC)); !hit {
		t.Errorf("public PoC PATH_INFO: want block, got pass (rule=%q)", rule)
	}
	// Traversal-shaped reported URL.
	traversal := `action=rocket_beacon&url=https://victim.example/&results={"preload_fonts":["https://fonts.googleapis.com/../css2/x.woff2"]}`
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", traversal)); !hit {
		t.Errorf("traversal beacon: want block, got pass (rule=%q)", rule)
	}
	legitFont := `action=rocket_beacon&url=https://victim.example/&results={"preload_fonts":["https://fonts.googleapis.com/css2?family=Inter"]}`
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", legitFont)); hit {
		t.Errorf("legit google-fonts beacon: want pass, got block (%q)", rule)
	}
	legit := `action=rocket_beacon&url=https://victim.example/page&results={"preconnect_external_domain":["fonts.googleapis.com"],"background_images":["https://victim.example/wp-content/uploads/bg.jpg"]}`
	if rule, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", legit)); hit {
		t.Errorf("legit beacon: want pass, got block (%q)", rule)
	}
	if _, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", `action=heartbeat&data[]=x.php?rel=stylesheet`)); hit {
		t.Error("non-rocket ajax: want pass, got block")
	}
	if _, hit := matchWPRocket(requestFor("/index.php")); hit {
		t.Error("non-ajax path: want pass, got block")
	}

	// Wrap: exploit -> 403, legit -> 200 with body intact for the backend.
	p, err := newWPRocketPlugin(nil)
	if err != nil {
		t.Fatal(err)
	}
	if code := wrapStatus(t, p, postRequestFor("/wp-admin/admin-ajax.php", exploit)); code != http.StatusForbidden {
		t.Errorf("wrap exploit: got %d, want 403", code)
	}
	var seen string
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		seen = string(b)
	})
	rec := httptest.NewRecorder()
	p.Wrap(next).ServeHTTP(rec, postRequestFor("/wp-admin/admin-ajax.php", legit))
	if rec.Code != 200 || seen != legit {
		t.Errorf("wrap legit: code=%d body-restored=%q (want original)", rec.Code, seen)
	}
}

// Bodies of any size are streamed through the scan (no unscanned tail):
// exploit markers after 1 MiB, and markers straddling a chunk boundary,
// must still hit; large legitimate bodies must arrive intact.
func TestLargeBodyScanning(t *testing.T) {
	big := (1 << 20) + 12345
	a64 := strings.Repeat("A", 64) + "="

	// WP Rocket: .php URL at the very end of a >1MiB beacon body.
	wpBody := "action=rocket_beacon&results=" + strings.Repeat("x", big) +
		`{"preconnect_external_domain":["evil.example/js.php?rel=stylesheet"]}`
	if _, hit := matchWPRocket(postRequestFor("/wp-admin/admin-ajax.php", wpBody)); !hit {
		t.Error("wp >1MiB exploit tail: want block, got pass")
	}

	// Roller: ex:serializable straddling the 32KiB chunk boundary.
	rollerBody := strings.Repeat("y", bodyScanChunk-8) + "ex:serializable"
	rp, _ := newRollerPlugin(nil)
	if _, hit := rp.(*rollerPlugin).match(postRequestFor("/roller-services/xmlrpc", rollerBody)); !hit {
		t.Error("roller chunk-boundary marker: want block, got pass")
	}

	// Java4Shell: trigger in the body (upload/SAML style), after 1 MiB.
	jr := postRequestFor("/upload", strings.Repeat("z", big)+a64)
	if !matchJava4Shell(jr) {
		t.Error("java body trigger after 1MiB: want block, got pass")
	}
	jr2 := postRequestFor("/upload", strings.Repeat("z", big)+"QUJDREVGRw==")
	if matchJava4Shell(jr2) {
		t.Error("java legit large body: want pass, got block")
	}

	// Large legitimate WP body passes through the wrap byte-intact.
	legitBig := "action=rocket_beacon&results=" + strings.Repeat("x", big) +
		`{"preconnect_external_domain":["fonts.googleapis.com"]}`
	wp, _ := newWPRocketPlugin(nil)
	var seen string
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		seen = string(b)
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	wp.Wrap(next).ServeHTTP(rec, postRequestFor("/wp-admin/admin-ajax.php", legitBig))
	if rec.Code != 200 || seen != legitBig {
		t.Errorf("large legit body intact: code=%d seenLen=%d wantLen=%d", rec.Code, len(seen), len(legitBig))
	}
}

func TestRollerPlugin(t *testing.T) {
	p, err := newRollerPlugin(nil)
	if err != nil {
		t.Fatal(err)
	}
	rp := p.(*rollerPlugin)

	exploit := `<?xml version="1.0"?><methodCall><methodName>metaWeblog.newPost</methodName><params><param><value><ex:serializable xmlns:ex="ws.apache.org/xmlrpc/namespaces/extensions">rO0ABXNyAB</ex:serializable></value></param></params></methodCall>`
	if rule, hit := rp.match(postRequestFor("/roller-services/xmlrpc", exploit)); !hit || rule != "xmlrpc-extension" {
		t.Errorf("exploit: got (%q,%v), want (xmlrpc-extension,true)", rule, hit)
	}
	legit := `<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>`
	if _, hit := rp.match(postRequestFor("/roller-services/xmlrpc", legit)); hit {
		t.Error("legit xmlrpc: want pass, got block")
	}
	// Verified evasions (real Tomcat/XML-RPC lab): alternate prefix,
	// character-reference-encoded namespace URI and base64 marker.
	evasive := `<?xml version="1.0"?><methodCall xmlns:x="http://ws.apache.org/xmlrpc/namespaces/extensi&#111;ns"><methodName>roller.probe</methodName><params><param><value><x:serializable>rO0A&#66;XNyAB</x:serializable></value></param></params></methodCall>`
	if rule, hit := rp.match(postRequestFor("/roller-services/xmlrpc", evasive)); !hit {
		t.Errorf("prefix+charref evasion: want block, got pass (rule=%q)", rule)
	}
	// ;jsessionid path parameter still maps to the servlet in Tomcat.
	if rule, hit := rp.match(postRequestFor("/roller-services/xmlrpc;jsessionid=x", exploit)); !hit {
		t.Errorf("jsessionid path variant: want block, got pass (rule=%q)", rule)
	}
	if _, hit := rp.match(postRequestFor("/other/xmlrpc", exploit)); hit {
		t.Error("non-Roller endpoint: want pass, got block")
	}
	// Endpoint-wide mode mirrors Apache's remove-the-mapping workaround.
	strict, _ := newRollerPlugin([]byte(`{"block_xmlrpc_endpoint":true}`))
	if code := wrapStatus(t, strict, postRequestFor("/roller/roller-services/xmlrpc", legit)); code != http.StatusForbidden {
		t.Errorf("strict endpoint mode: got %d, want 403", code)
	}
	if code := wrapStatus(t, p, postRequestFor("/roller-services/xmlrpc", exploit)); code != http.StatusForbidden {
		t.Errorf("wrap exploit: got %d, want 403", code)
	}
}
