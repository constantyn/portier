package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/constantyn/portier/internal/features/audit"
	"github.com/constantyn/portier/internal/features/policy"
	"github.com/constantyn/portier/internal/shared/config"
	"github.com/constantyn/portier/internal/shared/identity"
)

const lightPath = "/d/hub/clip/v2/resource/light/a"

// seen records what the fake hub received.
type seen struct {
	mu       sync.Mutex
	n        int
	path     string
	rawQuery string
	host     string
	hdr      http.Header
	bodyLen  int
}

func (s *seen) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.n++
		s.path, s.rawQuery, s.host = r.URL.EscapedPath(), r.URL.RawQuery, r.Host
		s.hdr, s.bodyLen = r.Header.Clone(), len(b)
		s.mu.Unlock()
		w.Write([]byte(`{"hallo":"wereld"}`))
	})
}

func (s *seen) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *seen) snapshot() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return seen{n: s.n, path: s.path, rawQuery: s.rawQuery, host: s.host, hdr: s.hdr, bodyLen: s.bodyLen}
}

// newTestProxy starts a TLS hub and a proxy in front of it. opts adjust the
// device config before the proxy is built.
func newTestProxy(t *testing.T, pin string, hub http.Handler, opts ...func(*config.Device)) (*Proxy, *httptest.Server, *audit.Log) {
	t.Helper()
	srv := httptest.NewTLSServer(hub)
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	pn, _ := strconv.Atoi(port)
	if pin == "" {
		sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		pin = base64.StdEncoding.EncodeToString(sum[:])
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k"), []byte("s3cret\n"), 0o600)
	al, err := audit.Open(filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	dev := &config.Device{
		Enabled: true, Address: host, Port: pn,
		TLS:        config.TLS{PinSHA256: pin},
		Credential: config.Credential{Header: "hue-application-key", SecretRef: "k"},
		Rules:      []config.Rule{{Methods: []string{"GET", "PUT"}, Paths: []string{"/clip/v2/resource/light/*"}}},
		Limits:     config.Limits{MaxBodyBytes: 1024},
	}
	for _, o := range opts {
		o(dev)
	}
	cfg := &config.Config{SecretsDir: dir, AllowedTags: []string{"tag:fly"}, Devices: map[string]*config.Device{"hub": dev}}
	p, err := New(cfg, identity.Dev{}, al, policy.Authorizer{})
	if err != nil {
		t.Fatal(err)
	}
	return p, srv, al
}

func do(p *Proxy, method, target, caller string, hdr map[string]string) *httptest.ResponseRecorder {
	return doBody(p, method, target, caller, hdr, nil)
}

func doBody(p *Proxy, method, target, caller string, hdr map[string]string, body []byte) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	if caller != "" {
		r.Header.Set("X-Dev-Caller", caller)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

func TestProxyEndToEnd(t *testing.T) {
	var hub seen
	p, _, _ := newTestProxy(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "x=1")
		hub.handler().ServeHTTP(w, r)
	}))

	cases := []struct {
		name, method, target, caller string
		want                         int
	}{
		{"allowed", "GET", lightPath, "tag:fly", 200},
		{"no caller", "GET", lightPath, "", 403},
		{"user is not an app", "GET", lightPath, "user:me", 403},
		{"other tag not allowed", "GET", lightPath, "tag:other", 403},
		{"method not allowed", "DELETE", lightPath, "tag:fly", 403},
		{"path not allowed", "GET", "/d/hub/clip/v2/resource/room", "tag:fly", 403},
		{"unknown device", "GET", "/d/nope/x", "tag:fly", 404},
		{"v1 api denied", "GET", "/d/hub/api/config", "tag:fly", 403},
		{"list endpoint denied", "GET", "/d/hub/clip/v2/resource/light", "tag:fly", 403},
		{"sub-resource denied", "GET", lightPath + "/b", "tag:fly", 403},

		// Methods: only what a rule lists is allowed.
		{"PATCH denied", "PATCH", lightPath, "tag:fly", 403},
		{"POST denied", "POST", lightPath, "tag:fly", 403},
		{"HEAD denied", "HEAD", lightPath, "tag:fly", 403},
		{"OPTIONS denied", "OPTIONS", lightPath, "tag:fly", 403},
		{"lowercase method denied", "get", lightPath, "tag:fly", 403},

		// Path traversal and normalisation: reject, don't repair.
		{"dotdot", "GET", "/d/hub/clip/v2/resource/light/../../../api/config", "tag:fly", 400},
		{"dot segment", "GET", "/d/hub/clip/./v2/resource/light/a", "tag:fly", 400},
		{"trailing dot segment", "GET", "/d/hub/clip/v2/resource/light/a/.", "tag:fly", 400},
		{"double slash", "GET", "/d/hub//clip/v2/resource/light/a", "tag:fly", 400},
		{"trailing slash", "GET", lightPath + "/", "tag:fly", 400},

		// Encodings, any case.
		{"encoded slash", "GET", "/d/hub/clip/v2/resource/light/a%2Fb", "tag:fly", 400},
		{"encoded slash lowercase", "GET", "/d/hub/clip/v2/resource/light/a%2fb", "tag:fly", 400},
		{"encoded backslash", "GET", "/d/hub/clip/v2/resource/light/a%5Cb", "tag:fly", 400},
		{"encoded backslash lowercase", "GET", "/d/hub/clip/v2/resource/light/a%5cb", "tag:fly", 400},
		{"literal backslash", "GET", `/d/hub/clip/v2/resource/light/a\b`, "tag:fly", 400},
		{"encoded nul", "GET", "/d/hub/clip/v2/resource/light/a%00", "tag:fly", 400},
		{"encoded dotdot", "GET", "/d/hub/clip/v2/resource/light/%2e%2e/x", "tag:fly", 400},
		{"encoded dotdot uppercase", "GET", "/d/hub/clip/v2/resource/light/%2E%2E/x", "tag:fly", 400},
		{"encoded dotdot mixed", "GET", "/d/hub/clip/v2/resource/light/%2e./x", "tag:fly", 400},
		{"encoded dot segment", "GET", "/d/hub/clip/v2/resource/light/%2e/a", "tag:fly", 400},

		// Double encoding: any %25 is rejected.
		{"double-encoded slash", "GET", "/d/hub/clip/v2/resource/light/a%252Fb", "tag:fly", 400},
		{"double-encoded backslash", "GET", "/d/hub/clip/v2/resource/light/a%255Cb", "tag:fly", 400},
		{"double-encoded dotdot", "GET", "/d/hub/clip/v2/resource/light/%252e%252e/x", "tag:fly", 400},
		{"encoded percent", "GET", "/d/hub/clip/v2/resource/light/100%25", "tag:fly", 400},

		// Invalid UTF-8.
		{"invalid utf8", "GET", "/d/hub/clip/v2/resource/light/%ff", "tag:fly", 400},
		{"overlong slash", "GET", "/d/hub/clip/v2/resource/light/%c0%af", "tag:fly", 400},

		// Shape of the gateway path itself.
		{"empty device", "GET", "/d//x", "tag:fly", 400},
		{"device only, trailing slash", "GET", "/d/hub/", "tag:fly", 400},
		{"device only", "GET", "/d/hub", "tag:fly", 400},
		{"no device", "GET", "/d/", "tag:fly", 400},
		{"prefix only", "GET", "/d", "tag:fly", 400},
		{"wrong prefix case", "GET", "/D/hub/clip/v2/resource/light/a", "tag:fly", 400},
		{"not a device path", "GET", "/x", "tag:fly", 400},
		{"root", "GET", "/", "tag:fly", 400},
		{"healthz is not a prefix", "GET", "/healthz/x", "tag:fly", 400},

		// Odd but well-formed input is a single segment and forwarded as-is.
		{"semicolon parameter", "GET", "/d/hub/clip/v2/resource/light/a;x=1", "tag:fly", 200},
		{"unicode segment", "GET", "/d/hub/clip/v2/resource/light/%C3%A9", "tag:fly", 200},
		{"long segment", "GET", "/d/hub/clip/v2/resource/light/" + strings.Repeat("a", 8192), "tag:fly", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := hub.count()
			got := do(p, c.method, c.target, c.caller, nil).Code
			if got != c.want {
				t.Errorf("status = %d, want %d", got, c.want)
			}
			if c.want != 200 && hub.count() != before {
				t.Error("rejected request must not reach the hub")
			}
		})
	}

	// Client-supplied credentials never reach the device; the stored key does.
	w := do(p, "GET", lightPath, "tag:fly",
		map[string]string{"hue-application-key": "attacker", "Authorization": "Bearer x", "Cookie": "c=1"})
	got := hub.snapshot()
	if w.Code != 200 || got.hdr.Get("hue-application-key") != "s3cret" || got.hdr.Get("Authorization") != "" || got.hdr.Get("Cookie") != "" {
		t.Errorf("code=%d hdr=%v", w.Code, got.hdr)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Error("Set-Cookie must be stripped")
	}
}

func TestHealthz(t *testing.T) {
	p, _, _ := newTestProxy(t, "", http.NotFoundHandler())
	w := do(p, "GET", "/healthz", "", nil)
	if w.Code != 200 || w.Body.String() != "ok\n" {
		t.Errorf("code=%d body=%q", w.Code, w.Body.String())
	}
}

func TestForwardedRequest(t *testing.T) {
	var hub seen
	p, srv, _ := newTestProxy(t, "", hub.handler())

	// Query string is dropped; path is forwarded exactly; Host is the device.
	w := do(p, "GET", lightPath+"?x=1&y=2", "tag:fly", nil)
	got := hub.snapshot()
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	if got.rawQuery != "" {
		t.Errorf("query reached hub: %q", got.rawQuery)
	}
	if got.path != "/clip/v2/resource/light/a" {
		t.Errorf("hub path = %q", got.path)
	}
	if got.host != srv.Listener.Addr().String() {
		t.Errorf("hub host = %q, want %q", got.host, srv.Listener.Addr().String())
	}

	// Semicolon and unicode segments arrive intact.
	do(p, "GET", "/d/hub/clip/v2/resource/light/a;x=1", "tag:fly", nil)
	if got := hub.snapshot().path; got != "/clip/v2/resource/light/a;x=1" {
		t.Errorf("hub path = %q", got)
	}
	do(p, "GET", "/d/hub/clip/v2/resource/light/%C3%A9", "tag:fly", nil)
	if got := hub.snapshot().path; got != "/clip/v2/resource/light/%C3%A9" {
		t.Errorf("hub path = %q", got)
	}
}

func TestHeaderStripping(t *testing.T) {
	var hub seen
	p, _, _ := newTestProxy(t, "", hub.handler(), func(d *config.Device) {
		d.Credential = config.Credential{Header: "Authorization", Scheme: "Bearer", SecretRef: "k"}
	})
	w := do(p, "PUT", lightPath, "tag:fly", map[string]string{
		"Authorization":          "Bearer evil",
		"Cookie":                 "c=1",
		"X-Http-Method-Override": "DELETE",
		"X-Method-Override":      "DELETE",
		"Forwarded":              "for=1.2.3.4",
		"X-Forwarded-For":        "1.2.3.4",
		"X-Forwarded-Host":       "evil.example",
		"X-Forwarded-Proto":      "http",
		"Connection":             "X-Hop",
		"X-Hop":                  "1",
	})
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	h := hub.snapshot().hdr
	if got := h.Get("Authorization"); got != "Bearer s3cret" {
		t.Errorf("Authorization = %q, want the stored credential with scheme", got)
	}
	for _, name := range []string{"Cookie", "X-Http-Method-Override", "X-Method-Override", "Forwarded",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Dev-Caller", "X-Hop"} {
		if v := h.Get(name); v != "" {
			t.Errorf("%s reached the hub: %q", name, v)
		}
	}
}

func TestDefaultDeny(t *testing.T) {
	var hub seen
	p, _, _ := newTestProxy(t, "", hub.handler(), func(d *config.Device) { d.Rules = nil })
	for _, m := range []string{"GET", "PUT", "PATCH", "POST", "DELETE"} {
		if got := do(p, m, lightPath, "tag:fly", nil).Code; got != 403 {
			t.Errorf("%s with no rules = %d, want 403", m, got)
		}
	}
	if hub.count() != 0 {
		t.Error("nothing may reach the hub without a rule")
	}
}

func TestDisabledDevice(t *testing.T) {
	var hub seen
	p, _, _ := newTestProxy(t, "", hub.handler(), func(d *config.Device) { d.Enabled = false })
	if got := do(p, "GET", lightPath, "tag:fly", nil).Code; got != 404 {
		t.Errorf("status = %d, want 404", got)
	}
	if hub.count() != 0 {
		t.Error("disabled device must not be contacted")
	}
}

func TestBodyLimit(t *testing.T) {
	var hub seen
	p, _, _ := newTestProxy(t, "", hub.handler()) // limit 1024 bytes

	if got := doBody(p, "PUT", lightPath, "tag:fly", nil, bytes.Repeat([]byte("a"), 512)).Code; got != 200 {
		t.Errorf("body under limit: status = %d, want 200", got)
	}
	big := bytes.Repeat([]byte("a"), 4096)
	if got := doBody(p, "PUT", lightPath, "tag:fly", nil, big).Code; got != 413 {
		t.Errorf("body over limit: status = %d, want 413", got)
	}
	if hub.snapshot().bodyLen > 1024 {
		t.Errorf("hub received %d body bytes, limit is 1024", hub.snapshot().bodyLen)
	}
	if !p.Health()["hub"].OK {
		t.Error("an oversized client body must not mark the device unhealthy")
	}
}

func TestUpstreamDown(t *testing.T) {
	p, srv, _ := newTestProxy(t, "", http.NotFoundHandler())
	srv.Close()
	if got := do(p, "GET", lightPath, "tag:fly", nil).Code; got != 504 {
		t.Errorf("status = %d, want 504", got)
	}
	if p.Health()["hub"].OK {
		t.Error("device should be unhealthy")
	}
}

func TestPinMismatch(t *testing.T) {
	p, _, _ := newTestProxy(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request must not reach a device whose certificate does not match the pin")
	}))
	if got := do(p, "GET", lightPath, "tag:fly", nil).Code; got != 502 {
		t.Errorf("status = %d, want 502", got)
	}
	if p.Health()["hub"].OK {
		t.Error("device should be unhealthy")
	}
}

func TestAudit(t *testing.T) {
	var hub seen
	p, _, al := newTestProxy(t, "", hub.handler())
	do(p, "GET", lightPath, "tag:fly", nil)                              // allow
	do(p, "DELETE", lightPath, "tag:fly", nil)                           // no rule
	do(p, "GET", "/d/hub/clip/v2/resource/light/a%2Fb", "tag:fly", nil) // malformed
	do(p, "GET", lightPath, "", nil)                                     // no caller
	al.Flush()
	got, err := al.Recent(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d audit entries, want 4", len(got))
	}
	// Newest first.
	want := []struct {
		decision, reason string
		status           int
	}{
		{"deny", "caller not an allowed app", 403},
		{"deny", "malformed path", 400},
		{"deny", "no matching rule", 403},
		{"allow", "", 200},
	}
	for i, w := range want {
		e := got[i]
		if e.Decision != w.decision || e.Reason != w.reason || e.Status != w.status {
			t.Errorf("entry %d = %s/%q/%d, want %s/%q/%d", i, e.Decision, e.Reason, e.Status, w.decision, w.reason, w.status)
		}
	}
	if a := got[3]; a.CallerTags != "tag:fly" || a.Device != "hub" || a.Method != "GET" || a.Path != "/clip/v2/resource/light/a" {
		t.Errorf("allow entry = %+v", a)
	}
}
