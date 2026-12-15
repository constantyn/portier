package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/constantyn/portier/internal/features/audit"
	"github.com/constantyn/portier/internal/features/policy"
	"github.com/constantyn/portier/internal/shared/config"
	"github.com/constantyn/portier/internal/shared/identity"
)

func newTestProxy(t *testing.T, pin string, hub http.Handler) (*Proxy, *httptest.Server) {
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
	cfg := &config.Config{SecretsDir: dir, Devices: map[string]*config.Device{"hub": {
		Enabled: true, Address: host, Port: pn,
		TLS:        config.TLS{PinSHA256: pin},
		Credential: config.Credential{Header: "hue-application-key", SecretRef: "k"},
		Rules:      []config.Rule{{Methods: []string{"GET", "PUT"}, Paths: []string{"/clip/v2/resource/light/*"}}},
		Limits:     config.Limits{MaxBodyBytes: 1024},
	}}}
	p, err := New(cfg, identity.Dev{}, al, policy.Authorizer{})
	if err != nil {
		t.Fatal(err)
	}
	return p, srv
}

func do(p *Proxy, method, target, caller string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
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
	var gotKey, gotAuth, gotCookie string
	p, _ := newTestProxy(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotAuth, gotCookie = r.Header.Get("hue-application-key"), r.Header.Get("Authorization"), r.Header.Get("Cookie")
		w.Header().Set("Set-Cookie", "x=1")
		w.Write([]byte(`{"hallo":"wereld"}`))
	}))

	cases := []struct {
		name, method, target, caller string
		want                         int
	}{
		{"allowed", "GET", "/d/hub/clip/v2/resource/light/a", "tag:fly", 200},
		{"no caller", "GET", "/d/hub/clip/v2/resource/light/a", "", 403},
		{"user is not an app", "GET", "/d/hub/clip/v2/resource/light/a", "user:me", 403},
		{"method not allowed", "DELETE", "/d/hub/clip/v2/resource/light/a", "tag:fly", 403},
		{"path not allowed", "GET", "/d/hub/clip/v2/resource/room", "tag:fly", 403},
		{"unknown device", "GET", "/d/nope/x", "tag:fly", 404},
		{"dotdot", "GET", "/d/hub/clip/v2/resource/light/../../../api/config", "tag:fly", 400},
		{"double slash", "GET", "/d/hub//clip/v2/resource/light/a", "tag:fly", 400},
		{"encoded slash", "GET", "/d/hub/clip/v2/resource/light/a%2Fb", "tag:fly", 400},
		{"encoded backslash", "GET", "/d/hub/clip/v2/resource/light/a%5Cb", "tag:fly", 400},
		{"encoded nul", "GET", "/d/hub/clip/v2/resource/light/a%00", "tag:fly", 400},
		{"encoded dotdot", "GET", "/d/hub/clip/v2/resource/light/%2e%2e/x", "tag:fly", 400},
		{"trailing slash", "GET", "/d/hub/clip/v2/resource/light/a/", "tag:fly", 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := do(p, c.method, c.target, c.caller, nil).Code; got != c.want {
				t.Errorf("status = %d, want %d", got, c.want)
			}
		})
	}

	// Client-supplied credentials never reach the device; the stored key does.
	w := do(p, "GET", "/d/hub/clip/v2/resource/light/a", "tag:fly",
		map[string]string{"hue-application-key": "attacker", "Authorization": "Bearer x", "Cookie": "c=1"})
	if w.Code != 200 || gotKey != "s3cret" || gotAuth != "" || gotCookie != "" {
		t.Errorf("code=%d key=%q auth=%q cookie=%q", w.Code, gotKey, gotAuth, gotCookie)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Error("Set-Cookie must be stripped")
	}
}

func TestPinMismatch(t *testing.T) {
	p, _ := newTestProxy(t, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request must not reach a device whose certificate does not match the pin")
	}))
	if got := do(p, "GET", "/d/hub/clip/v2/resource/light/a", "tag:fly", nil).Code; got != 502 {
		t.Errorf("status = %d, want 502", got)
	}
	if p.Health()["hub"].OK {
		t.Error("device should be unhealthy")
	}
}
