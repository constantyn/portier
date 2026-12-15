package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/constantyn/portier/internal/shared/identity"
	"github.com/constantyn/portier/internal/shared/ports"
)

type fakeAudit []ports.AuditEntry

func (f fakeAudit) Recent(int) ([]ports.AuditEntry, error) { return f, nil }

type fakeHealth map[string]ports.DeviceHealth

func (f fakeHealth) Health() map[string]ports.DeviceHealth { return f }

const xss = `<script>alert(1)</script>`

func newHandler(opts Options) http.Handler {
	if opts.Identity == nil {
		opts.Identity = identity.Dev{}
	}
	al := fakeAudit{{
		TS: time.Unix(0, 0), CallerTags: "tag:fly", Device: "hub-1", Method: "GET",
		Path: "/clip/" + xss, Decision: "deny", Status: 403, Reason: xss,
	}}
	px := fakeHealth{"hub-1": {OK: true, Detail: "fine"}, "hub-2": {OK: false, Detail: "pin mismatch"}}
	return Handler(opts, al, px)
}

func get(h http.Handler, target, caller string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	if caller != "" {
		r.Header.Set("X-Dev-Caller", caller)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestDashboard(t *testing.T) {
	w := get(newHandler(Options{Dev: true}), "/", "user:me")
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	body := w.Body.String()
	for _, want := range []string{"<h1>Hallo wereld</h1>", "hub-1", "healthy", "hub-2", "pin mismatch", "tag:fly", "/static/style.css"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	// Device rows are sorted by id.
	if strings.Index(body, "hub-1") > strings.Index(body, "hub-2") {
		t.Error("devices not sorted")
	}
}

func TestEscaping(t *testing.T) {
	body := get(newHandler(Options{}), "/", "user:me").Body.String()
	if strings.Contains(body, xss) {
		t.Error("audit data rendered unescaped")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("expected escaped audit data")
	}
}

func TestAccess(t *testing.T) {
	cases := []struct {
		name, owner, caller string
		want                int
	}{
		{"any user without owner", "", "user:me", 200},
		{"owner", "me", "user:me", 200},
		{"other user", "me", "user:other", 403},
		{"tagged node", "", "tag:fly", 403},
		{"nobody", "", "", 403},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := get(newHandler(Options{Owner: c.owner}), "/", c.caller).Code; got != c.want {
				t.Errorf("status = %d, want %d", got, c.want)
			}
		})
	}
}

func TestDevBanner(t *testing.T) {
	const banner = "DEV MODE"
	if body := get(newHandler(Options{Dev: true}), "/", "user:me").Body.String(); !strings.Contains(body, banner) {
		t.Error("dev mode must show the banner")
	}
	if body := get(newHandler(Options{Dev: false}), "/", "user:me").Body.String(); strings.Contains(body, banner) {
		t.Error("banner must not appear outside dev mode")
	}
}

func TestStaticAndRouting(t *testing.T) {
	h := newHandler(Options{})
	if w := get(h, "/static/style.css", ""); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") ||
		!strings.Contains(w.Body.String(), "table") {
		t.Errorf("style.css: code=%d type=%q", w.Code, w.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/static/", "/static", "/static/missing.css", "/static/../templates/layout.gohtml", "/style.css", "/nope"} {
		if got := get(h, p, "user:me").Code; got == 200 {
			t.Errorf("%s = 200, want not found", p)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := newHandler(Options{})
	for _, target := range []string{"/", "/static/style.css", "/nope"} {
		hdr := get(h, target, "user:me").Header()
		for k, want := range map[string]string{
			"Content-Security-Policy":      "default-src 'self'; frame-ancestors 'none'",
			"X-Frame-Options":              "DENY",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Cache-Control":                "no-store",
		} {
			if got := hdr.Get(k); got != want {
				t.Errorf("%s %s = %q, want %q", target, k, got, want)
			}
		}
	}
}
