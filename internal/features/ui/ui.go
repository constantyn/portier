// Package ui serves the owner's web UI (design §6). Hallo-world scope: one page.
// Templates and static files are embedded, so the gateway stays a single binary.
package ui

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"sort"
	"strings"

	"github.com/constantyn/portier/internal/shared/identity"
	"github.com/constantyn/portier/internal/shared/ports"
)

//go:embed templates static
var files embed.FS

// Each page is the shared layout plus one page file that defines "content".
// A new page is one new file here and one new parse line.
var dashboard = template.Must(template.ParseFS(files, "templates/layout.gohtml", "templates/dashboard.gohtml"))

type devRow struct {
	ID, Detail string
	OK         bool
}

// Options configures Handler.
type Options struct {
	Identity identity.Identity
	// Owner, if set, is the only user login allowed in (tailscale mode);
	// empty accepts any authenticated user (dev mode).
	Owner string
	// Dev shows the "identity is not authenticated" banner.
	Dev bool
}

func Handler(opts Options, al ports.AuditReader, px ports.HealthSource) http.Handler {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	fileServer := http.StripPrefix("/static/", http.FileServerFS(static))

	mux := http.NewServeMux()
	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") { // no directory listing
			http.NotFound(w, r)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		u, err := opts.Identity.Caller(r)
		if err != nil || u.Kind != "user" || (opts.Owner != "" && u.Name != opts.Owner) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var rows []devRow
		for name, h := range px.Health() {
			rows = append(rows, devRow{ID: name, OK: h.OK, Detail: h.Detail})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
		recent, _ := al.Recent(50)

		// Render to a buffer so a template error never leaves a half-written page.
		var buf bytes.Buffer
		err = dashboard.ExecuteTemplate(&buf, "layout.gohtml", map[string]any{
			"User": u.String(), "Dev": opts.Dev, "Devices": rows, "Audit": recent,
		})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(buf.Bytes())
	})
	// Hardening per design §6.2: never embeddable, no third-party content.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
