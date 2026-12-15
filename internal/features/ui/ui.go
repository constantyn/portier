// Package ui serves the owner's web UI (design §6). Hallo-world scope: one page.
package ui

import (
	"html/template"
	"net/http"
	"sort"

	"github.com/constantyn/portier/internal/shared/identity"
	"github.com/constantyn/portier/internal/shared/ports"
)

const css = `body{font:16px system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:.25rem .5rem;text-align:left;font-size:.9rem}
.ok{color:#080}.bad{color:#b00}.dev{background:#fe9;padding:.5rem;border-radius:4px}`

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="nl"><head><meta charset="utf-8"><title>Portier</title>
<link rel="stylesheet" href="/style.css"></head><body>
<h1>Hallo wereld</h1>
<p class="dev">DEV MODE: identity is not authenticated. Signed in as <b>{{.User}}</b>.</p>
<h2>Devices</h2>
<table><tr><th>Device</th><th>Status</th><th>Detail</th></tr>
{{range .Devices}}<tr><td>{{.ID}}</td><td class="{{if .OK}}ok{{else}}bad{{end}}">{{if .OK}}healthy{{else}}unhealthy / unchecked{{end}}</td><td>{{.Detail}}</td></tr>
{{else}}<tr><td colspan=3>none</td></tr>{{end}}</table>
<h2>Recent requests</h2>
<table><tr><th>Time</th><th>Caller</th><th>Device</th><th>Request</th><th>Decision</th><th>Status</th><th>Reason</th></tr>
{{range .Audit}}<tr><td>{{.TS.Format "15:04:05"}}</td><td>{{.CallerTags}}</td><td>{{.Device}}</td><td>{{.Method}} {{.Path}}</td><td>{{.Decision}}</td><td>{{.Status}}</td><td>{{.Reason}}</td></tr>
{{else}}<tr><td colspan=7>no requests yet</td></tr>{{end}}</table>
</body></html>`))

type devRow struct {
	ID, Detail string
	OK         bool
}

// Handler serves the UI. owner, if set, is the only user login allowed in
// (tailscale mode); empty accepts any authenticated user (dev mode).
func Handler(id identity.Identity, owner string, al ports.AuditReader, px ports.HealthSource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Write([]byte(css))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		u, err := id.Caller(r)
		if err != nil || u.Kind != "user" || (owner != "" && u.Name != owner) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var rows []devRow
		for name, h := range px.Health() {
			rows = append(rows, devRow{ID: name, OK: h.OK, Detail: h.Detail})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
		recent, _ := al.Recent(50)
		page.Execute(w, map[string]any{"User": u.String(), "Devices": rows, "Audit": recent})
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
