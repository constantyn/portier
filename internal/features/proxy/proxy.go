// Package proxy is the filtering reverse proxy (design §5.1–§5.6): identity,
// path sanitising, default-deny policy, credential injection, pinned upstream TLS.
package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/constantyn/portier/internal/shared/config"
	"github.com/constantyn/portier/internal/shared/identity"
	"github.com/constantyn/portier/internal/shared/ports"
)

var errPinMismatch = errors.New("certificate pin mismatch")

type device struct {
	id     string
	cfg    *config.Device
	secret string
	proxy  *httputil.ReverseProxy
	mu     sync.Mutex
	health ports.DeviceHealth
}

// Proxy serves /healthz and /d/<device>/<path>.
type Proxy struct {
	id      identity.Identity
	audit   ports.AuditWriter
	authz   ports.Authorizer
	allowed []string // tags allowed to call the proxy; empty denies everyone
	devices map[string]*device
}

func New(cfg *config.Config, id identity.Identity, al ports.AuditWriter, authz ports.Authorizer) (*Proxy, error) {
	p := &Proxy{id: id, audit: al, authz: authz, allowed: cfg.AllowedTags, devices: map[string]*device{}}
	for name, dc := range cfg.Devices {
		sec, err := os.ReadFile(filepath.Join(cfg.SecretsDir, dc.Credential.SecretRef))
		if err != nil {
			return nil, fmt.Errorf("device %s: secret: %w", name, err)
		}
		d := &device{id: name, cfg: dc, secret: strings.TrimSpace(string(sec)),
			health: ports.DeviceHealth{Detail: "not checked yet"}}
		d.proxy = p.newReverseProxy(d)
		p.devices[name] = d
	}
	return p, nil
}

// Health returns a snapshot for the UI.
func (p *Proxy) Health() map[string]ports.DeviceHealth {
	out := map[string]ports.DeviceHealth{}
	for id, d := range p.devices {
		d.mu.Lock()
		out[id] = d.health
		d.mu.Unlock()
	}
	return out
}

func (d *device) setHealth(ok bool, detail string) {
	d.mu.Lock()
	d.health = ports.DeviceHealth{OK: ok, Detail: detail, At: time.Now()}
	d.mu.Unlock()
}

func (p *Proxy) newReverseProxy(d *device) *httputil.ReverseProxy {
	target := &url.URL{Scheme: "https", Host: net.JoinHostPort(d.cfg.Address, strconv.Itoa(d.cfg.Port))}
	pin := d.cfg.TLS.PinSHA256
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // replaced by the pin check below (devices use self-signed certs)
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errPinMismatch
				}
				cert, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				if base64.StdEncoding.EncodeToString(sum[:]) != pin {
					return errPinMismatch
				}
				return nil
			},
		},
	}
	return &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			pr.Out.URL.RawQuery = "" // queries dropped unless a rule allows them (none do yet)
			// Strip anything the client could use to smuggle credentials or spoof origin.
			for _, h := range []string{"Authorization", "Cookie", d.cfg.Credential.Header,
				"X-Http-Method-Override", "X-Method-Override", "Forwarded",
				"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Dev-Caller"} {
				pr.Out.Header.Del(h)
			}
			// Inject only after stripping.
			v := d.secret
			if s := d.cfg.Credential.Scheme; s != "" {
				v = s + " " + v
			}
			pr.Out.Header.Set(d.cfg.Credential.Header, v)
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			return nil
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				// The client's fault, not the device's: don't mark it unhealthy.
				setReason(r, "body too large")
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}
			if errors.Is(err, errPinMismatch) {
				d.setHealth(false, "certificate pin mismatch")
				http.Error(w, "bad gateway", http.StatusBadGateway)
				setReason(r, "pin mismatch")
				return
			}
			d.setHealth(false, "unreachable: "+err.Error())
			setReason(r, "upstream error")
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
		},
	}
}

type ctxKey struct{}

type reasonBox struct{ s string }

func setReason(r *http.Request, s string) {
	if b, ok := r.Context().Value(ctxKey{}).(*reasonBox); ok {
		b.s = s
	}
}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(c int) { r.status = c; r.ResponseWriter.WriteHeader(c) }
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Write([]byte("ok\n"))
		return
	}
	start := time.Now()
	box := &reasonBox{}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, box))
	rec := &recorder{ResponseWriter: w}
	e := ports.AuditEntry{TS: start, Method: r.Method, Path: r.URL.EscapedPath()}

	finish := func(decision, reason string) {
		if box.s != "" {
			reason = box.s
		}
		e.Decision, e.Reason, e.Status, e.BytesOut = decision, reason, rec.status, rec.bytes
		e.DurationMS = time.Since(start).Milliseconds()
		p.audit.Add(e)
	}
	deny := func(code int, reason string) {
		http.Error(rec, http.StatusText(code), code)
		finish("deny", reason)
	}

	caller, err := p.id.Caller(r)
	if err != nil || caller.Kind != "tag" || !caller.HasAnyTag(p.allowed) {
		deny(http.StatusForbidden, "caller not an allowed app")
		return
	}
	e.CallerNode, e.CallerTags = caller.Node, caller.String()
	if e.CallerNode == "" {
		e.CallerNode = caller.Name
	}

	devID, rest, ok := splitDevicePath(r)
	if !ok {
		deny(http.StatusBadRequest, "malformed path")
		return
	}
	e.Device, e.Path = devID, rest
	d := p.devices[devID]
	if d == nil || !d.cfg.Enabled {
		deny(http.StatusNotFound, "unknown or disabled device")
		return
	}
	if !p.authz.Allowed(d.cfg.Rules, r.Method, rest) {
		deny(http.StatusForbidden, "no matching rule")
		return
	}

	r.Body = http.MaxBytesReader(rec, r.Body, d.cfg.Limits.MaxBodyBytes)
	r.URL.Path, r.URL.RawPath = rest, ""
	d.proxy.ServeHTTP(rec, r)
	if rec.status > 0 && rec.status < 500 {
		d.setHealth(true, "ok")
	}
	finish("allow", "")
}

// splitDevicePath validates the raw request path and returns the device id and
// the upstream path. It rejects instead of repairing (design §5.3).
func splitDevicePath(r *http.Request) (dev, rest string, ok bool) {
	raw := r.URL.EscapedPath()
	low := strings.ToLower(raw)
	if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(low, "%00") ||
		strings.Contains(low, "%25") || // no double encoding: a literal % never occurs in a device path
		strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return "", "", false
	}
	p := r.URL.Path // decoded
	if !utf8.ValidString(p) || strings.ContainsRune(p, 0) || path.Clean(p) != p {
		return "", "", false
	}
	trim, found := strings.CutPrefix(p, "/d/")
	if !found {
		return "", "", false
	}
	dev, rest, found = strings.Cut(trim, "/")
	if !found || dev == "" {
		return "", "", false
	}
	return dev, "/" + rest, true
}
