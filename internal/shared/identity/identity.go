// Package identity answers "who is calling?". Production will use Tailscale
// WhoIs (design §4.4); the dev implementation trusts a header and must never
// be used outside localhost.
package identity

import (
	"errors"
	"net/http"
	"strings"
)

// Caller is an authenticated peer.
type Caller struct {
	Kind string   // "tag" (e.g. a Fly app) or "user" (the owner)
	Name string   // "fly" (first tag without "tag:"), or the user's login
	Node string   // node name for the audit log; may be empty
	Tags []string // full tags of a tagged node, e.g. "tag:fly"
}

func (c Caller) String() string { return c.Kind + ":" + c.Name }

// HasAnyTag reports whether the caller carries at least one of the given tags.
func (c Caller) HasAnyTag(allowed []string) bool {
	for _, t := range c.Tags {
		for _, a := range allowed {
			if t == a {
				return true
			}
		}
	}
	return false
}

var ErrUnknown = errors.New("unknown caller")

// Identity resolves the caller of a request.
type Identity interface {
	Caller(r *http.Request) (Caller, error)
}

// Dev trusts the X-Dev-Caller header ("tag:fly", "user:me"). If the header is
// absent it falls back to Default (empty = reject). DEV ONLY.
type Dev struct{ Default string }

func (d Dev) Caller(r *http.Request) (Caller, error) {
	v := r.Header.Get("X-Dev-Caller")
	if v == "" {
		v = d.Default
	}
	kind, name, ok := strings.Cut(v, ":")
	if !ok || name == "" || (kind != "tag" && kind != "user") {
		return Caller{}, ErrUnknown
	}
	c := Caller{Kind: kind, Name: name}
	if kind == "tag" {
		c.Tags = []string{"tag:" + name}
	}
	return c, nil
}
