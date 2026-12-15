// Package policy implements the default-deny method+path allowlist (design §5.2).
package policy

import (
	"strings"

	"github.com/constantyn/portier/internal/shared/config"
)

// Allowed reports whether any rule permits method on the (already sanitised) path.
// "*" matches exactly one non-empty segment; there is no "**".
func Allowed(rules []config.Rule, method, path string) bool {
	for _, r := range rules {
		if !contains(r.Methods, method) {
			continue
		}
		for _, p := range r.Paths {
			if match(p, path) {
				return true
			}
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func match(pattern, path string) bool {
	ps := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	xs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if xs[i] == "" {
			return false
		}
		if ps[i] != "*" && ps[i] != xs[i] {
			return false
		}
	}
	return true
}

// Authorizer implements ports.Authorizer with the default-deny allowlist.
type Authorizer struct{}

func (Authorizer) Allowed(rules []config.Rule, method, path string) bool {
	return Allowed(rules, method, path)
}
