package policy

import (
	"testing"

	"github.com/constantyn/portier/internal/shared/config"
)

func TestAllowed(t *testing.T) {
	rules := []config.Rule{
		{Methods: []string{"GET"}, Paths: []string{"/clip/v2/resource/light", "/clip/v2/resource/light/*"}},
		{Methods: []string{"PUT"}, Paths: []string{"/clip/v2/resource/light/*"}},
	}
	cases := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/clip/v2/resource/light", true},
		{"GET", "/clip/v2/resource/light/abc", true},
		{"PUT", "/clip/v2/resource/light/abc", true},
		{"PUT", "/clip/v2/resource/light", false},
		{"GET", "/clip/v2/resource/light/abc/def", false}, // * is one segment
		{"GET", "/clip/v2/resource/room", false},
		{"DELETE", "/clip/v2/resource/light/abc", false},
		{"GET", "/api/config", false},
		{"GET", "/clip/v2/resource/light/", false}, // empty segment
	}
	for _, c := range cases {
		if got := Allowed(rules, c.method, c.path); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.method, c.path, got, c.want)
		}
	}
	if Allowed(nil, "GET", "/x") {
		t.Error("no rules must deny")
	}
}
