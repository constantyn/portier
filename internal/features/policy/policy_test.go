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

func TestAllowedEdgeCases(t *testing.T) {
	cases := []struct {
		name         string
		rules        []config.Rule
		method, path string
		want         bool
	}{
		{"empty methods", []config.Rule{{Paths: []string{"/a"}}}, "GET", "/a", false},
		{"empty paths", []config.Rule{{Methods: []string{"GET"}}}, "GET", "/a", false},
		{"lowercase method", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/a"}}}, "get", "/a", false},
		{"partial wildcard is literal", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/light*"}}}, "GET", "/lightbulb", false},
		{"partial wildcard literal match", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/light*"}}}, "GET", "/light*", true},
		{"wildcard needs a segment", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/a/*"}}}, "GET", "/a/", false},
		{"wildcard is one segment", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/a/*"}}}, "GET", "/a/b/c", false},
		{"wildcard in the middle", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/a/*/c"}}}, "GET", "/a/b/c", true},
		{"pattern is case sensitive", []config.Rule{{Methods: []string{"GET"}, Paths: []string{"/a"}}}, "GET", "/A", false},
		{"second rule matches", []config.Rule{
			{Methods: []string{"GET"}, Paths: []string{"/a"}},
			{Methods: []string{"PUT"}, Paths: []string{"/b"}},
		}, "PUT", "/b", true},
		{"method of another rule does not leak", []config.Rule{
			{Methods: []string{"GET"}, Paths: []string{"/a"}},
			{Methods: []string{"PUT"}, Paths: []string{"/b"}},
		}, "PUT", "/a", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Allowed(c.rules, c.method, c.path); got != c.want {
				t.Errorf("%s %s = %v, want %v", c.method, c.path, got, c.want)
			}
		})
	}
}
