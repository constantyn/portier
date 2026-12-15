package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestIdentityValidation(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"dev on loopback", "identity: dev\nproxy_listen: 127.0.0.1:8443\nui_listen: 127.0.0.1:8444\n", ""},
		{"dev on localhost", "identity: dev\nproxy_listen: localhost:8443\nui_listen: \"[::1]:8444\"\n", ""},
		{"dev on all interfaces", "identity: dev\nproxy_listen: 0.0.0.0:8443\nui_listen: 127.0.0.1:8444\n", "loopback"},
		{"dev on bare port", "identity: dev\nproxy_listen: \":8443\"\nui_listen: 127.0.0.1:8444\n", "loopback"},
		{"dev on LAN address", "identity: dev\nproxy_listen: 127.0.0.1:8443\nui_listen: 192.168.1.5:8444\n", "loopback"},
		{"dev with no listeners", "identity: dev\n", "loopback"},
		{"tailscale with owner", "identity: tailscale\nowner_login: me@example.com\nproxy_listen: 100.64.0.1:8443\nui_listen: 100.64.0.1:443\n", ""},
		{"tailscale without owner", "identity: tailscale\nproxy_listen: 100.64.0.1:8443\n", "owner_login"},
		{"missing identity", "proxy_listen: 127.0.0.1:8443\n", "identity is required"},
		{"unknown identity", "identity: header\n", "unknown identity"},
		{"bad tag", "identity: tailscale\nowner_login: me\nallowed_tags: [fly]\n", "not a tag"},
		{"empty tag", "identity: tailscale\nowner_login: me\nallowed_tags: [\"tag:\"]\n", "not a tag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := load(t, c.yaml)
			switch {
			case c.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Errorf("error = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
}

func TestAllowedTagsDefault(t *testing.T) {
	c, err := load(t, "identity: tailscale\nowner_login: me\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AllowedTags) != 1 || c.AllowedTags[0] != "tag:fly" {
		t.Errorf("AllowedTags = %v, want [tag:fly]", c.AllowedTags)
	}
}
