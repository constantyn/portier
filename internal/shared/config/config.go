// Package config loads the YAML configuration (no secrets in it, design §5.2).
package config

import (
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Identity    string             `yaml:"identity"`     // "dev" (trusted header, loopback only) or "tailscale"
	AllowedTags []string           `yaml:"allowed_tags"` // tags allowed to use the proxy, default [tag:fly]
	OwnerLogin  string             `yaml:"owner_login"`  // the one user allowed into the UI (tailscale mode)
	ProxyListen string             `yaml:"proxy_listen"`
	UIListen    string             `yaml:"ui_listen"`
	AuditDB     string             `yaml:"audit_db"`
	SecretsDir  string             `yaml:"secrets_dir"`
	Devices     map[string]*Device `yaml:"devices"`
}

type Device struct {
	Kind       string     `yaml:"kind"`
	Enabled    bool       `yaml:"enabled"`
	Address    string     `yaml:"address"`
	Port       int        `yaml:"port"`
	TLS        TLS        `yaml:"tls"`
	Credential Credential `yaml:"credential"`
	Rules      []Rule     `yaml:"rules"`
	Limits     Limits     `yaml:"limits"`
}

type TLS struct {
	PinSHA256 string `yaml:"pin_sha256"` // base64 SHA-256 of the SPKI
	PinFile   string `yaml:"pin_file"`   // dev: file holding the pin
}

type Credential struct {
	Header    string `yaml:"header"`
	Scheme    string `yaml:"scheme"` // optional, e.g. Bearer
	SecretRef string `yaml:"secret_ref"`
}

type Rule struct {
	Methods []string `yaml:"methods"`
	Paths   []string `yaml:"paths"`
}

type Limits struct {
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
}

// Load reads and validates the config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.validateIdentity(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for id, d := range c.Devices {
		if d.TLS.PinFile != "" && d.TLS.PinSHA256 == "" {
			p, err := os.ReadFile(d.TLS.PinFile)
			if err != nil {
				return nil, fmt.Errorf("device %s: pin_file: %w", id, err)
			}
			d.TLS.PinSHA256 = strings.TrimSpace(string(p))
		}
		if d.TLS.PinSHA256 == "" {
			return nil, fmt.Errorf("device %s: no TLS pin configured", id)
		}
		if d.Limits.MaxBodyBytes == 0 {
			d.Limits.MaxBodyBytes = 65536
		}
	}
	return &c, nil
}

// validateIdentity checks the identity mode and fills defaults. The dev mode
// trusts a header, so it is only allowed when nothing is reachable from outside
// this machine.
func (c *Config) validateIdentity() error {
	switch c.Identity {
	case "dev":
		for _, addr := range []string{c.ProxyListen, c.UIListen} {
			if !isLoopback(addr) {
				return fmt.Errorf("identity: dev requires loopback listen addresses, got %q", addr)
			}
		}
	case "tailscale":
		if c.OwnerLogin == "" {
			return fmt.Errorf("identity: tailscale requires owner_login")
		}
	case "":
		return fmt.Errorf("identity is required (dev or tailscale)")
	default:
		return fmt.Errorf("unknown identity %q (want dev or tailscale)", c.Identity)
	}
	if len(c.AllowedTags) == 0 {
		c.AllowedTags = []string{"tag:fly"}
	}
	for _, t := range c.AllowedTags {
		if !strings.HasPrefix(t, "tag:") || len(t) == len("tag:") {
			return fmt.Errorf("allowed_tags: %q is not a tag (want tag:<name>)", t)
		}
	}
	return nil
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
