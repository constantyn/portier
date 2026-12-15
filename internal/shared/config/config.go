// Package config loads the YAML configuration (no secrets in it, design §5.2).
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DevMode     bool               `yaml:"dev_mode"`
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
	if !c.DevMode {
		return nil, fmt.Errorf("%s: only dev_mode: true is supported by this build (no Tailscale identity yet)", path)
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
