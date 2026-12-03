// Package config parses the Private Relay keyed config (servers.json produced by
// tools/fetch_config.py) into typed structures.
package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

// TokenKey is a vendor blind-signature public key (RSABSSA, RFC 9474).
type TokenKey struct {
	Type       string `json:"type"`
	SPKIB64    string `json:"spki_b64"`
	NPrefixHex string `json:"n_prefix_hex"`
}

// Pin is a raw public key (RFC 7250) SPKI used for TLS pinning.
type Pin struct {
	SPKIB64 string `json:"spki_b64"`
}

// Server is one relay entry from the config.
type Server struct {
	Kind          int      `json:"kind"`
	URL           string   `json:"url"`
	Vendor        string   `json:"vendor"`
	PinTLS        *Pin     `json:"pin_tls"`
	TokenKey      *TokenKey `json:"token_key"`
	Protocol      string   `json:"protocol"`
	PreferredPath string   `json:"preferred_path"`
}

// Config is the parsed server list.
type Config struct {
	Servers []Server
}

// Load reads a servers.json file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw []Server
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &Config{Servers: raw}, nil
}

// ByVendor returns all servers for a vendor name (exact match).
func (c *Config) ByVendor(v string) []*Server {
	var out []*Server
	for i := range c.Servers {
		if c.Servers[i].Vendor == v {
			out = append(out, &c.Servers[i])
		}
	}
	return out
}

// DataPlane returns servers that carry user traffic (kind 2 egress / kind 3 OHTTP relay),
// skipping relays and OHTTP helpers.
func (c *Config) DataPlane() []*Server {
	var out []*Server
	for i := range c.Servers {
		if c.Servers[i].Kind == 2 || c.Servers[i].Kind == 3 {
			out = append(out, &c.Servers[i])
		}
	}
	return out
}

// TokenKeyDER returns the DER SPKI of the vendor's blind-sig key.
func (s *Server) TokenKeyDER() ([]byte, error) {
	if s.TokenKey == nil {
		return nil, fmt.Errorf("vendor %s has no token key", s.Vendor)
	}
	return base64.StdEncoding.DecodeString(s.TokenKey.SPKIB64)
}
