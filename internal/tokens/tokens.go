// Package tokens loads the portable token bundle exported by the Mac companion
// (tools/companion_export.py) and pairs tokens with vendors.
package tokens

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Blob is one redemption token: ver‖keyID‖msg‖sig as emitted by NSP.
type Blob struct {
	B64      string    `json:"b64"` // b64url, unpadded
	Vendor   string    `json:"vendor,omitempty"`
	Lead     byte      // first byte: 0x00 Apple PAT, 0x01 RSABSSA vendor token
	KeyID    []byte    // next 32 bytes
	Expires  time.Time // from store metadata, may be zero
	Raw      []byte
}

// Store is one keychain item from the bundle.
type Store struct {
	Service string  `json:"svce"`
	Account string  `json:"acct"`
	Label   string  `json:"label"`
	Tokens  []Group `json:"tokens"`
}

// Group is a tokenArray entry with optional expiry.
type Group struct {
	Blobs          []string `json:"blobs"`
	ExpAppleEpoch  float64  `json:"exp_apple_epoch"` // Apple epoch (2001-01-01), 0 = unknown
}

// Bundle is the on-disk export.
type Bundle struct {
	Version int     `json:"version"`
	Stores  []Store `json:"stores"`
}

// AppleEpochOffset: Apple/CFAbsoluteTime epoch (2001-01-01) → unix.
const AppleEpochOffset = 978307200

// Load reads bundle.json.
func Load(path string) (*Bundle, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bun Bundle
	if err := json.Unmarshal(b, &bun); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &bun, nil
}

// Vendor guesses the vendor from the store account/service name.
func (s *Store) Vendor() string {
	n := s.Account + " " + s.Service + " " + s.Label
	switch {
	case contains(n, "CloudFlare"):
		return "CloudFlare"
	case contains(n, "Fastly"):
		return "Fastly"
	case contains(n, "Akamai"):
		return "Akamai"
	default:
		return "Apple"
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// All expands every store into decoded blobs with vendor + expiry.
func (b *Bundle) All() []Blob {
	var out []Blob
	for _, s := range b.Stores {
		v := s.Vendor()
		for _, g := range s.Tokens {
			exp := time.Time{}
			if g.ExpAppleEpoch > 0 {
				exp = time.Unix(int64(g.ExpAppleEpoch)+AppleEpochOffset, 0)
			}
			for _, b64 := range g.Blobs {
				raw, err := base64.RawURLEncoding.DecodeString(b64)
				if err != nil || len(raw) < 34 {
					continue
				}
				out = append(out, Blob{
					B64: b64, Vendor: v, Lead: raw[0], KeyID: raw[1:33],
					Expires: exp, Raw: raw,
				})
			}
		}
	}
	return out
}

// Pick returns the newest blob for a vendor (falls back to newest expired).
func (b *Bundle) Pick(vendor string) *Blob {
	blobs := b.All()
	var best *Blob
	for i := range blobs {
		if blobs[i].Vendor != vendor {
			continue
		}
		if best == nil || blobs[i].Expires.After(best.Expires) {
			best = &blobs[i]
		}
	}
	return best
}
