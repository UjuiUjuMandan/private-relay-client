package login

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"math/big"
	"testing"
)

// TestBlindRoundTrip exercises the full RFC 9474 client flow against a local
// issuer key: Blind -> (issuer signs z^d) -> Finalize, then verifies the
// unblinded signature with Go stdlib rsa.VerifyPSS as independent referee.
func TestBlindRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, salt := range []int{48, 0} { // PSS-Randomized and PSSZERO-Randomized
		b := NewBlinder(key.N, key.E, salt)
		msg := make([]byte, 32)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		bl, err := b.Blind(msg)
		if err != nil {
			t.Fatalf("salt=%d blind: %v", salt, err)
		}
		if len(bl.Blinded) != (key.N.BitLen()+7)/8 {
			t.Fatalf("salt=%d blinded len=%d", salt, len(bl.Blinded))
		}
		// issuer: blindSig = z^d mod n
		z := new(big.Int).SetBytes(bl.Blinded)
		m := new(big.Int).Exp(z, key.D, key.N)
		blindSig := m.FillBytes(make([]byte, (key.N.BitLen()+7)/8))
		sig, err := b.Finalize(bl, blindSig)
		if err != nil {
			t.Fatalf("salt=%d finalize: %v", salt, err)
		}
		mh := sha512.Sum384(msg)
		opts := &rsa.PSSOptions{SaltLength: salt, Hash: crypto.SHA384}
		if err := rsa.VerifyPSS(&key.PublicKey, crypto.SHA384, mh[:], sig, opts); err != nil {
			t.Fatalf("salt=%d stdlib verify: %v", salt, err)
		}
	}
}
