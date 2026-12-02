// Package login implements the pure-Go Private Relay login chain:
// Apple ID sign-in (GrandSlam SRP-6a + 2FA) → anisette → subscription JWT →
// RSABSSA blinded fetchAuthTokens request → vendor tokens.
//
// Status (see RESEARCH.md §11 — probe matrix COMPLETE):
//   - steps 1-2: portable, prior art (Dadoum apple-private-apis), TODO here
//   - step 3:    AMS service token via AMSServiceTokenTask — identifier TBD, TODO
//   - step 4:    RSABSSA blinding — implemented, validated vs RFC 9474 A.2 vector
//   - step 5/6:  BAA / mTLS Secure-Enclave attestation — NOT portable.
//     Auth strategies (decoded from NSP binaries + live captures):
//       NSPAnisette         setAuthType:2   → issuer 401 (anisette-only rejected)
//       NSPAnonymousToken   setAuthType:4   → issuer 500 (unsupported)
//       NSPBAA              setAuthType:17  → (unused by live config)
//       NSPBAA_Anisette     setAuthType:1   → 200; f2 = {ECDSA sig, BAA leaf cert,
//                          root}; signature binds to body content (fresh blinded
//                          msgs without SE sig → 400/401).
//       TOKEN type          mTLS client cert PrivacyProxy-rk-ucrt (SE-bound).
//     ⇒ Token issuance requires Secure Enclave. The client ships bearer-token
//     mode (companion export) — same architecture as Kiesel/Classen MobiHoc'25.
package login

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

// RSABSSA-SHA384-PSS-Randomized (RFC 9474 §5): Prepare(msg)=rand32||msg,
// EMSA-PSS with 48-byte salt. This matches the vendor tokens Apple mints
// (01‖keyID‖msg‖sig, msg = 32-byte RSABSSA input per §8 captures).

// Blinded is one in-flight blinded message.
type Blinded struct {
	Message []byte // 32 B input_msg (msg = the token's message field)
	Inv     *big.Int
	Blinded []byte
}

// Blinder blinds messages under the issuer's RSA public key (RFC 9474 Blind).
type Blinder struct {
	N    *big.Int
	E    int
	KLen int
	Salt int // 48 (PSS-Randomized) or 0 (PSSZERO-Randomized)
	hash func() hash.Hash
}

// NewBlinder builds a Blinder from a raw RSA modulus + exponent.
func NewBlinder(n *big.Int, e int, saltLen int) *Blinder {
	return &Blinder{N: n, E: e, KLen: (n.BitLen() + 7) / 8, Salt: saltLen, hash: sha512.New384}
}

// NewBlinderFromDER parses an RSA SPKI (SubjectPublicKeyInfo) DER blob.
func NewBlinderFromDER(der []byte, saltLen int) (*Blinder, error) {
	key, err := decodePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return NewBlinder(rsaPub.N, rsaPub.E, saltLen), nil
}

// MGF1 (RFC 8017 B.2.1).
func mgf1(seed []byte, length int, h func() hash.Hash) []byte {
	out := make([]byte, 0, length+64)
	var counter uint32
	for len(out) < length {
		c := make([]byte, 4)
		binary.BigEndian.PutUint32(c, counter)
		hh := h()
		hh.Write(seed)
		hh.Write(c)
		out = hh.Sum(out)
		counter++
	}
	return out[:length]
}

// emsaPSSEncode implements RFC 8017 9.1.1 with MGF1-SHA384.
// mHash is the ALREADY-HASHED message (RFC 9474 style: callers pass
// SHA-384(prepared_msg)); emBits must be modBits-1.
func emsaPSSEncode(mHash []byte, emBits int, salt []byte, h func() hash.Hash) ([]byte, error) {
	hLen := h().Size()
	emLen := (emBits + 7) / 8
	if emLen < hLen+len(salt)+2 {
		return nil, errors.New("encoding error")
	}
	M := make([]byte, 8+hLen+len(salt))
	copy(M[8:], mHash)
	copy(M[8+hLen:], salt)
	hh := h()
	hh.Write(M)
	H := hh.Sum(nil)
	ps := make([]byte, emLen-len(salt)-hLen-2)
	DB := append(append(ps, 0x01), salt...)
	dbMask := mgf1(H, emLen-hLen-1, h)
	db := make([]byte, len(DB))
	for i := range DB {
		db[i] = DB[i] ^ dbMask[i]
	}
	// clear leftmost 8*emLen - emBits bits (RFC 8017 9.1.1 step 2g/3g... applies to DB)
	if emBits%8 != 0 {
		db[0] &= 0xff >> (8 - emBits%8)
	}
	out := append(db, H...)
	return append(out, 0xbc), nil
}

// Blind implements RFC 9474 §4.2 for a 32-byte message (randomized prep applied by caller).
func (b *Blinder) Blind(msg []byte) (*Blinded, error) {
	if len(msg) != 32 {
		return nil, errors.New("msg must be 32 bytes (includes randomizer prefix)")
	}
	mHash := b.hash()
	mHash.Write(msg)
	// RFC 8017 9.1.1: emBits = modBits - 1 (validated against RFC 9474 A.2 vector)
	enc, err := emsaPSSEncode(mHash.Sum(nil), b.N.BitLen()-1, make([]byte, b.Salt), b.hash)
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(enc)
	if new(big.Int).GCD(nil, nil, m, b.N).Cmp(bigOne) != 0 {
		return nil, errors.New("invalid input")
	}
	// r = random uniform (1, n)
	r, err := rand.Int(rand.Reader, new(big.Int).Sub(b.N, bigOne))
	if err != nil {
		return nil, err
	}
	r.Add(r, bigOne)
	inv := new(big.Int).ModInverse(r, b.N)
	if inv == nil {
		return nil, errors.New("blinding error")
	}
	x := new(big.Int).Exp(r, big.NewInt(int64(b.E)), b.N)
	z := new(big.Int).Mul(m, x)
	z.Mod(z, b.N)
	return &Blinded{Message: msg, Inv: inv, Blinded: z.FillBytes(make([]byte, b.KLen))}, nil
}

var bigOne = big.NewInt(1)

// test helpers (RFC vectors)
func sha512Sum384(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
var sha512New384 = sha512.New384

// Finalize implements RFC 9474 §4.4: unblind + verify, returns the 256-byte sig.
func (b *Blinder) Finalize(bl *Blinded, blindSig []byte) ([]byte, error) {
	if len(blindSig) != b.KLen {
		return nil, errors.New("unexpected input size")
	}
	z := new(big.Int).SetBytes(blindSig)
	s := new(big.Int).Mul(z, bl.Inv)
	s.Mod(s, b.N)
	sig := s.FillBytes(make([]byte, b.KLen))
	// verify via RSA-PSS
	pub := &rsa.PublicKey{N: b.N, E: b.E}
	mHash := sha512.Sum384(bl.Message)
	if err := verifyPSS(pub, mHash[:], sig, b.Salt); err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}
	return sig, nil
}

// B64URL encodes without padding.
func B64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
