package login

import (
	"crypto/rsa"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"math/big"
)

// decodePKIXPublicKey parses a SubjectPublicKeyInfo DER into *rsa.PublicKey
// (kept dependency-free; stdlib x509 could be used but this avoids pulling it
// into the hot path and matches the f4 SPKI layout exactly).
func decodePKIXPublicKey(der []byte) (interface{}, error) {
	var spki struct {
		Algo      pkixAlgorithmIdentifier
		BitString asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, errors.New("trailing data in SPKI")
	}
	// rsaEncryption OID 1.2.840.113549.1.1.1
	rsaOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	if !spki.Algo.Algorithm.Equal(rsaOID) {
		return nil, errors.New("not rsaEncryption")
	}
	var rsaPub struct {
		N *big.Int
		E int
	}
	if rest, err := asn1.Unmarshal(spki.BitString.RightAlign(), &rsaPub); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, errors.New("trailing data in RSAPublicKey")
	}
	return &rsa.PublicKey{N: rsaPub.N, E: rsaPub.E}, nil
}

type pkixAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// verifyPSS validates an RSASSA-PSS(SHA384, MGF1-SHA384, saltLen) signature,
// dependency-free version of rsa.VerifyPSS.
func verifyPSS(pub *rsa.PublicKey, mHash, sig []byte, saltLen int) error {
	hf := sha512.New384
	hLen := hf().Size()
	emBits := pub.N.BitLen() - 1
	emLen := (emBits + 7) / 8
	if len(sig) != emLen {
		// allow sig == modlen-1 when msb clear
		if !(len(sig) == emLen || len(sig) == (pub.N.BitLen()+7)/8) {
			return errors.New("bad sig length")
		}
	}
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(pub.N) >= 0 {
		return errors.New("sig out of range")
	}
	m := new(big.Int).Exp(s, big.NewInt(int64(pub.E)), pub.N)
	em := m.FillBytes(make([]byte, emLen))
	// rightmost byte must be 0xbc
	if em[emLen-1] != 0xbc {
		return errors.New("bad trailer")
	}
	// DB = em[0:emLen-hLen-1], H = em[emLen-hLen-1:emLen-1]
	dbLen := emLen - hLen - 1
	H := em[dbLen : dbLen+hLen]
	db := em[:dbLen]
	dbMask := mgf1(H, dbLen, hf)
	for i := range db {
		db[i] ^= dbMask[i]
	}
	// clear top bits per encoding rules
	if emBits%8 != 0 {
		db[0] &= 0xff >> (8 - emBits%8)
	}
	// expect 0x00...01 salt
	sep := -1
	for i, b := range db {
		if b == 0x01 {
			sep = i
			break
		}
		if b != 0x00 {
			return errors.New("bad DB format")
		}
	}
	if sep < 0 {
		return errors.New("no separator")
	}
	salt := db[sep+1:]
	if len(salt) != saltLen {
		return errors.New("bad salt length")
	}
	M := make([]byte, 8+hLen+len(salt))
	copy(M[8:], mHash)
	copy(M[8+hLen:], salt)
	hh := hf()
	hh.Write(M)
	if string(hh.Sum(nil)) != string(H) {
		return errors.New("hash mismatch")
	}
	return nil
}

