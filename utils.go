package eciesgo

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

// sharedPoint returns d·pub on secp256k1. The caller checks that pub is a
// valid public key and that d is from 1 to n-1.
func sharedPoint(pub *PublicKey, d *big.Int) *PublicKey {
	curve := getCurve()
	x, y := curve.ScalarMult(pub.X, pub.Y, d.Bytes())
	return &PublicKey{Curve: curve, X: x, Y: y}
}

// sharedKey derives the AES-256 key from the sender's public key and the
// shared point, both uncompressed, as eciespy, eciesjs and eciesrs do by
// default.
func sharedKey(sender, shared *PublicKey) ([]byte, error) {
	return kdf(bytes.Join([][]byte{sender.Bytes(false), shared.Bytes(false)}, nil))
}

func kdf(secret []byte) (key []byte, err error) {
	key = make([]byte, symmetricKeyLength)
	kdf := hkdf.New(sha256.New, secret, nil, nil)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("cannot read secret from HKDF reader: %w", err)
	}

	return key, nil
}

func zeroPad(b []byte, length int) []byte {
	if len(b) > length {
		panic("bytes too long")
	}
	if len(b) < length {
		b = append(make([]byte, length-len(b)), b...)
	}
	return b
}
