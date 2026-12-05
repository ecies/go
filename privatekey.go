package eciesgo

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
)

// PrivateKey is an instance of secp256k1 private key with nested public key
type PrivateKey struct {
	*PublicKey
	D *big.Int
}

// GenerateKey generates secp256k1 key pair
func GenerateKey() (*PrivateKey, error) {
	curve := getCurve()

	p, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cannot generate key pair: %w", err)
	}

	return &PrivateKey{
		PublicKey: &PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: new(big.Int).SetBytes(p),
	}, nil
}

// NewPrivateKeyFromHex decodes a big-endian private key from hex and computes
// its public key. It returns an error unless the key is from 1 to n-1, where n
// is the order of secp256k1.
func NewPrivateKeyFromHex(s string) (*PrivateKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cannot decode hex string: %w", err)
	}

	d := new(big.Int).SetBytes(b)
	if !validScalar(d) {
		return nil, fmt.Errorf("invalid private key")
	}

	return NewPrivateKeyFromBytes(d.FillBytes(make([]byte, privateKeyLength))), nil
}

// NewPrivateKeyFromBytes decodes a big-endian private key of any length and
// computes its public key. Unlike NewPrivateKeyFromHex, it cannot return an
// error, so it does not reject a key outside 1 to n-1. Such a key gets the
// public key (0, 0). Encapsulate, ECDH, Decapsulate and Decrypt return an
// error for such a key, and Encrypt for its public key.
func NewPrivateKeyFromBytes(priv []byte) *PrivateKey {
	curve := getCurve()
	d := new(big.Int).SetBytes(priv)

	// crypto/elliptic uses (0, 0) for the point at infinity, and
	// validPublicKey rejects it.
	x, y := new(big.Int), new(big.Int)
	if validScalar(d) {
		// With cgo, ScalarBaseMult panics on more than 32 bytes.
		x, y = curve.ScalarBaseMult(d.FillBytes(make([]byte, privateKeyLength)))
	}

	return &PrivateKey{
		PublicKey: &PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: d,
	}
}

// Bytes returns a private key from 1 to n-1 as 32 big-endian bytes, padded
// with leading zeros.
func (k *PrivateKey) Bytes() []byte {
	b := k.D.Bytes()
	if len(b) < privateKeyLength {
		return zeroPad(b, privateKeyLength)
	}
	return b
}

// Hex returns private key bytes in hex form
func (k *PrivateKey) Hex() string {
	return hex.EncodeToString(k.Bytes())
}

// Encapsulate encapsulates key by using Key Encapsulation Mechanism and returns symmetric key;
// can be safely used as encryption key.
// It returns an error if pub is not a point on secp256k1, or if k is nil,
// outside 1 to n-1 or has no valid public key.
func (k *PrivateKey) Encapsulate(pub *PublicKey) ([]byte, error) {
	return k.encapsulate(pub, false)
}

// encapsulate is Encapsulate, with both points of the key derivation
// compressed if compressed is true.
func (k *PrivateKey) encapsulate(pub *PublicKey, compressed bool) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key is empty")
	}

	if !validPublicKey(pub) {
		return nil, fmt.Errorf("invalid public key")
	}

	if k == nil {
		return nil, fmt.Errorf("private key is empty")
	}

	// The sender's public key goes into the key derivation.
	if !validScalar(k.D) || !validPublicKey(k.PublicKey) {
		return nil, fmt.Errorf("invalid private key")
	}

	return sharedKey(k.PublicKey, sharedPoint(pub, k.D), compressed)
}

// ECDH derives shared secret;
// Must not be used as encryption key, it increases chances to perform successful key restoration attack.
// It returns an error if pub is not a point on secp256k1, or if k is nil or
// outside 1 to n-1.
func (k *PrivateKey) ECDH(pub *PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key is empty")
	}

	if !validPublicKey(pub) {
		return nil, fmt.Errorf("invalid public key")
	}

	if k == nil {
		return nil, fmt.Errorf("private key is empty")
	}

	if !validScalar(k.D) {
		return nil, fmt.Errorf("invalid private key")
	}

	return sharedPoint(pub, k.D).Bytes(true), nil
}

// validScalar reports whether d is from 1 to n-1, where n is the order of
// secp256k1: the range of valid private keys.
func validScalar(d *big.Int) bool {
	return d != nil && d.Sign() > 0 && d.Cmp(getCurve().Params().N) < 0
}

// Equals compares two private keys with constant time (to resist timing attacks)
func (k *PrivateKey) Equals(priv *PrivateKey) bool {
	return subtle.ConstantTimeCompare(k.D.Bytes(), priv.D.Bytes()) == 1
}
