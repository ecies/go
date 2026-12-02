package eciesgo

import (
	"bytes"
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

// NewPrivateKeyFromBytes decodes a big-endian private key and computes its
// public key. Unlike NewPrivateKeyFromHex, it does not check that the key is
// from 1 to n-1; Encapsulate, ECDH and Decapsulate return an error for a key
// outside that range.
func NewPrivateKeyFromBytes(priv []byte) *PrivateKey {
	curve := getCurve()
	x, y := curve.ScalarBaseMult(priv)

	return &PrivateKey{
		PublicKey: &PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: new(big.Int).SetBytes(priv),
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
// It returns an error if pub is not a point on secp256k1, or if k is outside
// 1 to n-1 or has no valid public key.
func (k *PrivateKey) Encapsulate(pub *PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key is empty")
	}

	if !validPublicKey(pub) {
		return nil, fmt.Errorf("invalid public key")
	}

	// The sender's public key goes into the key derivation.
	if !validScalar(k.D) || !validPublicKey(k.PublicKey) {
		return nil, fmt.Errorf("invalid private key")
	}

	curve := getCurve()
	var secret bytes.Buffer
	secret.Write(k.PublicKey.Bytes(false))

	sx, sy := curve.ScalarMult(pub.X, pub.Y, k.D.Bytes())
	secret.Write([]byte{0x04})

	// Sometimes shared secret coordinates are less than 32 bytes; Big Endian
	l := len(curve.Params().P.Bytes())
	secret.Write(zeroPad(sx.Bytes(), l))
	secret.Write(zeroPad(sy.Bytes(), l))

	return kdf(secret.Bytes())
}

// ECDH derives shared secret;
// Must not be used as encryption key, it increases chances to perform successful key restoration attack.
// It returns an error if pub is not a point on secp256k1, or if k is outside
// 1 to n-1.
func (k *PrivateKey) ECDH(pub *PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key is empty")
	}

	if !validPublicKey(pub) {
		return nil, fmt.Errorf("invalid public key")
	}

	if !validScalar(k.D) {
		return nil, fmt.Errorf("invalid private key")
	}

	// Shared secret generation
	curve := getCurve()
	sx, sy := curve.ScalarMult(pub.X, pub.Y, k.D.Bytes())

	var ss []byte
	if sy.Bit(0) != 0 { // If odd
		ss = append(ss, 0x03)
	} else { // If even
		ss = append(ss, 0x02)
	}

	// Sometimes shared secret is less than 32 bytes; Big Endian
	l := len(curve.Params().P.Bytes())
	for i := 0; i < l-len(sx.Bytes()); i++ {
		ss = append(ss, 0x00)
	}

	return append(ss, sx.Bytes()...), nil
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
