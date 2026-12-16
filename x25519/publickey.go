package x25519

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ecies/go/v2/internal/symmetric"
)

// PublicKey is an X25519 public key: a u-coordinate in the 32-byte encoding of
// RFC 7748. Its zero value is not a valid key.
type PublicKey struct {
	key *ecdh.PublicKey
}

// NewPublicKeyFromHex decodes a 32-byte public key from hex.
func NewPublicKeyFromHex(s string) (*PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cannot decode hex string: %w", err)
	}

	return NewPublicKeyFromBytes(b)
}

// NewPublicKeyFromBytes returns the public key of 32 bytes. It accepts any 32
// bytes, as RFC 7748 does, and returns an error for any other length.
// Encapsulate, Decapsulate, Encrypt and Decrypt return an error for a key
// whose shared point is all zeros.
func NewPublicKeyFromBytes(b []byte) (*PublicKey, error) {
	key, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("cannot parse public key: %w", err)
	}

	return &PublicKey{key: key}, nil
}

// Bytes returns the 32 bytes of the public key as it was given, or nil if k
// is nil or the zero value.
func (k *PublicKey) Bytes() []byte {
	if k == nil || k.key == nil {
		return nil
	}
	return k.key.Bytes()
}

// Hex returns the public key's bytes in hex.
func (k *PublicKey) Hex() string {
	return hex.EncodeToString(k.Bytes())
}

// Equals reports whether k and pub are valid keys with the same 32 bytes,
// comparing them in constant time. X25519 ignores the top bit of a public key,
// so keys that differ only there act the same but are not equal.
func (k *PublicKey) Equals(pub *PublicKey) bool {
	if k == nil || k.key == nil || pub == nil || pub.key == nil {
		return false
	}
	return k.key.Equal(pub.key)
}

// Decapsulate returns the symmetric key that k, the sender's public key,
// shares with priv: HKDF-SHA256 of k's 32 bytes as given followed by the
// shared point, as in eciesjs and eciesrs. For the public key this package
// computes from the sender's private key, that is the key Encapsulate returns
// for the sender's private key and priv's public key. It returns an error if
// k or priv is nil or the zero value, or if the shared point is all zeros,
// which happens when k is a point of low order.
func (k *PublicKey) Decapsulate(priv *PrivateKey) ([]byte, error) {
	if k == nil || k.key == nil {
		return nil, errors.New("invalid public key")
	}

	if priv == nil {
		return nil, errors.New("private key is empty")
	}

	if priv.key == nil {
		return nil, errors.New("invalid private key")
	}

	return sharedKey(k.key, priv.key, k.key)
}

// sharedKey derives the symmetric key from the sender's public key and the
// shared point of priv and pub.
func sharedKey(sender *ecdh.PublicKey, priv *ecdh.PrivateKey, pub *ecdh.PublicKey) ([]byte, error) {
	shared, err := priv.ECDH(pub)
	if err != nil {
		// crypto/ecdh returns an error for X25519 only when the shared
		// point is all zeros.
		return nil, fmt.Errorf("invalid public key: %w", err)
	}

	return symmetric.DeriveKey(bytes.Join([][]byte{sender.Bytes(), shared}, nil))
}
