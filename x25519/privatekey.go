package x25519

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// PrivateKey is an X25519 private key and its public key. Its zero value is
// not a valid key.
type PrivateKey struct {
	// PublicKey is the public key of the private key.
	PublicKey *PublicKey

	key *ecdh.PrivateKey
}

// GenerateKey generates a private key from crypto/rand and computes its public
// key.
func GenerateKey() (*PrivateKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cannot generate key pair: %w", err)
	}

	return newPrivateKey(key), nil
}

// NewPrivateKeyFromHex decodes a 32-byte private key from hex and computes its
// public key.
func NewPrivateKeyFromHex(s string) (*PrivateKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cannot decode hex string: %w", err)
	}

	return NewPrivateKeyFromBytes(b)
}

// NewPrivateKeyFromBytes returns the private key of 32 bytes and computes its
// public key. It accepts any 32 bytes, which X25519 clamps when it uses them
// (RFC 7748, section 5), and returns an error for any other length.
func NewPrivateKeyFromBytes(b []byte) (*PrivateKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("cannot parse private key: %w", err)
	}

	return newPrivateKey(key), nil
}

func newPrivateKey(key *ecdh.PrivateKey) *PrivateKey {
	return &PrivateKey{PublicKey: &PublicKey{key: key.PublicKey()}, key: key}
}

// Bytes returns the 32 bytes of the private key as it was given, before
// X25519 clamps them, or nil if k is nil or the zero value.
func (k *PrivateKey) Bytes() []byte {
	if k == nil || k.key == nil {
		return nil
	}
	return k.key.Bytes()
}

// Hex returns the private key's bytes in hex.
func (k *PrivateKey) Hex() string {
	return hex.EncodeToString(k.Bytes())
}

// Equals reports whether k and priv are valid keys with the same 32 bytes,
// comparing them in constant time. Keys that differ only in the bits X25519
// clamps act the same in X25519 but are not equal.
func (k *PrivateKey) Equals(priv *PrivateKey) bool {
	if k == nil || k.key == nil || priv == nil || priv.key == nil {
		return false
	}
	return k.key.Equal(priv.key)
}

// Encapsulate returns the symmetric key that k, the sender's private key,
// shares with the holder of pub's private key: HKDF-SHA256, with no salt or
// info, of k's public key followed by the shared point, as in eciespy, eciesjs
// and eciesrs. It returns an error if pub or k is nil or the zero value, or if
// the shared point is all zeros, which happens when pub is a point of low
// order.
func (k *PrivateKey) Encapsulate(pub *PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("public key is empty")
	}

	if pub.key == nil {
		return nil, errors.New("invalid public key")
	}

	if k == nil {
		return nil, errors.New("private key is empty")
	}

	if k.key == nil {
		return nil, errors.New("invalid private key")
	}

	return sharedKey(k.key.PublicKey(), k.key, pub.key)
}
