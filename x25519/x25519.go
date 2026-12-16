// Package x25519 implements the Elliptic Curve Integrated Encryption Scheme
// (ECIES) with X25519 key agreement (RFC 7748). Encrypt and Decrypt use the
// ciphertext format of eciespy, eciesjs and eciesrs with X25519 selected:
// elliptic_curve = "x25519" in eciespy, ellipticCurve = "x25519" in eciesjs,
// and EllipticCurve::X25519 in eciesrs 0.3 or the x25519 feature in eciesrs
// 0.2. EncryptWithConfig and DecryptWithConfig take a Config, which can also
// select a 12-byte AES-256-GCM nonce or XChaCha20-Poly1305.
//
// The package has the functions and methods of the root package,
// github.com/ecies/go/v2, with its own key types, without the root's ECDH
// method. It does not import the root package, so it does not build a
// secp256k1 backend.
//
// Every function that agrees a key returns an error for a public key of low
// order, whose shared point with any private key is all zeros, as eciesjs and
// eciesrs 0.2.16 and later do.
//
// Go refuses X25519 in its FIPS 140-only mode (GODEBUG=fips140=only), so
// every function that generates or parses a key returns an error there.
package x25519

import (
	"bytes"
	"errors"

	"github.com/ecies/go/v2/internal/symmetric"
)

// publicKeyLength is the length of an X25519 public key, and so of the
// ephemeral public key in a ciphertext.
const publicKeyLength = 32

// Encrypt encrypts msg to the receiver's public key. The ciphertext is the
// ephemeral public key (32 bytes), the AES-256-GCM nonce (16 bytes) and tag
// (16 bytes), then the encrypted message, which is as long as msg. It returns
// an error if pubkey is nil or the zero value, or if it is a point of low
// order.
//
// Encrypt is EncryptWithConfig with the zero Config.
func Encrypt(pubkey *PublicKey, msg []byte) ([]byte, error) {
	return EncryptWithConfig(pubkey, msg, Config{})
}

// EncryptWithConfig encrypts msg to the receiver's public key with the options
// config selects. The ciphertext is the ephemeral public key (32 bytes), the
// nonce (16 or 12 bytes for AES-256-GCM, 24 for XChaCha20-Poly1305) and the
// tag (16 bytes), then the encrypted message, which is as long as msg. It
// returns an error if config selects no format, and the errors Encrypt
// returns.
func EncryptWithConfig(pubkey *PublicKey, msg []byte, config Config) ([]byte, error) {
	nonceLength, err := config.nonceLength()
	if err != nil {
		return nil, err
	}

	ephemeral, err := GenerateKey()
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.Encapsulate(pubkey)
	if err != nil {
		return nil, err
	}

	sealed, err := symmetric.Encrypt(key, msg, config.algorithm(), nonceLength)
	if err != nil {
		return nil, err
	}

	return bytes.Join([][]byte{ephemeral.PublicKey.Bytes(), sealed}, nil), nil
}

// Decrypt decrypts msg, a ciphertext in the format Encrypt returns, with the
// receiver's private key. It returns an error if privkey is nil or the zero
// value, if msg is too short, if its ephemeral public key is a point of low
// order, or if the AES-256-GCM tag does not match.
//
// Decrypt is DecryptWithConfig with the zero Config.
func Decrypt(privkey *PrivateKey, msg []byte) ([]byte, error) {
	return DecryptWithConfig(privkey, msg, Config{})
}

// DecryptWithConfig decrypts msg, a ciphertext in the format EncryptWithConfig
// returns for config, with the receiver's private key. It returns an error if
// config selects no format, and the errors Decrypt returns, except that the
// tag is checked with the cipher config selects.
func DecryptWithConfig(privkey *PrivateKey, msg []byte, config Config) ([]byte, error) {
	nonceLength, err := config.nonceLength()
	if err != nil {
		return nil, err
	}

	if len(msg) < publicKeyLength+nonceLength+symmetric.TagLength {
		return nil, errors.New("invalid length of message")
	}

	ephemeral, err := NewPublicKeyFromBytes(msg[:publicKeyLength])
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.Decapsulate(privkey)
	if err != nil {
		return nil, err
	}

	return symmetric.Decrypt(key, msg[publicKeyLength:], config.algorithm(), nonceLength)
}
