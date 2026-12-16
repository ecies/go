// Package eciesgo implements the Elliptic Curve Integrated Encryption Scheme
// (ECIES) on secp256k1. Encrypt and Decrypt use the ciphertext format of the
// default configuration of eciespy, eciesjs and eciesrs. EncryptWithConfig and
// DecryptWithConfig take a Config, which can also select options those
// libraries support: compressed keys, a 12-byte AES-256-GCM nonce, and
// XChaCha20-Poly1305.
//
// The package github.com/ecies/go/v2/x25519 implements the scheme with X25519
// key agreement.
package eciesgo

import (
	"bytes"
	"fmt"

	"github.com/ecies/go/v2/internal/symmetric"
)

// Byte lengths of keys. The symmetric package gives the lengths of the
// symmetric key, the nonces and the tag.
const (
	privateKeyLength            = 32                     // big-endian, padded with leading zeros
	coordinateLength            = 32                     // each of x and y, big-endian
	compressedPublicKeyLength   = 1 + coordinateLength   // prefix 0x02 or 0x03, then x
	uncompressedPublicKeyLength = 1 + 2*coordinateLength // prefix 0x04, then x and y
)

// Encrypt encrypts msg to the receiver's public key. The ciphertext is the
// ephemeral public key (65 bytes, uncompressed), the AES-256-GCM nonce
// (16 bytes) and tag (16 bytes), then the encrypted message, which is as long
// as msg. It returns an error if pubkey is not a point on secp256k1.
//
// Encrypt is EncryptWithConfig with the zero Config.
func Encrypt(pubkey *PublicKey, msg []byte) ([]byte, error) {
	return EncryptWithConfig(pubkey, msg, Config{})
}

// EncryptWithConfig encrypts msg to the receiver's public key with the options
// config selects. The ciphertext is the ephemeral public key (65 bytes
// uncompressed, or 33 compressed), the nonce (16 or 12 bytes for AES-256-GCM,
// 24 for XChaCha20-Poly1305) and the tag (16 bytes), then the encrypted
// message, which is as long as msg. It returns an error if config selects no
// format, or if pubkey is not a point on secp256k1.
func EncryptWithConfig(pubkey *PublicKey, msg []byte, config Config) ([]byte, error) {
	nonceLength, err := config.nonceLength()
	if err != nil {
		return nil, err
	}

	ephemeral, err := GenerateKey()
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.encapsulate(pubkey, config.IsHKDFKeyCompressed)
	if err != nil {
		return nil, err
	}

	sealed, err := symmetric.Encrypt(key, msg, config.algorithm(), nonceLength)
	if err != nil {
		return nil, err
	}

	return bytes.Join([][]byte{ephemeral.PublicKey.Bytes(config.IsEphemeralKeyCompressed), sealed}, nil), nil
}

// Decrypt decrypts msg, a ciphertext in the format Encrypt returns, with the
// receiver's private key. It returns an error if privkey is nil or outside 1
// to n-1, if msg is too short, if its ephemeral public key is not an
// uncompressed point on secp256k1, or if the AES-256-GCM tag does not match.
//
// Decrypt is DecryptWithConfig with the zero Config.
func Decrypt(privkey *PrivateKey, msg []byte) ([]byte, error) {
	return DecryptWithConfig(privkey, msg, Config{})
}

// DecryptWithConfig decrypts msg, a ciphertext in the format EncryptWithConfig
// returns for config, with the receiver's private key. It returns an error if
// config selects no format, and the errors Decrypt returns, except that the
// ephemeral public key must be compressed when config selects a compressed
// one, and that the tag is checked with the cipher config selects.
func DecryptWithConfig(privkey *PrivateKey, msg []byte, config Config) ([]byte, error) {
	nonceLength, err := config.nonceLength()
	if err != nil {
		return nil, err
	}

	keyLength := config.ephemeralKeyLength()
	if len(msg) < keyLength+nonceLength+symmetric.TagLength {
		return nil, fmt.Errorf("invalid length of message")
	}

	// NewPublicKeyFromBytes parses 65 bytes only as an uncompressed key, and
	// 33 only as a compressed one.
	ephemeral, err := NewPublicKeyFromBytes(msg[:keyLength])
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.decapsulate(privkey, config.IsHKDFKeyCompressed)
	if err != nil {
		return nil, err
	}

	return symmetric.Decrypt(key, msg[keyLength:], config.algorithm(), nonceLength)
}
