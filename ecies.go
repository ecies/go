// Package eciesgo implements the Elliptic Curve Integrated Encryption Scheme
// (ECIES) on secp256k1. Its ciphertexts match the default configuration of
// eciespy, eciesjs and eciesrs.
package eciesgo

import (
	"bytes"
	"fmt"
)

// Byte lengths of keys and of the parts of a ciphertext.
const (
	privateKeyLength            = 32                     // big-endian, padded with leading zeros
	coordinateLength            = 32                     // each of x and y, big-endian
	compressedPublicKeyLength   = 1 + coordinateLength   // prefix 0x02 or 0x03, then x
	uncompressedPublicKeyLength = 1 + 2*coordinateLength // prefix 0x04, then x and y
	symmetricKeyLength          = 32                     // AES-256 key, derived by HKDF-SHA256
	nonceLength                 = 16                     // AES-256-GCM nonce
	tagLength                   = 16                     // AES-256-GCM authentication tag
)

// Encrypt encrypts msg to the receiver's public key. The ciphertext is the
// ephemeral public key (65 bytes, uncompressed), the AES-256-GCM nonce
// (16 bytes) and tag (16 bytes), then the encrypted message, which is as long
// as msg. It returns an error if pubkey is not a point on secp256k1.
func Encrypt(pubkey *PublicKey, msg []byte) ([]byte, error) {
	ephemeral, err := GenerateKey()
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.Encapsulate(pubkey)
	if err != nil {
		return nil, err
	}

	sealed, err := symEncrypt(key, msg)
	if err != nil {
		return nil, err
	}

	return bytes.Join([][]byte{ephemeral.PublicKey.Bytes(false), sealed}, nil), nil
}

// Decrypt decrypts msg, a ciphertext in the format Encrypt returns, with the
// receiver's private key. It returns an error if privkey is nil or outside 1
// to n-1, if msg is too short, if its ephemeral public key is not an
// uncompressed point on secp256k1, or if the AES-256-GCM tag does not match.
func Decrypt(privkey *PrivateKey, msg []byte) ([]byte, error) {
	if len(msg) < uncompressedPublicKeyLength+nonceLength+tagLength {
		return nil, fmt.Errorf("invalid length of message")
	}

	ephemeral, err := NewPublicKeyFromBytes(msg[:uncompressedPublicKeyLength])
	if err != nil {
		return nil, err
	}

	key, err := ephemeral.Decapsulate(privkey)
	if err != nil {
		return nil, err
	}

	return symDecrypt(key, msg[uncompressedPublicKeyLength:])
}
