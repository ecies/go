// Package symmetric holds the parts of ECIES that are the same on every
// curve: the derivation of the symmetric key by HKDF-SHA256, and the
// authenticated encryption of the message with AES-256-GCM or
// XChaCha20-Poly1305, in the layout of eciespy, eciesjs and eciesrs.
package symmetric

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypt encrypts msg under key with algorithm and a random nonce of
// nonceLength bytes: 16 or 12 for AES-256-GCM, 24 for XChaCha20-Poly1305. It
// returns the nonce, the tag and the encrypted message, in that order, as
// eciespy, eciesjs and eciesrs lay them out.
func Encrypt(key, msg []byte, algorithm Algorithm, nonceLength int) ([]byte, error) {
	var aead cipher.AEAD
	if algorithm == XChaCha20Poly1305 {
		x, err := chacha20poly1305.NewX(key)
		if err != nil {
			return nil, fmt.Errorf("cannot create xchacha20-poly1305: %w", err)
		}
		aead = x
	} else {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("cannot create new aes block: %w", err)
		}

		aead, err = newGCM(block, nonceLength)
		if err != nil {
			return nil, fmt.Errorf("cannot create aes gcm: %w", err)
		}
	}

	// The nonce argument is empty where aead picks the nonce itself.
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("cannot read random bytes for nonce: %w", err)
	}

	// Seal appends to nonce the nonce it picks, if any, then the encrypted
	// message and the tag.
	sealed := aead.Seal(nonce, nonce, msg, nil)
	nonce = sealed[:nonceLength]
	encrypted := sealed[nonceLength : nonceLength+len(msg)]
	tag := sealed[nonceLength+len(msg):]

	return bytes.Join([][]byte{nonce, tag, encrypted}, nil), nil
}

// Decrypt decrypts data, laid out as Encrypt returns it, under key with
// algorithm and a nonce of nonceLength bytes. The caller checks that data
// holds at least the nonce and the tag.
func Decrypt(key, data []byte, algorithm Algorithm, nonceLength int) ([]byte, error) {
	nonce := data[:nonceLength]
	tag := data[nonceLength : nonceLength+TagLength]
	encrypted := data[nonceLength+TagLength:]

	var aead cipher.AEAD
	if algorithm == XChaCha20Poly1305 {
		x, err := chacha20poly1305.NewX(key)
		if err != nil {
			return nil, fmt.Errorf("cannot create xchacha20-poly1305: %w", err)
		}
		aead = x
	} else {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("cannot create new aes block: %w", err)
		}

		aead, err = newGCM(block, nonceLength)
		if err != nil {
			return nil, fmt.Errorf("cannot create gcm cipher: %w", err)
		}
	}

	// Open takes the first NonceSize bytes of the nonce as its nonce argument,
	// and expects the rest of the nonce, the encrypted message and the tag as
	// the ciphertext.
	n := aead.NonceSize()
	plaintext, err := aead.Open(nil, nonce[:n], bytes.Join([][]byte{nonce[n:], encrypted, tag}, nil), nil)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt ciphertext: %w", err)
	}

	return plaintext, nil
}

// newGCM returns AES-GCM for a nonce of nonceLength bytes, 16 or 12.
//
// For 12 bytes it returns the AEAD of cipher.NewGCMWithRandomNonce, the only
// GCM constructor in crypto/cipher that Go's FIPS 140-only mode
// (GODEBUG=fips140=only) allows. Its NonceSize is 0: Seal picks the nonce and
// writes it before the encrypted message, and Open reads it from there. For
// 16 bytes, Seal and Open take the nonce as an argument.
func newGCM(block cipher.Block, nonceLength int) (cipher.AEAD, error) {
	if nonceLength == ShortNonceLength {
		return cipher.NewGCMWithRandomNonce(block)
	}
	return cipher.NewGCMWithNonceSize(block, nonceLength)
}
