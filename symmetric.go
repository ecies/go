package eciesgo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

// symEncrypt encrypts msg with AES-256-GCM under key and a random nonce of
// nonceLength bytes, 16 or 12. It returns the nonce, the tag and the encrypted
// message, in that order, as eciespy, eciesjs and eciesrs lay them out.
func symEncrypt(key, msg []byte, nonceLength int) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cannot create new aes block: %w", err)
	}

	aesgcm, err := newGCM(block, nonceLength)
	if err != nil {
		return nil, fmt.Errorf("cannot create aes gcm: %w", err)
	}

	// The nonce argument is empty where aesgcm picks the nonce itself.
	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("cannot read random bytes for nonce: %w", err)
	}

	// Seal appends to nonce the nonce it picks, if any, then the encrypted
	// message and the tag.
	sealed := aesgcm.Seal(nonce, nonce, msg, nil)
	nonce = sealed[:nonceLength]
	encrypted := sealed[nonceLength : nonceLength+len(msg)]
	tag := sealed[nonceLength+len(msg):]

	return bytes.Join([][]byte{nonce, tag, encrypted}, nil), nil
}

// symDecrypt decrypts data, laid out as symEncrypt returns it, with
// AES-256-GCM under key and a nonce of nonceLength bytes. The caller checks
// that data holds at least the nonce and the tag.
func symDecrypt(key, data []byte, nonceLength int) ([]byte, error) {
	nonce := data[:nonceLength]
	tag := data[nonceLength : nonceLength+tagLength]
	encrypted := data[nonceLength+tagLength:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cannot create new aes block: %w", err)
	}

	gcm, err := newGCM(block, nonceLength)
	if err != nil {
		return nil, fmt.Errorf("cannot create gcm cipher: %w", err)
	}

	// Open takes the first NonceSize bytes of the nonce as its nonce argument,
	// and expects the rest of the nonce, the encrypted message and the tag as
	// the ciphertext.
	n := gcm.NonceSize()
	plaintext, err := gcm.Open(nil, nonce[:n], bytes.Join([][]byte{nonce[n:], encrypted, tag}, nil), nil)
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
	if nonceLength == shortNonceLength {
		return cipher.NewGCMWithRandomNonce(block)
	}
	return cipher.NewGCMWithNonceSize(block, nonceLength)
}
