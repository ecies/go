package eciesgo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

// symEncrypt encrypts msg with AES-256-GCM under key and a random 16-byte
// nonce. It returns the nonce, the tag and the encrypted message, in that
// order, as eciespy, eciesjs and eciesrs lay them out.
func symEncrypt(key, msg []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cannot create new aes block: %w", err)
	}

	nonce := make([]byte, nonceLength)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("cannot read random bytes for nonce: %w", err)
	}

	aesgcm, err := cipher.NewGCMWithNonceSize(block, nonceLength)
	if err != nil {
		return nil, fmt.Errorf("cannot create aes gcm: %w", err)
	}

	// Seal returns the encrypted message followed by the tag.
	sealed := aesgcm.Seal(nil, nonce, msg, nil)
	encrypted, tag := sealed[:len(msg)], sealed[len(msg):]

	return bytes.Join([][]byte{nonce, tag, encrypted}, nil), nil
}

// symDecrypt decrypts data, laid out as symEncrypt returns it, with
// AES-256-GCM under key. The caller checks that data holds at least the nonce
// and the tag.
func symDecrypt(key, data []byte) ([]byte, error) {
	nonce := data[:nonceLength]
	tag := data[nonceLength : nonceLength+tagLength]
	encrypted := data[nonceLength+tagLength:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cannot create new aes block: %w", err)
	}

	gcm, err := cipher.NewGCMWithNonceSize(block, nonceLength)
	if err != nil {
		return nil, fmt.Errorf("cannot create gcm cipher: %w", err)
	}

	// Open expects the encrypted message followed by the tag.
	plaintext, err := gcm.Open(nil, nonce, bytes.Join([][]byte{encrypted, tag}, nil), nil)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt ciphertext: %w", err)
	}

	return plaintext, nil
}
