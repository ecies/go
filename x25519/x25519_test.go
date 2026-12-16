package x25519_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ecies/go/v2/x25519"
)

// A ciphertext is the 32-byte ephemeral public key, the nonce, the 16-byte
// tag and the encrypted message. TestDecryptKnownCiphertexts pins Decrypt to
// that layout, so Decrypt recovering the message pins the layout Encrypt
// writes.
func TestEncryptWithConfig(t *testing.T) {
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	configs := []struct {
		name        string
		config      x25519.Config
		nonceLength int
	}{
		{"zero Config", x25519.Config{}, 16},
		{"SymmetricNonceLength 16", x25519.Config{SymmetricNonceLength: 16}, 16},
		{"SymmetricNonceLength 12", shortNonce, 12},
		{"XChaCha20-Poly1305", xchacha, 24},
		{
			"XChaCha20-Poly1305, SymmetricNonceLength 12",
			x25519.Config{SymmetricAlgorithm: x25519.XChaCha20Poly1305, SymmetricNonceLength: 12},
			24,
		},
	}
	for _, c := range configs {
		for _, msg := range []string{"", "hello world🌍"} {
			t.Run(fmt.Sprintf("%s, %d-byte message", c.name, len(msg)), func(t *testing.T) {
				ciphertext, err := x25519.EncryptWithConfig(receiver.PublicKey, []byte(msg), c.config)
				require.NoError(t, err)
				require.Len(t, ciphertext, 32+c.nonceLength+16+len(msg))

				plaintext, err := x25519.DecryptWithConfig(receiver, ciphertext, c.config)
				require.NoError(t, err)
				require.Equal(t, msg, string(plaintext))
			})
		}
	}
}

// Encrypt uses the zero Config, and a new ephemeral key for each ciphertext.
func TestEncrypt(t *testing.T) {
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	msg := []byte("hello world🌍")

	first, err := x25519.Encrypt(receiver.PublicKey, msg)
	require.NoError(t, err)
	require.Len(t, first, 32+16+16+len(msg))
	second, err := x25519.Encrypt(receiver.PublicKey, msg)
	require.NoError(t, err)
	require.NotEqual(t, first[:32], second[:32], "ephemeral public keys")

	for _, ciphertext := range [][]byte{first, second} {
		plaintext, err := x25519.DecryptWithConfig(receiver, ciphertext, x25519.Config{})
		require.NoError(t, err)
		require.Equal(t, msg, plaintext)
	}
}

// A public key of low order parses, as RFC 7748 asks, but every function that
// uses it in a key agreement returns an error, as a receiver's key and as the
// ephemeral key of a ciphertext.
func TestLowOrderPublicKeys(t *testing.T) {
	const wantErr = "invalid public key: crypto/ecdh: bad X25519 remote ECDH input: low order point"
	sender := mustPrivateKey(t, alicePrivkeyHex)
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	valid := decodeHex(t, ciphertextVectors[0].ciphertext)

	for _, k := range lowOrderPublicKeys {
		t.Run(k.name, func(t *testing.T) {
			pub := mustPublicKey(t, k.hex)

			ciphertext, err := x25519.Encrypt(pub, []byte("hello world🌍"))
			require.EqualError(t, err, wantErr, "Encrypt")
			require.Nil(t, ciphertext)

			key, err := sender.Encapsulate(pub)
			require.EqualError(t, err, wantErr, "Encapsulate")
			require.Nil(t, key)

			key, err = pub.Decapsulate(receiver)
			require.EqualError(t, err, wantErr, "Decapsulate")
			require.Nil(t, key)

			// A valid ciphertext to receiver with the ephemeral key replaced.
			tampered := append(decodeHex(t, k.hex), valid[32:]...)
			plaintext, err := x25519.Decrypt(receiver, tampered)
			require.EqualError(t, err, wantErr, "Decrypt")
			require.Nil(t, plaintext)
		})
	}
}

func TestEncryptErrors(t *testing.T) {
	tests := []struct {
		name    string
		pubkey  *x25519.PublicKey
		wantErr string
	}{
		{"nil public key", nil, "public key is empty"},
		{"zero-value public key", &x25519.PublicKey{}, "invalid public key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, err := x25519.Encrypt(tt.pubkey, []byte("hello world🌍"))
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, ciphertext)
		})
	}
}

func TestDecryptErrors(t *testing.T) {
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	valid := decodeHex(t, ciphertextVectors[0].ciphertext)

	flip := func(i int) []byte {
		b := append([]byte(nil), valid...)
		b[i] ^= 1
		return b
	}
	tests := []struct {
		name       string
		privkey    *x25519.PrivateKey
		ciphertext []byte
		wantErr    string
	}{
		{"nil private key", nil, valid, "private key is empty"},
		{"zero-value private key", &x25519.PrivateKey{}, valid, "invalid private key"},
		{"another private key", mustPrivateKey(t, alicePrivkeyHex), valid, "cannot decrypt ciphertext: cipher: message authentication failed"},
		{"ephemeral public key changed", receiver, flip(0), "cannot decrypt ciphertext: cipher: message authentication failed"},
		{"nonce changed", receiver, flip(32), "cannot decrypt ciphertext: cipher: message authentication failed"},
		{"tag changed", receiver, flip(32 + 16), "cannot decrypt ciphertext: cipher: message authentication failed"},
		{"encrypted message changed", receiver, flip(len(valid) - 1), "cannot decrypt ciphertext: cipher: message authentication failed"},
		// The length is checked before the key.
		{"nil private key, empty ciphertext", nil, nil, "invalid length of message"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := x25519.Decrypt(tt.privkey, tt.ciphertext)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, plaintext)
		})
	}
}

// A ciphertext holds at least the 32-byte ephemeral public key, the nonce and
// the 16-byte tag. Every shorter message is refused, and one of exactly that
// length, the ciphertext of an empty message, is not.
func TestDecryptShortMessages(t *testing.T) {
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	configs := []struct {
		name        string
		config      x25519.Config
		nonceLength int
	}{
		{"zero Config", x25519.Config{}, 16},
		{"SymmetricNonceLength 12", shortNonce, 12},
		{"XChaCha20-Poly1305", xchacha, 24},
	}
	for _, c := range configs {
		t.Run(c.name, func(t *testing.T) {
			empty, err := x25519.EncryptWithConfig(receiver.PublicKey, nil, c.config)
			require.NoError(t, err)
			require.Len(t, empty, 32+c.nonceLength+16)

			for n := range len(empty) {
				plaintext, err := x25519.DecryptWithConfig(receiver, empty[:n], c.config)
				require.EqualError(t, err, "invalid length of message", "%d bytes", n)
				require.Nil(t, plaintext)
			}

			plaintext, err := x25519.DecryptWithConfig(receiver, empty, c.config)
			require.NoError(t, err)
			require.Empty(t, plaintext)
		})
	}
}

func TestDecryptKnownCiphertexts(t *testing.T) {
	for _, v := range ciphertextVectors {
		t.Run(v.name, func(t *testing.T) {
			receiver := mustPrivateKey(t, v.privkey)
			ciphertext := decodeHex(t, v.ciphertext)

			plaintext, err := x25519.DecryptWithConfig(receiver, ciphertext, v.config)
			require.NoError(t, err)
			require.Equal(t, v.plaintext, string(plaintext))

			if v.config == (x25519.Config{}) {
				plaintext, err := x25519.Decrypt(receiver, ciphertext)
				require.NoError(t, err)
				require.Equal(t, v.plaintext, string(plaintext), "Decrypt")
			}
		})
	}
}
