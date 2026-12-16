package x25519_test

import (
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ecies/go/v2/x25519"
)

func TestConfigErrors(t *testing.T) {
	receiver := mustPrivateKey(t, bobPrivkeyHex)
	msg := []byte("helloworld")
	ciphertext := decodeHex(t, ciphertextVectors[0].ciphertext)

	tests := []struct {
		name    string
		config  x25519.Config
		wantErr string
	}{
		{"SymmetricNonceLength -1", x25519.Config{SymmetricNonceLength: -1}, "invalid symmetric nonce length: -1"},
		{"SymmetricNonceLength 8", x25519.Config{SymmetricNonceLength: 8}, "invalid symmetric nonce length: 8"},
		{"SymmetricNonceLength 24", x25519.Config{SymmetricNonceLength: 24}, "invalid symmetric nonce length: 24"},
		// XChaCha20-Poly1305 ignores a nonce length of 16 or 12, but not
		// another one, its own 24 included.
		{
			"XChaCha20-Poly1305, SymmetricNonceLength 24",
			x25519.Config{SymmetricAlgorithm: x25519.XChaCha20Poly1305, SymmetricNonceLength: 24},
			"invalid symmetric nonce length: 24",
		},
		{"SymmetricAlgorithm -1", x25519.Config{SymmetricAlgorithm: -1}, "invalid symmetric algorithm: -1"},
		{"SymmetricAlgorithm 2", x25519.Config{SymmetricAlgorithm: 2}, "invalid symmetric algorithm: 2"},
		// 256 is 0, AES256GCM, in its low 8 bits, and math.MinInt is 0 in
		// every bit but its top one, so these catch a conversion of
		// SymmetricAlgorithm that drops high bits.
		{"SymmetricAlgorithm 256", x25519.Config{SymmetricAlgorithm: 256}, "invalid symmetric algorithm: 256"},
		{
			"SymmetricAlgorithm math.MinInt",
			x25519.Config{SymmetricAlgorithm: math.MinInt},
			"invalid symmetric algorithm: " + strconv.Itoa(math.MinInt),
		},
		// The algorithm is checked first.
		{
			"SymmetricAlgorithm 2, SymmetricNonceLength 8",
			x25519.Config{SymmetricAlgorithm: 2, SymmetricNonceLength: 8},
			"invalid symmetric algorithm: 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The Config is checked before the keys.
			for _, pub := range []*x25519.PublicKey{receiver.PublicKey, nil} {
				out, err := x25519.EncryptWithConfig(pub, msg, tt.config)
				require.EqualError(t, err, tt.wantErr, "EncryptWithConfig")
				require.Nil(t, out)
			}
			for _, priv := range []*x25519.PrivateKey{receiver, nil} {
				out, err := x25519.DecryptWithConfig(priv, ciphertext, tt.config)
				require.EqualError(t, err, tt.wantErr, "DecryptWithConfig")
				require.Nil(t, out)
			}
		})
	}
}
