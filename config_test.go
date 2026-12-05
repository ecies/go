package eciesgo_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

// shortNonceLength is the AES-256-GCM nonce length of
// Config{SymmetricNonceLength: 12}.
const shortNonceLength = 12

var shortNonce = ecies.Config{SymmetricNonceLength: shortNonceLength}

func TestEncryptWithConfigAndDecryptWithConfig(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	configs := []struct {
		name        string
		config      ecies.Config
		nonceLength int
	}{
		{"zero Config", ecies.Config{}, nonceLength},
		{"16-byte nonce", ecies.Config{SymmetricNonceLength: 16}, nonceLength},
		{"12-byte nonce", shortNonce, shortNonceLength},
	}
	for _, c := range configs {
		for _, msg := range []string{"", "helloworld🌍", strings.Repeat("a", 1000)} {
			t.Run(fmt.Sprintf("%s/%d bytes", c.name, len(msg)), func(t *testing.T) {
				ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, []byte(msg), c.config)
				require.NoError(t, err)
				require.Len(t, ciphertext, ephemeralKeyLength+c.nonceLength+tagLength+len(msg))
				require.Equal(t, byte(0x04), ciphertext[0], "the ephemeral public key is uncompressed")

				plaintext, err := ecies.DecryptWithConfig(receiver, ciphertext, c.config)
				require.NoError(t, err)
				require.Equal(t, msg, string(plaintext))
			})
		}
	}
}

// The zero Config and a 16-byte nonce give the format of Encrypt and Decrypt.
// A 12-byte nonce gives another format, which Decrypt cannot read.
func TestConfigFormats(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	msg := []byte("helloworld")

	for _, config := range []ecies.Config{{}, {SymmetricNonceLength: 16}} {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, msg, config)
		require.NoError(t, err)
		plaintext, err := ecies.Decrypt(receiver, ciphertext)
		require.NoError(t, err, "%+v", config)
		require.Equal(t, msg, plaintext)

		ciphertext, err = ecies.Encrypt(receiver.PublicKey, msg)
		require.NoError(t, err)
		plaintext, err = ecies.DecryptWithConfig(receiver, ciphertext, config)
		require.NoError(t, err, "%+v", config)
		require.Equal(t, msg, plaintext)
	}

	ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, msg, shortNonce)
	require.NoError(t, err)
	plaintext, err := ecies.Decrypt(receiver, ciphertext)
	require.EqualError(t, err, authFailed)
	require.Nil(t, plaintext)
}

func TestDecryptWithConfigKnownCiphertexts(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)

	for _, v := range shortNonceCiphertextVectors {
		t.Run("12-byte nonce/"+v.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(receiver, decodeHex(t, v.ciphertext), shortNonce)
			require.NoError(t, err)
			require.Equal(t, v.plaintext, string(plaintext))
		})
	}
	for _, v := range ciphertextVectors {
		t.Run("zero Config/"+v.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(receiver, decodeHex(t, v.ciphertext), ecies.Config{})
			require.NoError(t, err)
			require.Equal(t, v.plaintext, string(plaintext))
		})
	}
}

func TestDecryptWithConfigErrors(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	ciphertext := decodeHex(t, shortNonceCiphertextVectors[0].ciphertext)
	nonceStart := ephemeralKeyLength
	tagStart := nonceStart + shortNonceLength
	messageStart := tagStart + tagLength

	tests := []struct {
		name       string
		ciphertext []byte
		wantErr    string
	}{
		{"shorter than key, nonce and tag", ciphertext[:messageStart-1], "invalid length of message"},
		{"tampered nonce", flipBit(ciphertext, nonceStart), authFailed},
		{"tampered tag", flipBit(ciphertext, tagStart), authFailed},
		{"tampered message", flipBit(ciphertext, messageStart), authFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(receiver, tt.ciphertext, shortNonce)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, plaintext)
		})
	}
}

// EncryptWithConfig and DecryptWithConfig check the Config before the keys.
func TestConfigErrors(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	msg := []byte("helloworld")
	ciphertext := decodeHex(t, ciphertextVectors[0].ciphertext)

	for _, n := range []int{-1, 8, 24} {
		t.Run(fmt.Sprintf("SymmetricNonceLength %d", n), func(t *testing.T) {
			config := ecies.Config{SymmetricNonceLength: n}
			wantErr := fmt.Sprintf("invalid symmetric nonce length: %d", n)

			for _, pub := range []*ecies.PublicKey{receiver.PublicKey, nil} {
				out, err := ecies.EncryptWithConfig(pub, msg, config)
				require.EqualError(t, err, wantErr, "EncryptWithConfig")
				require.Nil(t, out)
			}
			for _, priv := range []*ecies.PrivateKey{receiver, nil} {
				out, err := ecies.DecryptWithConfig(priv, ciphertext, config)
				require.EqualError(t, err, wantErr, "DecryptWithConfig")
				require.Nil(t, out)
			}
		})
	}
}
