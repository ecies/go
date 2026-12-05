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

// compressedKeyLength is the length of the ephemeral public key of
// Config{IsEphemeralKeyCompressed: true}.
const compressedKeyLength = 33

var (
	shortNonce             = ecies.Config{SymmetricNonceLength: shortNonceLength}
	ephemeralKeyCompressed = ecies.Config{IsEphemeralKeyCompressed: true}
	hkdfKeyCompressed      = ecies.Config{IsHKDFKeyCompressed: true}
)

func TestEncryptWithConfigAndDecryptWithConfig(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	// The first byte of an uncompressed public key is 0x04, and of a
	// compressed one 0x02 or 0x03.
	prefixes := map[int][]byte{ephemeralKeyLength: {0x04}, compressedKeyLength: {0x02, 0x03}}
	configs := []struct {
		name               string
		config             ecies.Config
		ephemeralKeyLength int
		nonceLength        int
	}{
		{"zero Config", ecies.Config{}, ephemeralKeyLength, nonceLength},
		{"16-byte nonce", ecies.Config{SymmetricNonceLength: 16}, ephemeralKeyLength, nonceLength},
		{"12-byte nonce", shortNonce, ephemeralKeyLength, shortNonceLength},
		{"ephemeral key compressed", ephemeralKeyCompressed, compressedKeyLength, nonceLength},
		{"HKDF key compressed", hkdfKeyCompressed, ephemeralKeyLength, nonceLength},
		{
			"both compressed, 12-byte nonce",
			ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricNonceLength: shortNonceLength},
			compressedKeyLength,
			shortNonceLength,
		},
	}
	for _, c := range configs {
		for _, msg := range []string{"", "helloworld🌍", strings.Repeat("a", 1000)} {
			t.Run(fmt.Sprintf("%s/%d bytes", c.name, len(msg)), func(t *testing.T) {
				ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, []byte(msg), c.config)
				require.NoError(t, err)
				require.Len(t, ciphertext, c.ephemeralKeyLength+c.nonceLength+tagLength+len(msg))
				require.Contains(t, prefixes[c.ephemeralKeyLength], ciphertext[0], "prefix of the ephemeral public key")

				plaintext, err := ecies.DecryptWithConfig(receiver, ciphertext, c.config)
				require.NoError(t, err)
				require.Equal(t, msg, string(plaintext))
			})
		}
	}
}

// The zero Config and a 16-byte nonce select the options of Encrypt and
// Decrypt. Each other option changes the format or the key derivation: Decrypt
// cannot read its ciphertexts, and DecryptWithConfig with that option cannot
// read those of Encrypt.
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

	// The message is long enough that a 33-byte ephemeral key, read as 65
	// bytes, still leaves room for the nonce and the tag.
	long := []byte(strings.Repeat("a", 100))
	others := []struct {
		name    string
		config  ecies.Config
		wantErr string
	}{
		{"12-byte nonce", shortNonce, authFailed},
		{"HKDF key compressed", hkdfKeyCompressed, authFailed},
		{"ephemeral key compressed", ephemeralKeyCompressed, "cannot parse public key"},
	}
	for _, o := range others {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, long, o.config)
		require.NoError(t, err)
		plaintext, err := ecies.Decrypt(receiver, ciphertext)
		require.EqualError(t, err, o.wantErr, "Decrypt, %s", o.name)
		require.Nil(t, plaintext)

		ciphertext, err = ecies.Encrypt(receiver.PublicKey, long)
		require.NoError(t, err)
		plaintext, err = ecies.DecryptWithConfig(receiver, ciphertext, o.config)
		require.EqualError(t, err, o.wantErr, "DecryptWithConfig, %s", o.name)
		require.Nil(t, plaintext)
	}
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
	for _, v := range compressedKeyCiphertextVectors {
		t.Run(v.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(receiver, decodeHex(t, v.ciphertext), v.config)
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

	// The ciphertext of an empty message, with a compressed ephemeral key.
	compressed := decodeHex(t, compressedKeyCiphertextVectors[1].ciphertext)

	tests := []struct {
		name       string
		config     ecies.Config
		ciphertext []byte
		wantErr    string
	}{
		{"shorter than key, nonce and tag", shortNonce, ciphertext[:messageStart-1], "invalid length of message"},
		{"tampered nonce", shortNonce, flipBit(ciphertext, nonceStart), authFailed},
		{"tampered tag", shortNonce, flipBit(ciphertext, tagStart), authFailed},
		{"tampered message", shortNonce, flipBit(ciphertext, messageStart), authFailed},
		{
			"shorter than compressed key, nonce and tag",
			ephemeralKeyCompressed,
			compressed[:compressedKeyLength+nonceLength+tagLength-1],
			"invalid length of message",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(receiver, tt.ciphertext, tt.config)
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
