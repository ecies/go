package eciesgo_test

import (
	"fmt"
	"math"
	"strconv"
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

// xchachaNonceLength is the nonce length of XChaCha20-Poly1305.
const xchachaNonceLength = 24

// xchachaAuthFailed is the error of a ciphertext that fails authentication
// with XChaCha20-Poly1305.
const xchachaAuthFailed = "cannot decrypt ciphertext: chacha20poly1305: message authentication failed"

var (
	shortNonce             = ecies.Config{SymmetricNonceLength: shortNonceLength}
	ephemeralKeyCompressed = ecies.Config{IsEphemeralKeyCompressed: true}
	hkdfKeyCompressed      = ecies.Config{IsHKDFKeyCompressed: true}
	xchacha                = ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305}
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
		{"XChaCha20-Poly1305", xchacha, ephemeralKeyLength, xchachaNonceLength},
		{
			"XChaCha20-Poly1305, both compressed",
			ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricAlgorithm: ecies.XChaCha20Poly1305},
			compressedKeyLength,
			xchachaNonceLength,
		},
		{
			"XChaCha20-Poly1305, 12-byte AES nonce",
			ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305, SymmetricNonceLength: shortNonceLength},
			ephemeralKeyLength,
			xchachaNonceLength,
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

// Each XChaCha20-Poly1305 ciphertext gets a new random nonce.
// TestEncryptUsesNewEphemeralKeyAndNonce checks the AES-256-GCM nonce of
// Encrypt.
func TestEncryptWithConfigUsesNewXChaChaNonce(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	msg := []byte("helloworld")

	first, err := ecies.EncryptWithConfig(receiver.PublicKey, msg, xchacha)
	require.NoError(t, err)
	second, err := ecies.EncryptWithConfig(receiver.PublicKey, msg, xchacha)
	require.NoError(t, err)

	nonceEnd := ephemeralKeyLength + xchachaNonceLength
	require.NotEqual(t, first[ephemeralKeyLength:nonceEnd], second[ephemeralKeyLength:nonceEnd], "nonce")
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
		name   string
		config ecies.Config
		// The error of Decrypt with the option's ciphertext, and of
		// DecryptWithConfig with the option and Encrypt's ciphertext.
		decryptErr, decryptWithConfigErr string
	}{
		{"12-byte nonce", shortNonce, authFailed, authFailed},
		{"HKDF key compressed", hkdfKeyCompressed, authFailed, authFailed},
		{"ephemeral key compressed", ephemeralKeyCompressed, "cannot parse public key", "cannot parse public key"},
		{"XChaCha20-Poly1305", xchacha, authFailed, xchachaAuthFailed},
	}
	for _, o := range others {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, long, o.config)
		require.NoError(t, err)
		plaintext, err := ecies.Decrypt(receiver, ciphertext)
		require.EqualError(t, err, o.decryptErr, "Decrypt, %s", o.name)
		require.Nil(t, plaintext)

		ciphertext, err = ecies.Encrypt(receiver.PublicKey, long)
		require.NoError(t, err)
		plaintext, err = ecies.DecryptWithConfig(receiver, ciphertext, o.config)
		require.EqualError(t, err, o.decryptWithConfigErr, "DecryptWithConfig, %s", o.name)
		require.Nil(t, plaintext)
	}

	// SymmetricNonceLength selects the AES-256-GCM nonce, so it leaves the
	// format of XChaCha20-Poly1305 unchanged.
	xchachaShortNonce := ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305, SymmetricNonceLength: shortNonceLength}
	for _, pair := range [][2]ecies.Config{{xchacha, xchachaShortNonce}, {xchachaShortNonce, xchacha}} {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, msg, pair[0])
		require.NoError(t, err)
		plaintext, err := ecies.DecryptWithConfig(receiver, ciphertext, pair[1])
		require.NoError(t, err, "encrypted with %+v, decrypted with %+v", pair[0], pair[1])
		require.Equal(t, msg, plaintext)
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
	for _, v := range xchachaCiphertextVectors {
		t.Run("XChaCha20-Poly1305/"+v.name, func(t *testing.T) {
			plaintext, err := ecies.DecryptWithConfig(mustPrivateKey(t, v.privkey), decodeHex(t, v.ciphertext), v.config)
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

	// A ciphertext of "helloworld" with XChaCha20-Poly1305.
	xc := decodeHex(t, xchachaCiphertextVectors[0].ciphertext)
	xcTagStart := ephemeralKeyLength + xchachaNonceLength
	xcMessageStart := xcTagStart + tagLength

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
		{"XChaCha20-Poly1305, shorter than key, nonce and tag", xchacha, xc[:xcMessageStart-1], "invalid length of message"},
		// The last byte of the 24-byte nonce, past the 16 bytes AES-256-GCM
		// would read.
		{"XChaCha20-Poly1305, tampered nonce", xchacha, flipBit(xc, xcTagStart-1), xchachaAuthFailed},
		{"XChaCha20-Poly1305, tampered tag", xchacha, flipBit(xc, xcTagStart), xchachaAuthFailed},
		{"XChaCha20-Poly1305, tampered message", xchacha, flipBit(xc, xcMessageStart), xchachaAuthFailed},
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

	tests := []struct {
		name    string
		config  ecies.Config
		wantErr string
	}{
		{"SymmetricNonceLength -1", ecies.Config{SymmetricNonceLength: -1}, "invalid symmetric nonce length: -1"},
		{"SymmetricNonceLength 8", ecies.Config{SymmetricNonceLength: 8}, "invalid symmetric nonce length: 8"},
		{"SymmetricNonceLength 24", ecies.Config{SymmetricNonceLength: 24}, "invalid symmetric nonce length: 24"},
		// XChaCha20-Poly1305 ignores a nonce length of 16 or 12, but not
		// another one, its own 24 included.
		{
			"XChaCha20-Poly1305, SymmetricNonceLength 24",
			ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305, SymmetricNonceLength: 24},
			"invalid symmetric nonce length: 24",
		},
		{"SymmetricAlgorithm -1", ecies.Config{SymmetricAlgorithm: -1}, "invalid symmetric algorithm: -1"},
		{"SymmetricAlgorithm 2", ecies.Config{SymmetricAlgorithm: 2}, "invalid symmetric algorithm: 2"},
		// 256 is 0, AES256GCM, in its low 8 bits, and math.MinInt is 0 in
		// every bit but its top one, so these catch a conversion of
		// SymmetricAlgorithm that drops high bits.
		{"SymmetricAlgorithm 256", ecies.Config{SymmetricAlgorithm: 256}, "invalid symmetric algorithm: 256"},
		{
			"SymmetricAlgorithm math.MinInt",
			ecies.Config{SymmetricAlgorithm: math.MinInt},
			"invalid symmetric algorithm: " + strconv.Itoa(math.MinInt),
		},
		// The algorithm is checked first.
		{
			"SymmetricAlgorithm 2, SymmetricNonceLength 8",
			ecies.Config{SymmetricAlgorithm: 2, SymmetricNonceLength: 8},
			"invalid symmetric algorithm: 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, pub := range []*ecies.PublicKey{receiver.PublicKey, nil} {
				out, err := ecies.EncryptWithConfig(pub, msg, tt.config)
				require.EqualError(t, err, tt.wantErr, "EncryptWithConfig")
				require.Nil(t, out)
			}
			for _, priv := range []*ecies.PrivateKey{receiver, nil} {
				out, err := ecies.DecryptWithConfig(priv, ciphertext, tt.config)
				require.EqualError(t, err, tt.wantErr, "DecryptWithConfig")
				require.Nil(t, out)
			}
		})
	}
}
