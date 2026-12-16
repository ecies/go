package symmetric

// Known-answer tests of the key derivation and of Decrypt, and a round trip
// through Encrypt, on secrets and symmetric keys the tests choose. The root
// package's exported functions take neither: they derive the symmetric key by
// HKDF from the sender's public key and the shared point.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKDF(t *testing.T) {
	tests := []struct {
		name   string
		secret []byte
		want   string
	}{
		// The HKDF-SHA256 test in eciesrs, src/symmetric/hash.rs.
		{"eciesrs", []byte("secret"), "2f34e5ff91ec85d53ca9b543683174d0cf550b60d5f52b24c97b386cfcf6cbbf"},
		// RFC 5869 Appendix A.3 (no salt, no info), first 32 bytes of the
		// output. eciesjs tests/utils/hash.test.ts uses the same vector.
		{"RFC 5869 A.3", bytes.Repeat([]byte{0x0b}, 22), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := DeriveKey(tt.secret)
			require.NoError(t, err)
			require.Equal(t, tt.want, hex.EncodeToString(key))
		})
	}
}

// Vectors with no additional data for AES-256-GCM with a 16-byte nonce (the
// default), AES-256-GCM with a 12-byte nonce, and XChaCha20-Poly1305. Each
// vector's nonce sets the nonce length.
func TestSymDecrypt(t *testing.T) {
	tests := []struct {
		name                                  string
		algorithm                             Algorithm
		key, nonce, tag, encrypted, plaintext string // hex
	}{
		// eciesrs, test_aes_known_key in src/symmetric/mod.rs.
		{
			name:      "eciesrs",
			key:       "0000000000000000000000000000000000000000000000000000000000000000",
			nonce:     "f3e1ba810d2c8900b11312b7c725565f",
			tag:       "ec3b71e17c11dbe31484da9450edcf6c",
			encrypted: "02d2ffed93b856f148b9",
			plaintext: "68656c6c6f776f726c64", // "helloworld"
		},
		// Wycheproof testvectors_v1/aes_gcm_test.json, tcId 240. eciesjs
		// tests/utils/symmetric.known.test.ts uses the same vector.
		{
			name:      "Wycheproof 240",
			key:       "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f",
			nonce:     "5c2ea9b695fcf6e264b96074d6bfa572",
			tag:       "d5808a1bd11a01129bf3c6919aff2339",
			encrypted: "28e1c5232f4ee8161dbe4c036309e0b3254e9212bef0a93431ce5e5604c8f6a73c18a3183018b770",
			plaintext: "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
		},
		// Wycheproof tcId 254: an empty message, so the data is only the
		// nonce and the tag.
		{
			name:      "Wycheproof 254",
			key:       "b4cd11db0b3e0b9b34eafd9fe027746976379155e76116afde1b96d21298e34f",
			nonce:     "00c49f4ebb07393f07ebc3825f7b0830",
			tag:       "306fe8c9645cc849823e333a685b90b2",
			encrypted: "",
			plaintext: "",
		},
		// eciesrs 0.2.15, test_aes_known_key with the aes-short-nonce feature.
		{
			name:      "eciesrs, 12-byte nonce",
			key:       "0000000000000000000000000000000000000000000000000000000000000000",
			nonce:     "000000000000000000000000",
			tag:       "530f8afbc74536b9a963b4f1c4cb738b",
			encrypted: "",
			plaintext: "",
		},
		// Wycheproof tcId 94. eciesjs uses it for its 12-byte nonce.
		{
			name:      "Wycheproof 94",
			key:       "cc56b680552eb75008f5484b4cb803fa5063ebd6eab91f6ab6aef4916a766273",
			nonce:     "99e23ec48985bccdeeab60f1",
			tag:       "633c1e9703ef744ffffb40edf9d14355",
			encrypted: "06",
			plaintext: "2a",
		},
		{
			name:      "Wycheproof 97",
			key:       "59d4eafb4de0cfc7d3db99a8f54b15d7b39f0acc8da69763b019c1699f87674a",
			nonce:     "2fcb1b38a99e71b84740ad9b",
			tag:       "28752c20153092818faba2a334640d6e",
			encrypted: "f58c16690122d75356907fd96b570fca",
			plaintext: "549b365af913f3b081131ccb6b825588",
		},
		// eciesrs 0.2.15, test_xchacha20_known_key in src/symmetric/mod.rs.
		{
			name:      "eciesrs, XChaCha20-Poly1305",
			algorithm: XChaCha20Poly1305,
			key:       "27bd6ec46292a3b421cdaf8a3f0ca759cbc67bcbe7c5855aa0d1e0700fd0e828",
			nonce:     "fbd5dd10431af533c403d6f4fa629931e5f31872d2f7e7b6",
			tag:       "5b5ccc27324af03b7ca92dd067ad6eb5",
			encrypted: "aa0664f3c00a09d098bf",
			plaintext: "68656c6c6f776f726c64", // "helloworld"
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nonce := mustDecodeHex(t, tt.nonce)
			data := mustDecodeHex(t, tt.nonce+tt.tag+tt.encrypted)

			plaintext, err := Decrypt(mustDecodeHex(t, tt.key), data, tt.algorithm, len(nonce))
			require.NoError(t, err)
			require.Equal(t, tt.plaintext, hex.EncodeToString(plaintext))
		})
	}
}

// Encrypt picks a random nonce, so its output has no known value.
// TestSymDecrypt pins Decrypt to the layout eciesjs and eciesrs use, so
// Decrypt recovering the message pins the layout Encrypt writes.
func TestSymEncrypt(t *testing.T) {
	key := mustDecodeHex(t, "0000000000000000000000000000000000000000000000000000000000000000")
	tests := []struct{ name, msg string }{
		{"empty", ""},
		{"helloworld", "helloworld"},
	}
	ciphers := []struct {
		name        string
		algorithm   Algorithm
		nonceLength int
	}{
		{"16-byte nonce", AES256GCM, 16},
		{"12-byte nonce", AES256GCM, 12},
		{"XChaCha20-Poly1305", XChaCha20Poly1305, 24},
	}
	for _, c := range ciphers {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/%s", c.name, tt.name), func(t *testing.T) {
				data, err := Encrypt(key, []byte(tt.msg), c.algorithm, c.nonceLength)
				require.NoError(t, err)
				require.Len(t, data, c.nonceLength+16+len(tt.msg)) // nonce, tag, encrypted message

				plaintext, err := Decrypt(key, data, c.algorithm, c.nonceLength)
				require.NoError(t, err)
				require.Equal(t, tt.msg, string(plaintext))
			})
		}
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
