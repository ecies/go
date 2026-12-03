package eciesgo

// Tests of unexported code. Every other test file is in package eciesgo_test
// and uses only the exported interface.

import (
	"bytes"
	"encoding/hex"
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
			key, err := kdf(tt.secret)
			require.NoError(t, err)
			require.Equal(t, tt.want, hex.EncodeToString(key))
		})
	}
}

// AES-256-GCM vectors with a 16-byte nonce and no additional data, as Encrypt
// uses it.
func TestSymDecrypt(t *testing.T) {
	tests := []struct {
		name                                  string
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := mustDecodeHex(t, tt.nonce+tt.tag+tt.encrypted)

			plaintext, err := symDecrypt(mustDecodeHex(t, tt.key), data)
			require.NoError(t, err)
			require.Equal(t, tt.plaintext, hex.EncodeToString(plaintext))
		})
	}
}

// symEncrypt picks a random nonce, so its output has no known value.
// TestSymDecrypt pins symDecrypt to the layout eciesjs and eciesrs use, so
// symDecrypt recovering the message pins the layout symEncrypt writes.
func TestSymEncrypt(t *testing.T) {
	key := mustDecodeHex(t, "0000000000000000000000000000000000000000000000000000000000000000")
	tests := []struct{ name, msg string }{
		{"empty", ""},
		{"helloworld", "helloworld"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := symEncrypt(key, []byte(tt.msg))
			require.NoError(t, err)
			require.Len(t, data, 16+16+len(tt.msg)) // nonce, tag, encrypted message

			plaintext, err := symDecrypt(key, data)
			require.NoError(t, err)
			require.Equal(t, tt.msg, string(plaintext))
		})
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
