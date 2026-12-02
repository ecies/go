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
