package eciesgo_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

func TestNewPublicKey(t *testing.T) {
	for _, v := range keyVectors {
		t.Run(v.name, func(t *testing.T) {
			for _, in := range []string{v.compressed, v.uncompressed} {
				fromBytes, err := ecies.NewPublicKeyFromBytes(decodeHex(t, in))
				require.NoError(t, err)

				for _, k := range []*ecies.PublicKey{mustPublicKey(t, in), fromBytes} {
					require.Equal(t, v.compressed, k.Hex(true))
					require.Equal(t, v.uncompressed, k.Hex(false))
					require.Equal(t, decodeHex(t, v.compressed), k.Bytes(true))
					require.Equal(t, decodeHex(t, v.uncompressed), k.Bytes(false))
				}
			}
		})
	}
}

// CI runs this test 100 times, so it sees keys with both parities of y.
func TestPublicKeyDecompression(t *testing.T) {
	privkey, err := ecies.GenerateKey()
	require.NoError(t, err)

	pubkey := mustPublicKey(t, privkey.PublicKey.Hex(true))

	require.True(t, privkey.IsOnCurve(pubkey.X, pubkey.Y))
	require.True(t, pubkey.Equals(privkey.PublicKey))
}

func TestNewPublicKeyFromBytesErrors(t *testing.T) {
	const (
		x = "98afe4f150642cd05cc9d2fa36458ce0a58567daeaf5fde7333ba9b403011140"
		y = "a4e28911fcf83ab1f457a30b4959efc4b9306f514a4c3711a16a80e3b47eb58b"
		// x³ + 7 has no square root mod p for x = 5, so no point has x = 5.
		x5  = "0000000000000000000000000000000000000000000000000000000000000005"
		one = "0000000000000000000000000000000000000000000000000000000000000001"
	)
	tests := []struct {
		name string
		in   string
	}{
		// Empty input used to panic with index out of range.
		{"empty", ""},
		{"unknown prefix", "05" + x + y},
		{"uncompressed, 64 bytes", "04" + x + y[:62]},
		// The on-curve check for uncompressed keys used to compare y with
		// x² + 7, so it accepted points such as (1, 1).
		{"uncompressed, not on the curve", "04" + one + one},
		{"uncompressed, x not below p", "04" + fieldPrimePlus1 + yOfX1},
		{"uncompressed, y not below p", "04" + x + fieldPrime},
		// x = 1 has a point, so only the length makes this input invalid.
		{"compressed, 32 bytes", "02" + strings.Repeat("00", 30) + "01"},
		{"compressed, x not below p", "02" + fieldPrimePlus1},
		{"compressed, no point with this x", "02" + x5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := ecies.NewPublicKeyFromBytes(decodeHex(t, tt.in))
			require.EqualError(t, err, "cannot parse public key")
			require.Nil(t, k)
		})
	}
}

func TestNewPublicKeyFromHexError(t *testing.T) {
	k, err := ecies.NewPublicKeyFromHex("zz")
	require.EqualError(t, err, "cannot decode hex string: encoding/hex: invalid byte: U+007A 'z'")
	require.Nil(t, k)
}

func TestPublicKey_Equals(t *testing.T) {
	v := keyVectors[1]
	k := mustPublicKey(t, v.uncompressed)

	require.True(t, k.Equals(k))
	require.True(t, k.Equals(mustPublicKey(t, v.compressed)))
	require.False(t, k.Equals(mustPublicKey(t, keyVectors[0].uncompressed)))
}

func TestPublicKey_Decapsulate(t *testing.T) {
	for _, v := range sharedKeyVectors {
		t.Run(v.name, func(t *testing.T) {
			a, b := mustPrivateKey(t, v.a), mustPrivateKey(t, v.b)

			key, err := a.PublicKey.Decapsulate(b)
			require.NoError(t, err)
			require.Equal(t, v.encapsulated, hex.EncodeToString(key))
		})
	}
}

func TestPublicKey_DecapsulateErrors(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	type test struct {
		name    string
		pubkey  *ecies.PublicKey
		privkey *ecies.PrivateKey
		wantErr string
	}
	tests := []test{{"nil private key", receiver.PublicKey, nil, "private key is empty"}}
	for _, k := range invalidPublicKeys(t) {
		tests = append(tests, test{k.name, k.pubkey, receiver, "invalid public key"})
	}
	for _, k := range invalidPrivateKeys(t) {
		tests = append(tests, test{k.name, receiver.PublicKey, k.privkey, "invalid private key"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.pubkey.Decapsulate(tt.privkey)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, key)
		})
	}
}
