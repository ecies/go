package eciesgo_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func mustPrivateKey(t testing.TB, s string) *ecies.PrivateKey {
	t.Helper()
	k, err := ecies.NewPrivateKeyFromHex(s)
	require.NoError(t, err)
	return k
}

func mustPublicKey(t testing.TB, s string) *ecies.PublicKey {
	t.Helper()
	k, err := ecies.NewPublicKeyFromHex(s)
	require.NoError(t, err)
	return k
}

// offCurvePublicKey returns the point (1, 1), which is not on secp256k1.
// PublicKey's fields are exported, so callers can build such a key without
// going through a parser.
func offCurvePublicKey(t testing.TB) *ecies.PublicKey {
	t.Helper()
	return &ecies.PublicKey{
		Curve: mustPrivateKey(t, receiverPrivkeyHex).Curve,
		X:     big.NewInt(1),
		Y:     big.NewInt(1),
	}
}

// flipBit returns a copy of b with the lowest bit of b[i] flipped.
func flipBit(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 0x01
	return c
}
