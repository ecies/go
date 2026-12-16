package x25519_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ecies/go/v2/x25519"
)

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func mustPrivateKey(t testing.TB, s string) *x25519.PrivateKey {
	t.Helper()
	k, err := x25519.NewPrivateKeyFromHex(s)
	require.NoError(t, err)
	return k
}

func mustPublicKey(t testing.TB, s string) *x25519.PublicKey {
	t.Helper()
	k, err := x25519.NewPublicKeyFromHex(s)
	require.NoError(t, err)
	return k
}
