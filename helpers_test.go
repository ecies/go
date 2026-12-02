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

type namedPublicKey struct {
	name   string
	pubkey *ecies.PublicKey
}

// invalidPublicKeys returns public keys that are not points on secp256k1.
// PublicKey's fields are exported, so callers can build them without a
// parser.
func invalidPublicKeys(t testing.TB) []namedPublicKey {
	t.Helper()
	curve := mustPrivateKey(t, receiverPrivkeyHex).Curve
	one := big.NewInt(1)
	pPlus1 := new(big.Int).SetBytes(decodeHex(t, fieldPrimePlus1))
	y := new(big.Int).SetBytes(decodeHex(t, yOfX1))
	return []namedPublicKey{
		{"public key off the curve", &ecies.PublicKey{Curve: curve, X: one, Y: one}},
		// This used to panic.
		{"zero-value public key", &ecies.PublicKey{}},
		// The on-curve check used to accept these. Without cgo it reduced x
		// and y mod p, so they acted as (1, y) and (1, p-y). With cgo it
		// rejected x = p+1, and the negative y acted as y.
		{"public key with x = p+1", &ecies.PublicKey{Curve: curve, X: pPlus1, Y: y}},
		{"public key with negative y", &ecies.PublicKey{Curve: curve, X: one, Y: new(big.Int).Neg(y)}},
	}
}

type namedPrivateKey struct {
	name    string
	privkey *ecies.PrivateKey
}

// invalidPrivateKeys returns private keys outside 1 to n-1, the range
// NewPrivateKeyFromHex accepts. NewPrivateKeyFromBytes does not check its
// input, and PrivateKey's fields are exported, so callers can build them.
// Each key has a valid public key, so only its D is invalid.
func invalidPrivateKeys(t testing.TB) []namedPrivateKey {
	t.Helper()
	pub := mustPrivateKey(t, receiverPrivkeyHex).PublicKey
	n := new(big.Int).SetBytes(decodeHex(t, curveOrder))
	return []namedPrivateKey{
		// With cgo these two used to panic. Without cgo they returned a key.
		{"private key 0", &ecies.PrivateKey{PublicKey: pub, D: big.NewInt(0)}},
		{"private key n", &ecies.PrivateKey{PublicKey: pub, D: n}},
		// This used to act as private key 1.
		{"private key -1", &ecies.PrivateKey{PublicKey: pub, D: big.NewInt(-1)}},
		// This used to panic.
		{"private key with nil D", &ecies.PrivateKey{PublicKey: pub}},
	}
}

// flipBit returns a copy of b with the lowest bit of b[i] flipped.
func flipBit(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 0x01
	return c
}

// withByte returns a copy of b with b[i] set to v.
func withByte(b []byte, i int, v byte) []byte {
	c := bytes.Clone(b)
	c[i] = v
	return c
}
