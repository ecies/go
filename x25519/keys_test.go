package x25519_test

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ecies/go/v2/x25519"
)

// The public key of a private key, and both keys' bytes as given: X25519
// clamps a private key when it uses it, but Bytes and Hex return it unclamped,
// as eciesjs and eciesrs do.
func TestNewPrivateKeyFromHex(t *testing.T) {
	tests := []struct{ name, privkey, pubkey string }{
		{"Alice", alicePrivkeyHex, alicePubkeyHex},
		{"Bob", bobPrivkeyHex, bobPubkeyHex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := x25519.NewPrivateKeyFromHex(tt.privkey)
			require.NoError(t, err)
			require.Equal(t, tt.privkey, k.Hex())
			require.Equal(t, decodeHex(t, tt.privkey), k.Bytes())
			require.Equal(t, tt.pubkey, k.PublicKey.Hex())
			require.Equal(t, decodeHex(t, tt.pubkey), k.PublicKey.Bytes())
		})
	}
}

func TestGenerateKey(t *testing.T) {
	first, err := x25519.GenerateKey()
	require.NoError(t, err)
	second, err := x25519.GenerateKey()
	require.NoError(t, err)
	require.False(t, first.Equals(second))
	require.False(t, first.PublicKey.Equals(second.PublicKey))

	require.Len(t, first.Bytes(), 32)
	require.Len(t, first.PublicKey.Bytes(), 32)
	again, err := x25519.NewPrivateKeyFromBytes(first.Bytes())
	require.NoError(t, err)
	require.True(t, first.Equals(again))
	require.True(t, first.PublicKey.Equals(again.PublicKey))
}

// Equals compares the 32 bytes as given, so a key equals another parsed from
// the same bytes, and nil and zero-value keys equal no key, themselves
// included.
func TestEquals(t *testing.T) {
	alice := mustPrivateKey(t, alicePrivkeyHex)
	bob := mustPrivateKey(t, bobPrivkeyHex)

	require.True(t, alice.Equals(mustPrivateKey(t, alicePrivkeyHex)))
	require.False(t, alice.Equals(bob))
	require.True(t, alice.PublicKey.Equals(mustPublicKey(t, alicePubkeyHex)))
	require.False(t, alice.PublicKey.Equals(bob.PublicKey))

	// Alice's private key with the low 3 bits of its first byte cleared, as
	// X25519 clamps them: the same public key, but other bytes.
	clamped := mustPrivateKey(t, "70"+alicePrivkeyHex[2:])
	require.True(t, alice.PublicKey.Equals(clamped.PublicKey))
	require.False(t, alice.Equals(clamped))

	// Bob's public key with its top bit set, which X25519 ignores: other
	// bytes, but Alice derives the same symmetric key with it, as in eciesjs.
	topBit := mustPublicKey(t, bobPubkeyHex[:62]+"cf")
	require.False(t, bob.PublicKey.Equals(topBit))
	key, err := alice.Encapsulate(topBit)
	require.NoError(t, err)
	require.Equal(t, aliceToBobKeyHex, hex.EncodeToString(key))

	// Alice's public key with its top bit set, as a ciphertext's ephemeral
	// key: the key derivation takes the sender's bytes as given, so Bob
	// derives another symmetric key, the one eciesjs 0.5.2 derives.
	key, err = mustPublicKey(t, alicePubkeyHex[:62]+"ea").Decapsulate(bob)
	require.NoError(t, err)
	require.Equal(t, "a048ed375ecf401900ee182bccb374ef8b11c7a4c2f5fc442c8f2bfa19396d62", hex.EncodeToString(key))

	for _, priv := range []*x25519.PrivateKey{nil, {}} {
		require.False(t, alice.Equals(priv))
		require.False(t, priv.Equals(alice))
		require.False(t, priv.Equals(priv))
	}
	for _, pub := range []*x25519.PublicKey{nil, {}} {
		require.False(t, alice.PublicKey.Equals(pub))
		require.False(t, pub.Equals(alice.PublicKey))
		require.False(t, pub.Equals(pub))
	}
}

// Keys are exactly 32 bytes, as in eciesjs and eciesrs.
func TestNewKeyErrors(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		t.Run(fmt.Sprintf("%d bytes", n), func(t *testing.T) {
			priv, err := x25519.NewPrivateKeyFromBytes(make([]byte, n))
			require.EqualError(t, err, "cannot parse private key: crypto/ecdh: invalid private key size")
			require.Nil(t, priv)

			priv, err = x25519.NewPrivateKeyFromHex(strings.Repeat("00", n))
			require.EqualError(t, err, "cannot parse private key: crypto/ecdh: invalid private key size")
			require.Nil(t, priv)

			pub, err := x25519.NewPublicKeyFromBytes(make([]byte, n))
			require.EqualError(t, err, "cannot parse public key: crypto/ecdh: invalid public key")
			require.Nil(t, pub)

			pub, err = x25519.NewPublicKeyFromHex(strings.Repeat("00", n))
			require.EqualError(t, err, "cannot parse public key: crypto/ecdh: invalid public key")
			require.Nil(t, pub)
		})
	}

	for _, s := range []struct{ name, hex, wantErr string }{
		{"odd length", alicePrivkeyHex[1:], "cannot decode hex string: encoding/hex: odd length hex string"},
		{"not hex", "zz" + alicePrivkeyHex[2:], "cannot decode hex string: encoding/hex: invalid byte: U+007A 'z'"},
	} {
		t.Run(s.name, func(t *testing.T) {
			priv, err := x25519.NewPrivateKeyFromHex(s.hex)
			require.EqualError(t, err, s.wantErr)
			require.Nil(t, priv)

			pub, err := x25519.NewPublicKeyFromHex(s.hex)
			require.EqualError(t, err, s.wantErr)
			require.Nil(t, pub)
		})
	}
}

// Nil and zero-value keys give errors, not panics, and checks run in the order
// of the root package's: the public key first, then the private key.
func TestEncapsulateDecapsulateErrors(t *testing.T) {
	alice := mustPrivateKey(t, alicePrivkeyHex)
	bob := mustPrivateKey(t, bobPrivkeyHex)

	encapsulate := []struct {
		name    string
		priv    *x25519.PrivateKey
		pub     *x25519.PublicKey
		wantErr string
	}{
		{"nil public key", alice, nil, "public key is empty"},
		{"zero-value public key", alice, &x25519.PublicKey{}, "invalid public key"},
		{"nil private key", nil, bob.PublicKey, "private key is empty"},
		{"zero-value private key", &x25519.PrivateKey{}, bob.PublicKey, "invalid private key"},
		{"nil private key and nil public key", nil, nil, "public key is empty"},
		{"nil private key and zero-value public key", nil, &x25519.PublicKey{}, "invalid public key"},
	}
	for _, tt := range encapsulate {
		t.Run("Encapsulate, "+tt.name, func(t *testing.T) {
			key, err := tt.priv.Encapsulate(tt.pub)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, key)
		})
	}

	decapsulate := []struct {
		name    string
		pub     *x25519.PublicKey
		priv    *x25519.PrivateKey
		wantErr string
	}{
		{"nil public key", nil, bob, "invalid public key"},
		{"zero-value public key", &x25519.PublicKey{}, bob, "invalid public key"},
		{"nil private key", alice.PublicKey, nil, "private key is empty"},
		{"zero-value private key", alice.PublicKey, &x25519.PrivateKey{}, "invalid private key"},
		{"nil public key and nil private key", nil, nil, "invalid public key"},
		{"zero-value public key and nil private key", &x25519.PublicKey{}, nil, "invalid public key"},
	}
	for _, tt := range decapsulate {
		t.Run("Decapsulate, "+tt.name, func(t *testing.T) {
			key, err := tt.pub.Decapsulate(tt.priv)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, key)
		})
	}
}

// Bytes and Hex of a nil or zero-value key are empty, not a panic.
func TestInvalidKeyBytes(t *testing.T) {
	for _, priv := range []*x25519.PrivateKey{nil, {}} {
		require.Nil(t, priv.Bytes())
		require.Empty(t, priv.Hex())
	}
	for _, pub := range []*x25519.PublicKey{nil, {}} {
		require.Nil(t, pub.Bytes())
		require.Empty(t, pub.Hex())
	}
}

// Encapsulate, called on the sender's private key, and Decapsulate, called on
// the sender's public key, derive the same symmetric key as eciesjs.
func TestEncapsulateDecapsulate(t *testing.T) {
	alice := mustPrivateKey(t, alicePrivkeyHex)
	bob := mustPrivateKey(t, bobPrivkeyHex)
	tests := []struct {
		name             string
		sender, receiver *x25519.PrivateKey
		want             string
	}{
		{"Alice to Bob", alice, bob, aliceToBobKeyHex},
		{"Bob to Alice", bob, alice, bobToAliceKeyHex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.sender.Encapsulate(tt.receiver.PublicKey)
			require.NoError(t, err)
			require.Equal(t, tt.want, hex.EncodeToString(key), "Encapsulate")

			key, err = tt.sender.PublicKey.Decapsulate(tt.receiver)
			require.NoError(t, err)
			require.Equal(t, tt.want, hex.EncodeToString(key), "Decapsulate")
		})
	}
}

// Encapsulate derives the key from the public key of k's private key, not
// from the PublicKey field, which a caller can change.
func TestEncapsulateIgnoresPublicKeyField(t *testing.T) {
	bob := mustPrivateKey(t, bobPrivkeyHex)
	for _, field := range []*x25519.PublicKey{bob.PublicKey, {}, nil} {
		alice := mustPrivateKey(t, alicePrivkeyHex)
		alice.PublicKey = field
		key, err := alice.Encapsulate(bob.PublicKey)
		require.NoError(t, err)
		require.Equal(t, aliceToBobKeyHex, hex.EncodeToString(key))
	}
}
