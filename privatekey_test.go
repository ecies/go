package eciesgo_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

func TestGenerateKey(t *testing.T) {
	k1, err := ecies.GenerateKey()
	require.NoError(t, err)
	k2, err := ecies.GenerateKey()
	require.NoError(t, err)

	derived := ecies.NewPrivateKeyFromBytes(k1.Bytes())
	require.True(t, derived.PublicKey.Equals(k1.PublicKey), "the public key is the private key times the generator")
	require.False(t, k1.Equals(k2))
}

func TestNewPrivateKey(t *testing.T) {
	for _, v := range keyVectors {
		t.Run(v.name, func(t *testing.T) {
			fromHex := mustPrivateKey(t, v.privkey)
			fromBytes := ecies.NewPrivateKeyFromBytes(decodeHex(t, v.privkey))

			for _, k := range []*ecies.PrivateKey{fromHex, fromBytes} {
				require.Equal(t, v.compressed, k.PublicKey.Hex(true))
				require.Equal(t, v.uncompressed, k.PublicKey.Hex(false))
			}
		})
	}
}

func TestNewPrivateKeyFromHexError(t *testing.T) {
	k, err := ecies.NewPrivateKeyFromHex("zz")
	require.EqualError(t, err, "cannot decode hex string: encoding/hex: invalid byte: U+007A 'z'")
	require.Nil(t, k)
}

func TestPrivateKey_Hex(t *testing.T) {
	k := mustPrivateKey(t, receiverPrivkeyHex)

	require.Equal(t, receiverPrivkeyHex, k.Hex())
	require.Equal(t, decodeHex(t, receiverPrivkeyHex), k.Bytes())
}

func TestPrivateKey_Equals(t *testing.T) {
	k := mustPrivateKey(t, receiverPrivkeyHex)

	require.True(t, k.Equals(k))
	require.True(t, k.Equals(mustPrivateKey(t, receiverPrivkeyHex)))
	require.False(t, k.Equals(mustPrivateKey(t, keyVectors[0].privkey)))
}

func TestPrivateKey_Encapsulate(t *testing.T) {
	for _, v := range sharedKeyVectors {
		t.Run(v.name, func(t *testing.T) {
			a, b := mustPrivateKey(t, v.a), mustPrivateKey(t, v.b)

			key, err := a.Encapsulate(b.PublicKey)
			require.NoError(t, err)
			require.Equal(t, v.encapsulated, hex.EncodeToString(key))
		})
	}
}

func TestPrivateKey_ECDH(t *testing.T) {
	for _, v := range sharedKeyVectors {
		t.Run(v.name, func(t *testing.T) {
			a, b := mustPrivateKey(t, v.a), mustPrivateKey(t, v.b)

			ab, err := a.ECDH(b.PublicKey)
			require.NoError(t, err)
			require.Equal(t, v.ecdh, hex.EncodeToString(ab))

			ba, err := b.ECDH(a.PublicKey)
			require.NoError(t, err)
			require.Equal(t, v.ecdh, hex.EncodeToString(ba))
		})
	}
}

func TestPrivateKeyErrors(t *testing.T) {
	k := mustPrivateKey(t, receiverPrivkeyHex)
	methods := []struct {
		name string
		call func(*ecies.PublicKey) ([]byte, error)
	}{
		{"Encapsulate", k.Encapsulate},
		{"ECDH", k.ECDH},
	}
	pubkeys := []struct {
		name    string
		pubkey  *ecies.PublicKey
		wantErr string
	}{
		{"nil public key", nil, "public key is empty"},
		{"public key off the curve", offCurvePublicKey(t), "invalid public key"},
	}

	for _, m := range methods {
		for _, p := range pubkeys {
			t.Run(m.name+"/"+p.name, func(t *testing.T) {
				out, err := m.call(p.pubkey)
				require.EqualError(t, err, p.wantErr)
				require.Nil(t, out)
			})
		}
	}
}
