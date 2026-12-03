package eciesgo_test

import (
	"crypto/elliptic"
	"encoding/hex"
	"strings"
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

// NewPrivateKeyFromHex used to accept 0 and keys of n or more, which eciesjs
// and eciesrs reject.
func TestNewPrivateKeyFromHexErrors(t *testing.T) {
	const invalid = "invalid private key"
	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{"not hex", "zz", "cannot decode hex string: encoding/hex: invalid byte: U+007A 'z'"},
		{"empty", "", invalid},
		{"zero", strings.Repeat("00", 32), invalid},
		{"n", curveOrder, invalid},
		{"n+1", curveOrder[:62] + "42", invalid},
		{"largest 32-byte value", strings.Repeat("ff", 32), invalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := ecies.NewPrivateKeyFromHex(tt.in)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, k)
		})
	}
}

// Hex used to drop leading zero bytes, so keys exported before the fix can be
// shorter than 32 bytes. With cgo, a 33-byte input used to panic.
func TestNewPrivateKeyFromHexOtherLengths(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	leadingZero := keyVectors[2] // privkey 0x99, written as 32 bytes

	short := mustPrivateKey(t, leadingZero.privkey[2:])
	require.Equal(t, leadingZero.compressed, short.PublicKey.Hex(true))
	require.Equal(t, leadingZero.privkey, short.Hex())

	long := mustPrivateKey(t, "00"+receiverPrivkeyHex)
	require.True(t, long.Equals(receiver))
	require.True(t, long.PublicKey.Equals(receiver.PublicKey))
}

// With cgo, NewPrivateKeyFromBytes used to panic on more than 32 bytes, even
// when the extra bytes were leading zeros. Without cgo it accepted them.
func TestNewPrivateKeyFromBytesOtherLengths(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	leadingZero := keyVectors[2] // privkey 0x99, written as 32 bytes

	short := ecies.NewPrivateKeyFromBytes(decodeHex(t, leadingZero.privkey[2:]))
	require.Equal(t, leadingZero.compressed, short.PublicKey.Hex(true))
	require.Equal(t, leadingZero.privkey, short.Hex())

	for _, zeros := range []int{1, 32} {
		long := ecies.NewPrivateKeyFromBytes(decodeHex(t, strings.Repeat("00", zeros)+receiverPrivkeyHex))
		require.True(t, long.Equals(receiver), "%d leading zero bytes", zeros)
		require.True(t, long.PublicKey.Equals(receiver.PublicKey), "%d leading zero bytes", zeros)
	}
}

// NewPrivateKeyFromBytes returns a key for any input, since it cannot return
// an error. For a key outside 1 to n-1 the public key is (0, 0), and every
// operation refuses both keys. The curve backends used to disagree on that
// public key. With cgo X and Y were nil, so PublicKey.Bytes panicked, and
// input longer than 32 bytes panicked. Without cgo it was the point of the
// key mod n, so Encrypt to it succeeded unless the key was a multiple of n.
func TestNewPrivateKeyFromBytesInvalid(t *testing.T) {
	const invalid = "invalid private key"
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	ciphertext := decodeHex(t, ciphertextVectors[0].ciphertext)
	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"zero", decodeHex(t, strings.Repeat("00", 32))},
		{"n", decodeHex(t, curveOrder)},
		{"n+1", decodeHex(t, curveOrder[:62]+"42")},
		{"largest 32-byte value", decodeHex(t, strings.Repeat("ff", 32))},
		{"33 bytes, 2^256 or more", decodeHex(t, "01"+receiverPrivkeyHex)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := ecies.NewPrivateKeyFromBytes(tt.in)

			require.Equal(t, "04"+strings.Repeat("00", 64), k.PublicKey.Hex(false), "public key")

			encrypted, err := ecies.Encrypt(k.PublicKey, []byte("helloworld"))
			require.EqualError(t, err, "invalid public key", "Encrypt")
			require.Nil(t, encrypted)

			key, err := k.Encapsulate(receiver.PublicKey)
			require.EqualError(t, err, invalid, "Encapsulate")
			require.Nil(t, key)

			shared, err := k.ECDH(receiver.PublicKey)
			require.EqualError(t, err, invalid, "ECDH")
			require.Nil(t, shared)

			key, err = receiver.PublicKey.Decapsulate(k)
			require.EqualError(t, err, invalid, "Decapsulate")
			require.Nil(t, key)

			plaintext, err := ecies.Decrypt(k, ciphertext)
			require.EqualError(t, err, invalid, "Decrypt")
			require.Nil(t, plaintext)
		})
	}
}

// Bytes and Hex used to drop leading zero bytes, so 1 key in 256 came out
// shorter than 32 bytes, which eciesjs and eciesrs reject.
func TestPrivateKey_Hex(t *testing.T) {
	for _, v := range keyVectors {
		t.Run(v.name, func(t *testing.T) {
			k := mustPrivateKey(t, v.privkey)

			require.Equal(t, v.privkey, k.Hex())
			require.Equal(t, decodeHex(t, v.privkey), k.Bytes())
		})
	}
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

// Encapsulate, ECDH and Decapsulate compute on secp256k1, whatever the keys'
// Curve field holds. They used to call the field's methods, so a nil Curve
// panicked and a P-256 Curve rejected secp256k1 points.
func TestSharedKeysIgnoreCurveField(t *testing.T) {
	v := sharedKeyVectors[0]
	a, b := mustPrivateKey(t, v.a), mustPrivateKey(t, v.b)
	curves := []struct {
		name  string
		curve elliptic.Curve
	}{
		{"nil", nil},
		{"P-256", elliptic.P256()},
	}
	for _, c := range curves {
		t.Run(c.name, func(t *testing.T) {
			aPub := &ecies.PublicKey{Curve: c.curve, X: a.X, Y: a.Y}
			bPub := &ecies.PublicKey{Curve: c.curve, X: b.X, Y: b.Y}
			aPriv := &ecies.PrivateKey{PublicKey: aPub, D: a.D}
			bPriv := &ecies.PrivateKey{PublicKey: bPub, D: b.D}

			encapsulated, err := aPriv.Encapsulate(bPub)
			require.NoError(t, err)
			require.Equal(t, v.encapsulated, hex.EncodeToString(encapsulated))

			decapsulated, err := aPub.Decapsulate(bPriv)
			require.NoError(t, err)
			require.Equal(t, v.encapsulated, hex.EncodeToString(decapsulated))

			ecdh, err := aPriv.ECDH(bPub)
			require.NoError(t, err)
			require.Equal(t, v.ecdh, hex.EncodeToString(ecdh))
		})
	}
}

func TestPrivateKeyErrors(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	methods := []struct {
		name string
		call func(*ecies.PrivateKey, *ecies.PublicKey) ([]byte, error)
	}{
		{"Encapsulate", (*ecies.PrivateKey).Encapsulate},
		{"ECDH", (*ecies.PrivateKey).ECDH},
	}
	type test struct {
		name    string
		privkey *ecies.PrivateKey
		pubkey  *ecies.PublicKey
		wantErr string
	}
	tests := []test{
		{"nil public key", receiver, nil, "public key is empty"},
		// A nil private key used to panic.
		{"nil private key", nil, receiver.PublicKey, "private key is empty"},
		{"nil private and public keys", nil, nil, "public key is empty"},
		{"nil private key, invalid public key", nil, invalidPublicKeys(t)[0].pubkey, "invalid public key"},
	}
	for _, k := range invalidPublicKeys(t) {
		tests = append(tests, test{k.name, receiver, k.pubkey, "invalid public key"})
	}
	for _, k := range invalidPrivateKeys(t) {
		tests = append(tests, test{k.name, k.privkey, receiver.PublicKey, "invalid private key"})
	}

	for _, m := range methods {
		for _, tt := range tests {
			t.Run(m.name+"/"+tt.name, func(t *testing.T) {
				out, err := m.call(tt.privkey, tt.pubkey)
				require.EqualError(t, err, tt.wantErr)
				require.Nil(t, out)
			})
		}
	}
}

// Encapsulate writes the sender's public key into the key derivation, so it
// needs the public key in the private key. It used to panic without one.
func TestPrivateKey_EncapsulateWithoutPublicKey(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	tests := []struct {
		name   string
		pubkey *ecies.PublicKey
	}{
		{"nil", nil},
		{"zero value", &ecies.PublicKey{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &ecies.PrivateKey{PublicKey: tt.pubkey, D: receiver.D}
			key, err := k.Encapsulate(receiver.PublicKey)
			require.EqualError(t, err, "invalid private key")
			require.Nil(t, key)
		})
	}
}
