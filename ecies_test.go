package eciesgo_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

// Byte lengths of the parts of a ciphertext, in order. The encrypted message
// follows them and is as long as the plaintext.
const (
	ephemeralKeyLength = 65
	nonceLength        = 16
	tagLength          = 16
)

const authFailed = "cannot decrypt ciphertext: cipher: message authentication failed"

const benchmarkMessage = `{"code":0,"msg":"ok","data":{"pageNumber":1,"pageSize":10,"total":0,"list":[],"realTotal":0}}{"code":0,"msg":"ok","data":{"pageNumber":1,"pageSize":10,"total":0,"list":[],"realTotal":0}}{"code":0,"msg":"ok","data":{"pageNumber":1,"pageSize":10,"total":0,"list":[],"realTotal":0}}`

func TestEncryptAndDecrypt(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)

	// Decrypt used to reject the ciphertext of an empty message as too short.
	for _, msg := range []string{"", "a", "helloworld🌍", strings.Repeat("a", 1000)} {
		ciphertext, err := ecies.Encrypt(receiver.PublicKey, []byte(msg))
		require.NoError(t, err)
		require.Len(t, ciphertext, ephemeralKeyLength+nonceLength+tagLength+len(msg))
		require.Equal(t, byte(0x04), ciphertext[0], "the ephemeral public key is uncompressed")

		plaintext, err := ecies.Decrypt(receiver, ciphertext)
		require.NoError(t, err)
		require.Equal(t, msg, string(plaintext))
	}
}

func TestEncryptUsesNewEphemeralKeyAndNonce(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	msg := []byte("helloworld")

	first, err := ecies.Encrypt(receiver.PublicKey, msg)
	require.NoError(t, err)
	second, err := ecies.Encrypt(receiver.PublicKey, msg)
	require.NoError(t, err)

	require.NotEqual(t, first[:ephemeralKeyLength], second[:ephemeralKeyLength], "ephemeral public key")
	nonceEnd := ephemeralKeyLength + nonceLength
	require.NotEqual(t, first[ephemeralKeyLength:nonceEnd], second[ephemeralKeyLength:nonceEnd], "nonce")
}

func TestDecryptKnownCiphertexts(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)

	for _, v := range ciphertextVectors {
		t.Run(v.name, func(t *testing.T) {
			plaintext, err := ecies.Decrypt(receiver, decodeHex(t, v.ciphertext))
			require.NoError(t, err)
			require.Equal(t, v.plaintext, string(plaintext))
		})
	}
}

func TestDecryptErrors(t *testing.T) {
	receiver := mustPrivateKey(t, receiverPrivkeyHex)
	ciphertext := decodeHex(t, ciphertextVectors[0].ciphertext)
	nonceStart := ephemeralKeyLength
	tagStart := nonceStart + nonceLength
	messageStart := tagStart + tagLength

	type test struct {
		name       string
		privkey    *ecies.PrivateKey
		ciphertext []byte
		wantErr    string
	}
	tests := []test{
		{"empty", receiver, nil, "invalid length of message"},
		{"shorter than key, nonce and tag", receiver, ciphertext[:messageStart-1], "invalid length of message"},
		{"ephemeral key off the curve", receiver, flipBit(ciphertext, ephemeralKeyLength-1), "cannot parse public key"},
		// Decrypt used to read x and y without checking the prefix byte.
		{"ephemeral key with an unknown prefix", receiver, withByte(ciphertext, 0, 0x05), "cannot parse public key"},
		{"ephemeral key with a compressed prefix", receiver, withByte(ciphertext, 0, 0x02), "cannot parse public key"},
		{"tampered nonce", receiver, flipBit(ciphertext, nonceStart), authFailed},
		{"tampered tag", receiver, flipBit(ciphertext, tagStart), authFailed},
		{"tampered message", receiver, flipBit(ciphertext, messageStart), authFailed},
		{"wrong private key", mustPrivateKey(t, keyVectors[0].privkey), ciphertext, authFailed},
		{"nil private key", nil, ciphertext, "private key is empty"},
	}
	for _, k := range invalidPrivateKeys(t) {
		tests = append(tests, test{k.name, k.privkey, ciphertext, "invalid private key"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := ecies.Decrypt(tt.privkey, tt.ciphertext)
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, plaintext)
		})
	}
}

func TestEncryptErrors(t *testing.T) {
	type test struct {
		name    string
		pubkey  *ecies.PublicKey
		wantErr string
	}
	tests := []test{{"nil public key", nil, "public key is empty"}}
	for _, k := range invalidPublicKeys(t) {
		tests = append(tests, test{k.name, k.pubkey, "invalid public key"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, err := ecies.Encrypt(tt.pubkey, []byte("helloworld"))
			require.EqualError(t, err, tt.wantErr)
			require.Nil(t, ciphertext)
		})
	}
}

func BenchmarkEncrypt(b *testing.B) {
	receiver := mustPrivateKey(b, receiverPrivkeyHex)
	msg := []byte(benchmarkMessage)

	for b.Loop() {
		if _, err := ecies.Encrypt(receiver.PublicKey, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	receiver := mustPrivateKey(b, receiverPrivkeyHex)
	ciphertext, err := ecies.Encrypt(receiver.PublicKey, []byte(benchmarkMessage))
	if err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		if _, err := ecies.Decrypt(receiver, ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptAndDecrypt(b *testing.B) {
	receiver := mustPrivateKey(b, receiverPrivkeyHex)
	msg := []byte("helloworld")

	for b.Loop() {
		ciphertext, err := ecies.Encrypt(receiver.PublicKey, msg)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ecies.Decrypt(receiver, ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}
