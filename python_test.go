package eciesgo_test

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

// These tests call the ecies/py demo server. go test -short skips them, and
// TestDecryptKnownCiphertexts covers decryption of a ciphertext from the same
// server without the network.

const pythonBackend = "https://demo.ecies.org/"

func skipWithoutNetwork(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("calls " + pythonBackend)
	}
}

func TestDecryptAgainstPythonVersion(t *testing.T) {
	skipWithoutNetwork(t)
	msg := "helloworld"

	resp, err := http.PostForm(pythonBackend, url.Values{"data": {msg}, "pub": {receiverPubkeyHex}})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	ciphertext, err := hex.DecodeString(string(body))
	require.NoError(t, err)

	plaintext, err := ecies.Decrypt(mustPrivateKey(t, receiverPrivkeyHex), ciphertext)
	require.NoError(t, err)
	require.Equal(t, msg, string(plaintext))
}

func TestEncryptAgainstPythonVersion(t *testing.T) {
	skipWithoutNetwork(t)
	msg := "helloworld"

	ciphertext, err := ecies.Encrypt(mustPublicKey(t, receiverPubkeyHex), []byte(msg))
	require.NoError(t, err)

	resp, err := http.PostForm(pythonBackend, url.Values{"data": {hex.EncodeToString(ciphertext)}, "prv": {receiverPrivkeyHex}})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	plaintext, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, msg, string(plaintext))
}
