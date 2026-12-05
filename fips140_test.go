package eciesgo_test

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	ecies "github.com/ecies/go/v2"
)

// fips140Only is the GODEBUG setting for strict FIPS 140-3 enforcement. Go then
// refuses AES-GCM with a nonce the caller chooses, which the default ciphertext
// layout needs, so Encrypt and Decrypt return an error. With a 12-byte nonce,
// EncryptWithConfig and DecryptWithConfig still work.
const fips140Only = "fips140=only"

func TestFIPS140OnlyMode(t *testing.T) {
	if !fips140.Enforced() {
		runWithFIPS140Only(t)
		return
	}

	receiver := mustPrivateKey(t, receiverPrivkeyHex)

	t.Run("Encrypt", func(t *testing.T) {
		ciphertext, err := ecies.Encrypt(receiver.PublicKey, []byte("helloworld"))
		require.Nil(t, ciphertext)
		requireGCMRefusal(t, err, "cannot create aes gcm: ")
	})

	t.Run("Decrypt", func(t *testing.T) {
		plaintext, err := ecies.Decrypt(receiver, decodeHex(t, ciphertextVectors[0].ciphertext))
		require.Nil(t, plaintext)
		requireGCMRefusal(t, err, "cannot create gcm cipher: ")
	})

	t.Run("EncryptWithConfig, 12-byte nonce", func(t *testing.T) {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, []byte("helloworld"), shortNonce)
		require.NoError(t, err)
		plaintext, err := ecies.DecryptWithConfig(receiver, ciphertext, shortNonce)
		require.NoError(t, err)
		require.Equal(t, "helloworld", string(plaintext))
	})

	t.Run("DecryptWithConfig, 12-byte nonce", func(t *testing.T) {
		v := shortNonceCiphertextVectors[0]
		plaintext, err := ecies.DecryptWithConfig(receiver, decodeHex(t, v.ciphertext), shortNonce)
		require.NoError(t, err)
		require.Equal(t, v.plaintext, string(plaintext))
	})
}

// runWithFIPS140Only runs the test again in a child process with
// GODEBUG=fips140=only, since Go turns enforcement on only when a process
// starts, and fails the test unless the child passes.
func runWithFIPS140Only(t *testing.T) {
	t.Helper()
	if os.Getenv("GODEBUG") == fips140Only {
		// This is the child, so the setting did not turn enforcement on.
		t.Fatal("GODEBUG=" + fips140Only + " did not turn on strict FIPS 140-3 enforcement")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG="+fips140Only)
	out, err := cmd.CombinedOutput()

	// Go panics at startup where it does not support FIPS 140-3 mode, such as
	// on js/wasm, on openbsd or with the purego build tag.
	if _, after, ok := strings.Cut(string(out), "panic: fips140: FIPS 140-3 mode is "); ok {
		reason, _, _ := strings.Cut(after, "\n")
		t.Skip("FIPS 140-3 mode is " + reason)
	}
	require.NoError(t, err, "%s", out)
	require.Contains(t, string(out), "--- PASS: "+t.Name(), "%s", out)
}

// requireGCMRefusal checks that err is Go's FIPS 140-only refusal of AES-GCM
// with a nonce the caller chooses, wrapped with prefix.
func requireGCMRefusal(t *testing.T, err error, prefix string) {
	t.Helper()
	require.Error(t, err)
	require.True(t, strings.HasPrefix(err.Error(), prefix), "%q does not start with %q", err, prefix)
	require.Contains(t, err.Error(), "not allowed in FIPS 140-only mode")
}
