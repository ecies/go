package eciesgo_test

import (
	"crypto/fips140"
	"flag"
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
// EncryptWithConfig and DecryptWithConfig still work. golang.org/x/crypto
// refuses XChaCha20-Poly1305.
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
		requireFIPS140Refusal(t, err, "cannot create aes gcm: ")
	})

	t.Run("Decrypt", func(t *testing.T) {
		plaintext, err := ecies.Decrypt(receiver, decodeHex(t, ciphertextVectors[0].ciphertext))
		require.Nil(t, plaintext)
		requireFIPS140Refusal(t, err, "cannot create gcm cipher: ")
	})

	t.Run("EncryptWithConfig, XChaCha20-Poly1305", func(t *testing.T) {
		ciphertext, err := ecies.EncryptWithConfig(receiver.PublicKey, []byte("helloworld"), xchacha)
		require.Nil(t, ciphertext)
		requireFIPS140Refusal(t, err, "cannot create xchacha20-poly1305: ")
	})

	t.Run("DecryptWithConfig, XChaCha20-Poly1305", func(t *testing.T) {
		v := xchachaCiphertextVectors[0]
		plaintext, err := ecies.DecryptWithConfig(receiver, decodeHex(t, v.ciphertext), v.config)
		require.Nil(t, plaintext)
		requireFIPS140Refusal(t, err, "cannot create xchacha20-poly1305: ")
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

	args := []string{"-test.run=^" + t.Name() + "$", "-test.v"}
	// With coverage on, go test gives the test binary a -test.gocoverdir
	// directory, and at exit the binary merges every counter file there into
	// its coverage report. Giving the child the same directory counts the
	// lines only FIPS 140-only mode runs.
	if dir := flag.Lookup("test.gocoverdir"); dir != nil && dir.Value.String() != "" {
		args = append(args, "-test.gocoverdir="+dir.Value.String())
	}
	cmd := exec.Command(os.Args[0], args...)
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

// requireFIPS140Refusal checks that err is a refusal of a cipher in FIPS
// 140-only mode, wrapped with prefix: Go's refusal of AES-GCM with a nonce the
// caller chooses, or golang.org/x/crypto's refusal of XChaCha20-Poly1305.
func requireFIPS140Refusal(t *testing.T, err error, prefix string) {
	t.Helper()
	require.Error(t, err)
	require.True(t, strings.HasPrefix(err.Error(), prefix), "%q does not start with %q", err, prefix)
	require.Contains(t, err.Error(), "not allowed in FIPS 140-only mode")
}
