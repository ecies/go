package x25519_test

import (
	"crypto/fips140"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ecies/go/v2/x25519"
)

// fips140Only is the GODEBUG setting for strict FIPS 140-3 enforcement. Go
// then refuses X25519 in crypto/ecdh, so no key can be generated or parsed:
// Encrypt fails on its ephemeral key, and Decrypt on the ciphertext's.
const fips140Only = "fips140=only"

func TestFIPS140OnlyMode(t *testing.T) {
	if !fips140.Enforced() {
		runWithFIPS140Only(t)
		return
	}

	const refusal = "crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode"

	priv, err := x25519.GenerateKey()
	require.EqualError(t, err, "cannot generate key pair: "+refusal, "GenerateKey")
	require.Nil(t, priv)

	priv, err = x25519.NewPrivateKeyFromHex(alicePrivkeyHex)
	require.EqualError(t, err, "cannot parse private key: "+refusal, "NewPrivateKeyFromHex")
	require.Nil(t, priv)

	pub, err := x25519.NewPublicKeyFromHex(bobPubkeyHex)
	require.EqualError(t, err, "cannot parse public key: "+refusal, "NewPublicKeyFromHex")
	require.Nil(t, pub)

	// The ephemeral key is generated before the receiver's key is checked.
	ciphertext, err := x25519.Encrypt(nil, []byte("hello world🌍"))
	require.EqualError(t, err, "cannot generate key pair: "+refusal, "Encrypt")
	require.Nil(t, ciphertext)

	// The ephemeral key is parsed before the receiver's key is checked.
	plaintext, err := x25519.Decrypt(nil, decodeHex(t, ciphertextVectors[0].ciphertext))
	require.EqualError(t, err, "cannot parse public key: "+refusal, "Decrypt")
	require.Nil(t, plaintext)
}

// runWithFIPS140Only runs the test again in a child process with
// GODEBUG=fips140=only, since Go turns enforcement on only when a process
// starts, and fails the test unless the child passes. It is a copy of the
// root package's: a test helper can't be shared between packages without
// adding it to the module's coverage.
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
