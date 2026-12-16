package eciesgo

import "github.com/ecies/go/v2/internal/symmetric"

// Config selects options of the ciphertext format and of the key derivation
// for EncryptWithConfig and DecryptWithConfig. The sender and the receiver
// must use the same Config. The zero value selects the options of Encrypt and
// Decrypt, and the default of eciespy, eciesjs and eciesrs. Each field matches
// the option of the same name in those libraries.
type Config struct {
	// IsEphemeralKeyCompressed selects a compressed ephemeral public key in
	// the ciphertext: 33 bytes in place of 65.
	IsEphemeralKeyCompressed bool

	// IsHKDFKeyCompressed selects compressed points as the input of
	// HKDF-SHA256: the ephemeral public key and the shared point, 33 bytes
	// each in place of 65.
	IsHKDFKeyCompressed bool

	// SymmetricAlgorithm selects the authenticated cipher that encrypts the
	// message: AES256GCM, the zero value, or XChaCha20Poly1305.
	SymmetricAlgorithm SymmetricAlgorithm

	// SymmetricNonceLength is the length of the AES-256-GCM nonce in bytes:
	// 16, which 0 also selects, or 12. Go's FIPS 140-only mode
	// (GODEBUG=fips140=only) allows AES-GCM only with a 12-byte nonce.
	//
	// XChaCha20-Poly1305 always uses a 24-byte nonce and ignores this length,
	// but 0, 16 and 12 are still the only valid values.
	SymmetricNonceLength int
}

// SymmetricAlgorithm is an authenticated cipher a Config can select.
type SymmetricAlgorithm int

const (
	// AES256GCM is AES-256-GCM, with a 16-byte or 12-byte nonce.
	AES256GCM SymmetricAlgorithm = iota

	// XChaCha20Poly1305 is XChaCha20-Poly1305, with a 24-byte nonce.
	// golang.org/x/crypto refuses it in Go's FIPS 140-only mode.
	XChaCha20Poly1305
)

// ephemeralKeyLength returns the length of the ephemeral public key c selects.
func (c Config) ephemeralKeyLength() int {
	if c.IsEphemeralKeyCompressed {
		return compressedPublicKeyLength
	}
	return uncompressedPublicKeyLength
}

// nonceLength returns the nonce length of the cipher c selects: 16 or 12 for
// AES-256-GCM, and 24 for XChaCha20-Poly1305. It returns an error if c selects
// no cipher, checking the algorithm first.
func (c Config) nonceLength() (int, error) {
	return symmetric.NonceLength(c.algorithm(), c.SymmetricNonceLength)
}

// algorithm returns the cipher c selects as the symmetric package names it.
// The constants of SymmetricAlgorithm have the same values.
func (c Config) algorithm() symmetric.Algorithm {
	return symmetric.Algorithm(c.SymmetricAlgorithm)
}
