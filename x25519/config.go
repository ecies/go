package x25519

import "github.com/ecies/go/v2/internal/symmetric"

// Config selects options of the ciphertext format for EncryptWithConfig and
// DecryptWithConfig. The sender and the receiver must use the same Config. The
// zero value selects the options of Encrypt and Decrypt, and the default of
// eciespy, eciesjs and eciesrs. X25519 public keys have no compressed form, so
// Config has no fields for one, unlike the root package's.
type Config struct {
	// SymmetricAlgorithm selects the authenticated cipher that encrypts the
	// message: AES256GCM, the zero value, or XChaCha20Poly1305.
	SymmetricAlgorithm SymmetricAlgorithm

	// SymmetricNonceLength is the length of the AES-256-GCM nonce in bytes:
	// 16, which 0 also selects, or 12. A 12-byte nonce matches
	// symmetric_nonce_length = 12 in eciespy, symmetricNonceLength = 12 in
	// eciesjs, and NonceLength::Twelve in eciesrs 0.3 or the aes-short-nonce
	// feature in eciesrs 0.2.
	//
	// XChaCha20-Poly1305 always uses a 24-byte nonce and ignores this length,
	// as those libraries do, but 0, 16 and 12 are still the only valid values.
	SymmetricNonceLength int
}

// SymmetricAlgorithm is an authenticated cipher a Config can select. Its
// constants have the names and values of the root package's.
type SymmetricAlgorithm int

const (
	// AES256GCM is AES-256-GCM, with a 16-byte or 12-byte nonce. It matches
	// symmetric_algorithm = "aes-256-gcm" in eciespy, symmetricAlgorithm =
	// "aes-256-gcm" in eciesjs and SymmetricAlgorithm::Aes256Gcm in eciesrs
	// 0.3, the default of all three.
	AES256GCM SymmetricAlgorithm = iota

	// XChaCha20Poly1305 is XChaCha20-Poly1305, with a 24-byte nonce. It
	// matches symmetric_algorithm = "xchacha20" in eciespy, symmetricAlgorithm
	// = "xchacha20" in eciesjs, and SymmetricAlgorithm::XChaCha20 in eciesrs
	// 0.3 or the xchacha20 feature in eciesrs 0.2.
	XChaCha20Poly1305
)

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
