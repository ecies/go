package eciesgo

import "fmt"

// Config selects options of the ciphertext format and of the key derivation
// for EncryptWithConfig and DecryptWithConfig. The sender and the receiver
// must use the same Config. The zero value selects the options of Encrypt and
// Decrypt, and the default of eciespy, eciesjs and eciesrs.
type Config struct {
	// IsEphemeralKeyCompressed selects a compressed ephemeral public key in
	// the ciphertext: 33 bytes in place of 65. It matches
	// is_ephemeral_key_compressed in eciespy and eciesrs, and
	// isEphemeralKeyCompressed in eciesjs.
	IsEphemeralKeyCompressed bool

	// IsHKDFKeyCompressed selects compressed points as the input of
	// HKDF-SHA256: the ephemeral public key and the shared point, 33 bytes
	// each in place of 65. It matches is_hkdf_key_compressed in eciespy and
	// eciesrs, and isHkdfKeyCompressed in eciesjs.
	IsHKDFKeyCompressed bool

	// SymmetricNonceLength is the length of the AES-256-GCM nonce in bytes:
	// 16, which 0 also selects, or 12. A 12-byte nonce matches
	// symmetric_nonce_length = 12 in eciespy, symmetricNonceLength = 12 in
	// eciesjs and the aes-short-nonce feature of eciesrs. Go's FIPS 140-only
	// mode (GODEBUG=fips140=only) allows AES-GCM only with a 12-byte nonce.
	SymmetricNonceLength int
}

// ephemeralKeyLength returns the length of the ephemeral public key c selects.
func (c Config) ephemeralKeyLength() int {
	if c.IsEphemeralKeyCompressed {
		return compressedPublicKeyLength
	}
	return uncompressedPublicKeyLength
}

// nonceLength returns the AES-256-GCM nonce length c selects, or an error if
// it selects none.
func (c Config) nonceLength() (int, error) {
	switch c.SymmetricNonceLength {
	case 0, defaultNonceLength:
		return defaultNonceLength, nil
	case shortNonceLength:
		return shortNonceLength, nil
	default:
		return 0, fmt.Errorf("invalid symmetric nonce length: %d", c.SymmetricNonceLength)
	}
}
