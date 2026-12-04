package eciesgo

import "fmt"

// Config selects options of the ciphertext format for EncryptWithConfig and
// DecryptWithConfig. The sender and the receiver must use the same Config.
// The zero value is the format of Encrypt and Decrypt, and the default of
// eciespy, eciesjs and eciesrs.
type Config struct {
	// SymmetricNonceLength is the length of the AES-256-GCM nonce in bytes:
	// 16, which 0 also selects, or 12. A 12-byte nonce matches
	// symmetric_nonce_length = 12 in eciespy, symmetricNonceLength = 12 in
	// eciesjs and the aes-short-nonce feature of eciesrs. Go's FIPS 140-only
	// mode (GODEBUG=fips140=only) allows AES-GCM only with a 12-byte nonce.
	SymmetricNonceLength int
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
