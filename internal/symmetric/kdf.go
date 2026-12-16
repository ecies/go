package symmetric

import (
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveKey returns the 32-byte key that HKDF-SHA256 derives from secret,
// with no salt and no info, as eciespy, eciesjs and eciesrs do.
func DeriveKey(secret []byte) ([]byte, error) {
	key := make([]byte, KeyLength)
	kdf := hkdf.New(sha256.New, secret, nil, nil)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("cannot read secret from HKDF reader: %w", err)
	}

	return key, nil
}
