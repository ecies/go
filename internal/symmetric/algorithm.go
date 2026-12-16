package symmetric

import "fmt"

// Algorithm is an authenticated cipher. Its values are those of
// SymmetricAlgorithm in the root package and in x25519, which convert to it.
type Algorithm int

const (
	// AES256GCM is AES-256-GCM, with a 16-byte or 12-byte nonce.
	AES256GCM Algorithm = iota

	// XChaCha20Poly1305 is XChaCha20-Poly1305, with a 24-byte nonce.
	XChaCha20Poly1305
)

// Byte lengths of the symmetric key and of the parts of the data Encrypt
// returns.
const (
	KeyLength          = 32 // AES-256 or XChaCha20-Poly1305 key, derived by HKDF-SHA256
	DefaultNonceLength = 16 // AES-256-GCM nonce by default
	ShortNonceLength   = 12 // AES-256-GCM nonce that aesNonceLength 12 selects
	XChaChaNonceLength = 24 // XChaCha20-Poly1305 nonce
	TagLength          = 16 // authentication tag of either cipher
)

// NonceLength returns the nonce length of algorithm: aesNonceLength for
// AES-256-GCM, where 0 selects 16, and 24 for XChaCha20-Poly1305. It returns
// an error if algorithm is neither, and then if aesNonceLength is not 0, 16
// or 12, which it checks for XChaCha20-Poly1305 too.
func NonceLength(algorithm Algorithm, aesNonceLength int) (int, error) {
	if algorithm != AES256GCM && algorithm != XChaCha20Poly1305 {
		return 0, fmt.Errorf("invalid symmetric algorithm: %d", algorithm)
	}

	length := 0
	switch aesNonceLength {
	case 0, DefaultNonceLength:
		length = DefaultNonceLength
	case ShortNonceLength:
		length = ShortNonceLength
	default:
		return 0, fmt.Errorf("invalid symmetric nonce length: %d", aesNonceLength)
	}

	if algorithm == XChaCha20Poly1305 {
		return XChaChaNonceLength, nil
	}
	return length, nil
}
