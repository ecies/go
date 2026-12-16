package eciesgo

import (
	"bytes"
	"math/big"

	"github.com/ecies/go/v2/internal/symmetric"
)

// sharedPoint returns d·pub on secp256k1. The caller checks that pub is a
// valid public key and that d is from 1 to n-1.
func sharedPoint(pub *PublicKey, d *big.Int) *PublicKey {
	curve := getCurve()
	x, y := curve.ScalarMult(pub.X, pub.Y, d.Bytes())
	return &PublicKey{Curve: curve, X: x, Y: y}
}

// sharedKey derives the symmetric key from the sender's public key and the
// shared point, both compressed if compressed is true and both uncompressed
// otherwise, as eciespy, eciesjs and eciesrs do.
func sharedKey(sender, shared *PublicKey, compressed bool) ([]byte, error) {
	return symmetric.DeriveKey(bytes.Join([][]byte{sender.Bytes(compressed), shared.Bytes(compressed)}, nil))
}

func zeroPad(b []byte, length int) []byte {
	if len(b) > length {
		panic("bytes too long")
	}
	if len(b) < length {
		b = append(make([]byte, length-len(b)), b...)
	}
	return b
}
