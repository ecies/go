package eciesgo

import (
	"bytes"
	"crypto/elliptic"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
)

// PublicKey instance with nested elliptic.Curve interface (secp256k1 instance in our case)
type PublicKey struct {
	elliptic.Curve
	X, Y *big.Int
}

// NewPublicKeyFromHex decodes hex form of public key raw bytes and returns PublicKey instance
func NewPublicKeyFromHex(s string) (*PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cannot decode hex string: %w", err)
	}

	return NewPublicKeyFromBytes(b)
}

// NewPublicKeyFromBytes decodes public key raw bytes and returns PublicKey instance;
// Supports both compressed and uncompressed public keys
func NewPublicKeyFromBytes(b []byte) (*PublicKey, error) {
	curve := getCurve()

	if len(b) == 0 {
		return nil, fmt.Errorf("cannot parse public key")
	}

	switch b[0] {
	case 0x02, 0x03:
		if len(b) != compressedPublicKeyLength {
			return nil, fmt.Errorf("cannot parse public key")
		}

		x := new(big.Int).SetBytes(b[1:])
		var ybit uint
		switch b[0] {
		case 0x02:
			ybit = 0
		case 0x03:
			ybit = 1
		}

		if x.Cmp(curve.Params().P) >= 0 {
			return nil, fmt.Errorf("cannot parse public key")
		}

		// y^2 = x^3 + b
		// y   = sqrt(x^3 + b)
		var y, x3b big.Int
		x3b.Mul(x, x)
		x3b.Mul(&x3b, x)
		x3b.Add(&x3b, curve.Params().B)
		x3b.Mod(&x3b, curve.Params().P)
		if z := y.ModSqrt(&x3b, curve.Params().P); z == nil {
			return nil, fmt.Errorf("cannot parse public key")
		}

		if y.Bit(0) != ybit {
			y.Sub(curve.Params().P, &y)
		}
		if y.Bit(0) != ybit {
			return nil, fmt.Errorf("incorrectly encoded X and Y bit")
		}

		return &PublicKey{
			Curve: curve,
			X:     x,
			Y:     &y,
		}, nil
	case 0x04:
		if len(b) != uncompressedPublicKeyLength {
			return nil, fmt.Errorf("cannot parse public key")
		}

		k := &PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(b[1 : 1+coordinateLength]),
			Y:     new(big.Int).SetBytes(b[1+coordinateLength:]),
		}
		if !validPublicKey(k) {
			return nil, fmt.Errorf("cannot parse public key")
		}

		return k, nil
	default:
		return nil, fmt.Errorf("cannot parse public key")
	}
}

// Bytes returns public key raw bytes;
// Could be optionally compressed by dropping Y part
func (k *PublicKey) Bytes(compressed bool) []byte {
	x := k.X.Bytes()
	x = zeroPad(x, coordinateLength)

	if compressed {
		// If odd
		if k.Y.Bit(0) != 0 {
			return bytes.Join([][]byte{{0x03}, x}, nil)
		}

		// If even
		return bytes.Join([][]byte{{0x02}, x}, nil)
	}

	y := k.Y.Bytes()
	y = zeroPad(y, coordinateLength)

	return bytes.Join([][]byte{{0x04}, x, y}, nil)
}

// Hex returns public key bytes in hex form
func (k *PublicKey) Hex(compressed bool) string {
	return hex.EncodeToString(k.Bytes(compressed))
}

// Decapsulate decapsulates key by using Key Encapsulation Mechanism and returns symmetric key;
// can be safely used as encryption key.
// It returns an error if k is not a point on secp256k1, or if priv is nil or
// outside 1 to n-1.
func (k *PublicKey) Decapsulate(priv *PrivateKey) ([]byte, error) {
	if !validPublicKey(k) {
		return nil, fmt.Errorf("invalid public key")
	}

	if priv == nil {
		return nil, fmt.Errorf("private key is empty")
	}

	if !validScalar(priv.D) {
		return nil, fmt.Errorf("invalid private key")
	}

	curve := getCurve()
	var secret bytes.Buffer
	secret.Write(k.Bytes(false))

	sx, sy := curve.ScalarMult(k.X, k.Y, priv.D.Bytes())
	secret.Write([]byte{0x04})

	// Sometimes shared secret coordinates are less than 32 bytes; Big Endian
	l := len(curve.Params().P.Bytes())
	secret.Write(zeroPad(sx.Bytes(), l))
	secret.Write(zeroPad(sy.Bytes(), l))

	return kdf(secret.Bytes())
}

// validPublicKey reports whether k is a point on secp256k1 with coordinates
// from 0 to p-1, where p is the field prime. It ignores k.Curve, since the
// package supports only secp256k1.
func validPublicKey(k *PublicKey) bool {
	if k == nil || k.X == nil || k.Y == nil {
		return false
	}

	return inField(k.X) && inField(k.Y) && getCurve().IsOnCurve(k.X, k.Y)
}

// inField reports whether v is from 0 to p-1, where p is the field prime.
func inField(v *big.Int) bool {
	return v.Sign() >= 0 && v.Cmp(getCurve().Params().P) < 0
}

// Equals compares two public keys with constant time (to resist timing attacks)
func (k *PublicKey) Equals(pub *PublicKey) bool {
	eqX := subtle.ConstantTimeCompare(k.X.Bytes(), pub.X.Bytes()) == 1
	eqY := subtle.ConstantTimeCompare(k.Y.Bytes(), pub.Y.Bytes()) == 1
	return eqX && eqY
}
