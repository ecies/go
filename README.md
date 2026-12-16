# eciesgo

[![Go](https://github.com/ecies/go/actions/workflows/go.yml/badge.svg)](https://github.com/ecies/go/actions/workflows/go.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/ecies/go/v2.svg)](https://pkg.go.dev/github.com/ecies/go/v2)
[![golangci-lint](https://github.com/ecies/go/actions/workflows/golangci-lint.yml/badge.svg)](https://github.com/ecies/go/actions/workflows/golangci-lint.yml)
[![Codecov](https://img.shields.io/codecov/c/github/ecies/go.svg)](https://codecov.io/gh/ecies/go)

Elliptic Curve Integrated Encryption Scheme for secp256k1 and, in the package `x25519`, for X25519, written in Go with **minimal** dependencies.

This is the Go version of [ecies/py](https://github.com/ecies/py) with a built-in class-like secp256k1 API, you may go there for detailed documentation of the mechanism under the hood.

## Install

`go get github.com/ecies/go/v2`

Go 1.26 or later is required, as set by the `go` line in `go.mod`. v2.0.11 requires Go 1.23, and v2.0.10 requires Go 1.22.

> ⚠️ Please use version 2.0.3 and later. It's much faster and safer.

With cgo enabled, the package uses go-ethereum's binding to libsecp256k1. With `CGO_ENABLED=0`, it uses decred's pure Go secp256k1.

## Quick Start

```go
package main

import (
	"log"

	ecies "github.com/ecies/go/v2"
)

func main() {
	k, err := ecies.GenerateKey()
	if err != nil {
		panic(err)
	}
	log.Println("key pair has been generated")

	ciphertext, err := ecies.Encrypt(k.PublicKey, []byte("THIS IS THE TEST"))
	if err != nil {
		panic(err)
	}
	log.Printf("plaintext encrypted: %v\n", ciphertext)

	plaintext, err := ecies.Decrypt(k, ciphertext)
	if err != nil {
		panic(err)
	}
	log.Printf("ciphertext decrypted: %s\n", string(plaintext))
}
```

## Ciphertext format

`Encrypt` returns, and `Decrypt` accepts, these parts in order. `EncryptWithConfig` and `DecryptWithConfig` take a `Config`, which can select a compressed ephemeral public key, a 12-byte nonce and XChaCha20-Poly1305 in place of AES-256-GCM:

| Part | Length |
| --- | --- |
| Ephemeral public key | 65 bytes, uncompressed, or 33 compressed with `Config{IsEphemeralKeyCompressed: true}` |
| Nonce | AES-256-GCM: 16 bytes, or 12 with `Config{SymmetricNonceLength: 12}`. XChaCha20-Poly1305, selected with `Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305}`: 24 bytes |
| Tag | 16 bytes |
| Encrypted message | Length of the message |

The 32-byte symmetric key is HKDF-SHA256, with no salt or info, of the ephemeral public key followed by the shared point, both uncompressed, or both compressed with `Config{IsHKDFKeyCompressed: true}`.

This is the default configuration of [eciespy](https://github.com/ecies/py), [eciesjs](https://github.com/ecies/js) and [eciesrs](https://github.com/ecies/rs), so each of them decrypts this package's ciphertexts and the reverse. Their options match these `Config` fields:

| `Config` field | eciespy and eciesrs | eciesjs |
| --- | --- | --- |
| `IsEphemeralKeyCompressed` | `is_ephemeral_key_compressed` | `isEphemeralKeyCompressed` |
| `IsHKDFKeyCompressed` | `is_hkdf_key_compressed` | `isHkdfKeyCompressed` |
| `SymmetricAlgorithm` | eciespy `symmetric_algorithm`; for `XChaCha20Poly1305`, the eciesrs feature `xchacha20` | `symmetricAlgorithm` |
| `SymmetricNonceLength` | eciespy `symmetric_nonce_length`; for 12, the eciesrs feature `aes-short-nonce` | `symmetricNonceLength` |

`AES256GCM` and `XChaCha20Poly1305` match the values `"aes-256-gcm"` and `"xchacha20"` of `symmetric_algorithm` and `symmetricAlgorithm`. As in those libraries, XChaCha20-Poly1305 ignores `SymmetricNonceLength`; it must still be 0, 16 or 12.

The package `x25519` supports their x25519 option, as the next section describes. This module doesn't support ed25519.

## X25519

The package `github.com/ecies/go/v2/x25519` implements ECIES with X25519 key agreement (RFC 7748), in the format of eciespy with `elliptic_curve = "x25519"`, eciesjs with `ellipticCurve = "x25519"`, and eciesrs with `EllipticCurve::X25519` in 0.3 or the feature `x25519` in 0.2. It has the root package's functions and methods, with its own `PrivateKey`, `PublicKey`, `Config` and `SymmetricAlgorithm` types:

```go
import "github.com/ecies/go/v2/x25519"

k, err := x25519.GenerateKey()
// ...
ciphertext, err := x25519.Encrypt(k.PublicKey, []byte("THIS IS THE TEST"))
// ...
plaintext, err := x25519.Decrypt(k, ciphertext)
```

It differs from the root package in these ways:

- Keys are 32 bytes. `NewPrivateKeyFromBytes` returns an error for any other length, and `PublicKey.Bytes` and `Hex` take no `compressed` argument.
- The ciphertext starts with a 32-byte ephemeral public key, and the symmetric key is HKDF-SHA256 of that key followed by the 32-byte shared point. `Config` has `SymmetricAlgorithm` and `SymmetricNonceLength`, and no fields for compressed keys.
- Every function that agrees a key returns an error for a public key of low order, whose shared point is all zeros, as eciesjs and eciesrs 0.2.16 and later do.
- `PrivateKey` has no `ECDH` method.
- The package doesn't import the root package, so it builds neither libsecp256k1 nor decred's secp256k1.
- Go refuses X25519 with `GODEBUG=fips140=only`, so every function that generates or parses a key returns an error there.

## Go's FIPS 140-3 mode

With `GODEBUG=fips140=only`, Go refuses AES-GCM with a nonce the caller chooses, so `Encrypt` and `Decrypt` return an error. golang.org/x/crypto refuses XChaCha20-Poly1305 too. A 12-byte AES-256-GCM nonce works: Go allows `cipher.NewGCMWithRandomNonce`, which draws the nonce itself to encrypt and reads it from the ciphertext to decrypt.

```go
config := ecies.Config{SymmetricNonceLength: 12}
ciphertext, err := ecies.EncryptWithConfig(k.PublicKey, []byte("THIS IS THE TEST"), config)
// ...
plaintext, err := ecies.DecryptWithConfig(k, ciphertext, config)
```

This doesn't make the package FIPS 140-3 compliant: the secp256k1 arithmetic runs in libsecp256k1 or decred's secp256k1, outside Go's FIPS 140-3 module.

## Development

```sh
go test ./...                              # libsecp256k1 through cgo
CGO_ENABLED=0 go test ./...                # pure Go secp256k1
go test -short ./...                       # skips the tests that call https://demo.ecies.org/
go test -tags=ecies_test_race -race ./...  # race detector with the pure Go secp256k1
golangci-lint run                          # linters and formatters set in .golangci.yml
```

Tests in the packages `eciesgo_test` and `x25519_test` use only the exported interface. Only the tests in `internal/symmetric` call code outside it. That package holds the key derivation and the ciphers, and other modules can't import it.

Expected values in `vectors_test.go` come from eciesjs, eciesrs and the ecies/py demo server, not from this package, and those in `x25519/vectors_test.go` from RFC 7748, eciesjs and eciesrs. `internal/symmetric/symmetric_test.go` checks the key derivation against HKDF vectors from eciesrs and RFC 5869, and the ciphers against vectors from eciesrs and Wycheproof.

The Go workflow runs one job each on Linux, macOS and Windows. Each job builds with and without cgo and for WebAssembly, then runs the tests with libsecp256k1 through cgo and with the pure Go secp256k1, each with and without the race detector. Only the Linux job runs the two tests that call https://demo.ecies.org/. The golangci-lint workflow runs golangci-lint v2.15 on Linux with and without cgo. On each pull request to master, the go-apidiff workflow compares the exported API with the base branch's. All three workflows use the Go version in `go.mod`.

## Benchmarks
With CGO:
```
goos: linux
goarch: amd64
pkg: github.com/ecies/go/v2
cpu: AMD Ryzen 7 5700G with Radeon Graphics
BenchmarkEncrypt-16        12250             98122 ns/op            5185 B/op         61 allocs/op
BenchmarkDecrypt-16        23934             50046 ns/op            4097 B/op         46 allocs/op
```

Without CGO:
```
goos: linux
goarch: amd64
pkg: github.com/ecies/go/v2
cpu: AMD Ryzen 7 5700G with Radeon Graphics
BenchmarkEncrypt-16        10000            112632 ns/op            5655 B/op         68 allocs/op
BenchmarkDecrypt-16        14038             85641 ns/op            4725 B/op         56 allocs/op
```
