# Changelog

## 2.2.0

- Add the package `github.com/ecies/go/v2/x25519`: ECIES with X25519 key agreement, the format of `elliptic_curve = "x25519"` in eciespy, of `ellipticCurve = "x25519"` in eciesjs, and of `EllipticCurve::X25519` in eciesrs 0.3 or the `x25519` feature in eciesrs 0.2. It has the root package's functions and methods, except `ECDH`, with its own `PrivateKey`, `PublicKey`, `Config` and `SymmetricAlgorithm` types. Keys are 32 bytes, and every function that agrees a key returns an error for a public key of low order. It doesn't import the root package, so it builds no secp256k1 backend. Go refuses X25519 with `GODEBUG=fips140=only`.

## 2.1.0

- Add `Config`, `EncryptWithConfig` and `DecryptWithConfig`. `Config{SymmetricNonceLength: 12}` selects a 12-byte AES-256-GCM nonce, the format of `symmetric_nonce_length = 12` in eciespy, of `symmetricNonceLength = 12` in eciesjs and of the `aes-short-nonce` feature in eciesrs. With it, encryption and decryption work under `GODEBUG=fips140=only`, where `Encrypt` and `Decrypt` return an error. The zero `Config` selects the format of `Encrypt` and `Decrypt`, which are unchanged.
- Add the `Config` fields `IsEphemeralKeyCompressed`, which puts a 33-byte compressed ephemeral public key in the ciphertext, and `IsHKDFKeyCompressed`, which derives the key from compressed points. They match `is_ephemeral_key_compressed` and `is_hkdf_key_compressed` in eciespy and eciesrs, and `isEphemeralKeyCompressed` and `isHkdfKeyCompressed` in eciesjs.
- Add the `Config` field `SymmetricAlgorithm`, of the new type `SymmetricAlgorithm`, with the constants `AES256GCM`, the zero value, and `XChaCha20Poly1305`. `XChaCha20Poly1305` selects XChaCha20-Poly1305 with a 24-byte nonce, the format of `symmetric_algorithm = "xchacha20"` in eciespy, of `symmetricAlgorithm = "xchacha20"` in eciesjs and of the `xchacha20` feature in eciesrs. It comes from golang.org/x/crypto, and go.mod now also requires golang.org/x/sys, which that package imports on some platforms.

## 2.0.12

- Validate keys: `NewPrivateKeyFromHex` rejects 0 and keys of n or more, and `Encrypt`, `Decrypt`, `Encapsulate`, `ECDH` and `Decapsulate` return an error for an invalid key instead of panicking or computing a key. `PrivateKey.Bytes` and `Hex` now return 32 bytes, and `Decrypt` accepts the ciphertext of an empty message.
- `NewPrivateKeyFromBytes` no longer panics with cgo on input longer than 32 bytes. Both curve backends give a key outside 1 to n-1 the public key (0, 0), which `Encrypt` refuses. With cgo that public key used to have nil coordinates, so `PublicKey.Bytes` panicked. Without cgo it used to be the point of the key mod n, so `Encrypt` to it succeeded unless the key was a multiple of n.
- `Encapsulate` and `ECDH` no longer panic on a nil private key. With a valid public key they return `private key is empty`.
