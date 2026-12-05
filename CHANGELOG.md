# Changelog

## 2.1.0

- Add `Config`, `EncryptWithConfig` and `DecryptWithConfig`. `Config{SymmetricNonceLength: 12}` selects a 12-byte AES-256-GCM nonce, the format of `symmetric_nonce_length = 12` in eciespy, of `symmetricNonceLength = 12` in eciesjs and of the `aes-short-nonce` feature in eciesrs. With it, encryption and decryption work under `GODEBUG=fips140=only`, where `Encrypt` and `Decrypt` return an error. The zero `Config` selects the format of `Encrypt` and `Decrypt`, which are unchanged.
- Add the `Config` fields `IsEphemeralKeyCompressed`, which puts a 33-byte compressed ephemeral public key in the ciphertext, and `IsHKDFKeyCompressed`, which derives the key from compressed points. They match `is_ephemeral_key_compressed` and `is_hkdf_key_compressed` in eciespy and eciesrs, and `isEphemeralKeyCompressed` and `isHkdfKeyCompressed` in eciesjs.

## 2.0.12

- Validate keys: `NewPrivateKeyFromHex` rejects 0 and keys of n or more, and `Encrypt`, `Decrypt`, `Encapsulate`, `ECDH` and `Decapsulate` return an error for an invalid key instead of panicking or computing a key. `PrivateKey.Bytes` and `Hex` now return 32 bytes, and `Decrypt` accepts the ciphertext of an empty message.
- `NewPrivateKeyFromBytes` no longer panics with cgo on input longer than 32 bytes. Both curve backends give a key outside 1 to n-1 the public key (0, 0), which `Encrypt` refuses. With cgo that public key used to have nil coordinates, so `PublicKey.Bytes` panicked. Without cgo it used to be the point of the key mod n, so `Encrypt` to it succeeded unless the key was a multiple of n.
- `Encapsulate` and `ECDH` no longer panic on a nil private key. With a valid public key they return `private key is empty`.
