# Changelog

## 2.0.12

- Validate keys: `NewPrivateKeyFromHex` rejects 0 and keys of n or more, and `Encrypt`, `Decrypt`, `Encapsulate`, `ECDH` and `Decapsulate` return an error for an invalid key instead of panicking or computing a key. `PrivateKey.Bytes` and `Hex` now return 32 bytes, and `Decrypt` accepts the ciphertext of an empty message.
- `NewPrivateKeyFromBytes` no longer panics with cgo on input longer than 32 bytes. Both curve backends give a key outside 1 to n-1 the public key (0, 0), which `Encrypt` refuses. With cgo that public key used to have nil coordinates, so `PublicKey.Bytes` panicked. Without cgo it used to be the point of the key mod n, so `Encrypt` to it succeeded unless the key was a multiple of n.
- `Encapsulate` and `ECDH` no longer panic on a nil private key. With a valid public key they return `private key is empty`.
