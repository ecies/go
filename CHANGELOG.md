# Changelog

## 2.0.12

- Validate keys: `NewPrivateKeyFromHex` rejects 0 and keys of n or more, and `Encrypt`, `Decrypt`, `Encapsulate`, `ECDH` and `Decapsulate` return an error for an invalid key instead of panicking or computing a key. `PrivateKey.Bytes` and `Hex` now return 32 bytes, and `Decrypt` accepts the ciphertext of an empty message.
