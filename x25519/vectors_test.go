package x25519_test

import "github.com/ecies/go/v2/x25519"

// Expected values come from these sources, not from this package:
//   - RFC 7748, section 6.1, for the key pairs of Alice and Bob;
//   - eciesjs 0.5.2 with ellipticCurve = "x25519", for the symmetric key of
//     Alice and Bob and for ciphertexts to Bob;
//   - the x25519 tests of eciesrs 0.2.15, src/elliptic/x25519.rs, for
//     ciphertexts to their own keys.

// The key pairs of RFC 7748, section 6.1. The private keys are not clamped.
const (
	alicePrivkeyHex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	alicePubkeyHex  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	bobPrivkeyHex   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	bobPubkeyHex    = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
)

// The symmetric keys eciesjs derives for Alice and Bob: HKDF-SHA256 of the
// sender's public key followed by the shared point. The sender's key comes
// first, so the two directions differ.
const (
	aliceToBobKeyHex = "8630d02a0ff6654be3c856ebceb1a517485cf089d9e0dbea8bc2f8febf5c9269"
	bobToAliceKeyHex = "d70eeee714cf3238ddf53a3bcabbe080b3736a25ac87b7d5c87a8b6ca7fd89d8"
)

// lowOrderPublicKeys are the u-coordinates of libsodium's blocklist: X25519
// of any private key and one of them is all zeros. eciesjs refuses each of
// them, and eciesrs refuses an all-zero shared point from 0.2.16 on.
var lowOrderPublicKeys = []struct{ name, hex string }{
	{"0", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"1", "0100000000000000000000000000000000000000000000000000000000000000"},
	{"order 8, first", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"},
	{"order 8, second", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"},
	{"p-1", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"p+1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
}

var (
	shortNonce = x25519.Config{SymmetricNonceLength: 12}
	xchacha    = x25519.Config{SymmetricAlgorithm: x25519.XChaCha20Poly1305}
)

type ciphertextVector struct {
	name       string
	privkey    string // hex
	config     x25519.Config
	ciphertext string // hex
	plaintext  string
}

// ciphertextVectors are ciphertexts from eciesjs and eciesrs, with the
// receiver's private key and the Config that matches each one's options.
var ciphertextVectors = []ciphertextVector{
	{
		name:       "eciesjs",
		privkey:    bobPrivkeyHex,
		ciphertext: "b767b4557138a0769d4ffd0ba01fb457614ac6378bb4ad6c94952309dbce2c5778fd7e8430a9384006f1dd5a946075a57ed261c1d9c1b9dca9ad879d7f1febf0f392419223aaabf5bedd1fabd11cbc",
		plaintext:  "hello world🌍",
	},
	{
		name:       "eciesjs, empty message",
		privkey:    bobPrivkeyHex,
		ciphertext: "98d186512238baf1c64a1188cb113457d827097cbe0be5656dd4ede07705773d528e91d9712632df0888384c16eec4033e5f77b84843545c63caae436f7664f9",
		plaintext:  "",
	},
	{
		name:       "eciesjs, symmetricNonceLength 12",
		privkey:    bobPrivkeyHex,
		config:     shortNonce,
		ciphertext: "715c74b2c0d8de63098bac10b46a9040dcc294fbba03c4b4fb33daf42cb59a32c3738f54e17ae8dbd7e611b2a270aa76fd412c53aaf336f7d9ed80d19ff8347f00726c3802a5d987990278",
		plaintext:  "hello world🌍",
	},
	{
		name:       "eciesjs, xchacha20",
		privkey:    bobPrivkeyHex,
		config:     xchacha,
		ciphertext: "63c2d2f1d7e8b09ecf1aa4118a7317a71b3ed7e55f65deb5ab3e2140ae79af279cd45667769d5dcd10f5eb3db8d6464d9b0345e5ec004d30733ac33ba0a17f39925cae83857297e26d514470a8ba1332db897ad42b75c0",
		plaintext:  "hello world🌍",
	},
	{
		name:       "eciesrs",
		privkey:    "9434b8fc5036bf967b8483a1bf7378f094d90e01393e4e880db0080022ce6330",
		ciphertext: "02c351532928d20b9be0c354e029fd387e032d5318d71ca0ea361b8c62bae86794f6208f17b01affe66ab9edc728a25fac317b41dee123c3aee8684e9c771cfbc2c94c0fe0945ea7cad55b3eb11712",
		plaintext:  "hello world🌍",
	},
	{
		name:       "eciesrs, aes-short-nonce",
		privkey:    "abba7856619f7923038f03e7365bb166334075cc6b2d57a5c801776a8b506a52",
		config:     shortNonce,
		ciphertext: "0a16e5b8df916e845aca761353a4776f61785601768e21ca2b359c893d8a304b3cda271597715650d17f43b37379cd587d5466579e3a59da051b5ed49739a91c996cb34c65c8b7ae68fdf3",
		plaintext:  "hello world🌍",
	},
	{
		name:       "eciesrs, xchacha20",
		privkey:    "6e180c5ae2528fd4799111629b397b2faa48d8074f37cc686aa4139c74103049",
		config:     xchacha,
		ciphertext: "6093c37db0385e92860f1213a6e3c75f82b529fad9ddcfdfbcf997dcdf5d8166e275a5ff509362bb50fbbe4f9ef1617ae10c6a7e93f1ef7e5bed7da681278126cd8114f41843d7797007509565b4aca0a3dd473f48265b",
		plaintext:  "hello world🌍",
	},
}
