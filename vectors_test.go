package eciesgo_test

import "strings"

// The expected values in this file come from implementations other than this
// package, so a failing test means this package disagrees with them:
//
//   - eciesjs 0.5.2, which uses noble-curves for secp256k1
//   - the ecies/py demo server at https://demo.ecies.org/
//
// Both use the default configuration: secp256k1, an uncompressed ephemeral
// public key, HKDF-SHA256 over uncompressed points, and AES-256-GCM with a
// 16-byte nonce.

// The ciphertext vectors are encrypted to this key pair.
const (
	receiverPrivkeyHex = "95d3c5e483e9b1d4f5fc8e79b2deaf51362980de62dbb082a9a4257eef653d7d"
	receiverPubkeyHex  = "0498afe4f150642cd05cc9d2fa36458ce0a58567daeaf5fde7333ba9b403011140" +
		"a4e28911fcf83ab1f457a30b4959efc4b9306f514a4c3711a16a80e3b47eb58b"
)

// keyVectors pair private keys with their public keys, computed by eciesjs as
// PrivateKey.fromHex(privkey).publicKey.toHex(true) and .toHex(false).
var keyVectors = []struct {
	name         string
	privkey      string
	compressed   string
	uncompressed string
}{
	{
		name:       "even y",
		privkey:    "0000000000000000000000000000000000000000000000000000000000000002",
		compressed: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
		uncompressed: "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5" +
			"1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a",
	},
	{
		name:         "odd y",
		privkey:      receiverPrivkeyHex,
		compressed:   "0398afe4f150642cd05cc9d2fa36458ce0a58567daeaf5fde7333ba9b403011140",
		uncompressed: receiverPubkeyHex,
	},
	{
		name:       "x with a leading zero byte",
		privkey:    "0000000000000000000000000000000000000000000000000000000000000099",
		compressed: "0200e3ae1974566ca06cc516d47e0fb165a674a3dabcfca15e722f0e3450f45889",
		uncompressed: "0400e3ae1974566ca06cc516d47e0fb165a674a3dabcfca15e722f0e3450f45889" +
			"2aeabe7e4531510116217f07bf4d07300de97e4874f81f533420a72eeb0bd6a4",
	},
	{
		name:       "y with a leading zero byte",
		privkey:    "000000000000000000000000000000000000000000000000000000000000007a",
		compressed: "02139ae46a1133f1f9d23f25efba0f6dd87bf7ddaf568a5fb9e0a3bfda73176237",
		uncompressed: "04139ae46a1133f1f9d23f25efba0f6dd87bf7ddaf568a5fb9e0a3bfda73176237" +
			"00995e555c8aabd263fd238833a12188b8a5ffbeb480ba0e3e6ec481a8991472",
	},
}

// sharedKeyVectors hold the shared keys of private keys a and b, computed by
// eciesjs. encapsulated is a.encapsulate(b.publicKey): the key Encapsulate and
// Decapsulate return. ecdh is a.multiply(b.publicKey, true): the compressed
// shared point ECDH returns.
var sharedKeyVectors = []struct {
	name         string
	a, b         string
	encapsulated string
	ecdh         string
}{
	{
		name:         "odd y",
		a:            "0000000000000000000000000000000000000000000000000000000000000002",
		b:            "0000000000000000000000000000000000000000000000000000000000000003",
		encapsulated: "6f982d63e8590c9d9b5b4c1959ff80315d772edd8f60287c9361d548d5200f82",
		ecdh:         "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556",
	},
	{
		name:         "x with a leading zero byte",
		a:            receiverPrivkeyHex,
		b:            "00000000000000000000000000000000000000000000000000000000000000b7",
		encapsulated: "f1213f1e745928705308e3056a3174a205e6fc204e7cdbd1d74b4d048a38fdc7",
		ecdh:         "030096b602c8288b18ae03e127716fbc8c92af3d712b204a1e1dbac58e1daf263a",
	},
	{
		name:         "y with a leading zero byte, even y",
		a:            receiverPrivkeyHex,
		b:            "000000000000000000000000000000000000000000000000000000000000027b",
		encapsulated: "6685203761a2ef1cf10dd52f4107aa1db2ac1fe2d13c4711b0a05cc16e1d5d4b",
		ecdh:         "02a3b59c517240e6597ac948ba98a9d16402a33b980fd04626d2867267aa941928",
	},
}

// ciphertextVectors are encrypted to receiverPubkeyHex.
var ciphertextVectors = []struct {
	name       string
	plaintext  string
	ciphertext string
}{
	{
		name:      "eciesjs",
		plaintext: "helloworld🌍",
		ciphertext: "04a3258874b1cce0fffd056b0430cc9d337dadb77819e2acd74414ef0487066954" + // ephemeral public key
			"c5680272b2ac71fca236b82c34b3f9fb2feeeefe9e83a59d0a0d61e3e40b9dfc" +
			"aaad9e790c7bf16466051aaf84fc8f54" + // nonce
			"cc67bbe0f022c6cfa84237b965a9509c" + // tag
			"05281c99bac132d58145d03b3062", // encrypted message
	},
	{
		name:      "eciesjs, 100 bytes",
		plaintext: strings.Repeat("a", 100),
		ciphertext: "0473bc557d12544b0b818613c77052de62bf85549485cca99a7905241dcf8f315b" + // ephemeral public key
			"a2b4f275a252c7fee81ca1a149788e29501d86e32358b90accddc82ae257c3d8" +
			"6fd2fa74faac35093461cd0396027f26" + // nonce
			"91caf8384a0c38f8dd88554876af3a64" + // tag
			"e774624b65750c736a277049cacece8583c80c8de031c4ba26dfb5f87548efa8" + // encrypted message
			"88089c0210494c8687c74c9e999a77a8894c6fd3c49097de28207f94b4f6173f" +
			"6e6bb4f6f433b30e8eb7f067ecb7aab20cd08a1b42d6d66e7b20fa33422af42e" +
			"282696ac",
	},
	{
		name:      "ecies/py",
		plaintext: "helloworld🌍",
		ciphertext: "043a861b8f0a8ed21f2f2f0ba2cecebabe2a00f28ba453f3ea8029168124f1080f" + // ephemeral public key
			"74fd96db40a49e1561f156fdc6d26deaa390a3f5ff7a57ddaf0f14d8b316a524" +
			"68b3e7688a5d6384e444de127f6c118d" + // nonce
			"701a972d9bec1432ae441ad4ed7ba851" + // tag
			"6187be92d44765d5782e638e4ad9", // encrypted message
	},
}
