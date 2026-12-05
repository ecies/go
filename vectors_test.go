package eciesgo_test

import (
	"strings"

	ecies "github.com/ecies/go/v2"
)

// The expected values in this file come from implementations other than this
// package, so a failing test means this package disagrees with them:
//
//   - eciesjs 0.5.2, which uses noble-curves for secp256k1
//   - the ecies/py demo server at https://demo.ecies.org/
//   - eciesrs 0.2.15, for one XChaCha20-Poly1305 ciphertext
//
// The vectors use the default configuration: secp256k1, an uncompressed
// ephemeral public key, HKDF-SHA256 over uncompressed points, and AES-256-GCM
// with a 16-byte nonce. shortNonceCiphertextVectors differ only in their
// 12-byte nonce, and compressedKeyCiphertextVectors and
// xchachaCiphertextVectors in the options each one names.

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
	{
		name:       "smallest private key, 1",
		privkey:    "0000000000000000000000000000000000000000000000000000000000000001",
		compressed: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		uncompressed: "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
			"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
	},
	{
		name:       "largest private key, n-1",
		privkey:    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
		compressed: "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		uncompressed: "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
			"b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777",
	},
}

// curveOrder is n, the order of secp256k1. Valid private keys are 1 to n-1.
const curveOrder = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"

// fieldPrime is p, the secp256k1 field prime. Point coordinates are below p.
// p+1 reduces to 1, and the point with x = 1 has y = yOfX1.
const (
	fieldPrime      = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
	fieldPrimePlus1 = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30"
	yOfX1           = "4218f20ae6c646b363db68605822fb14264ca8d2587fdd6fbc750d587e76a7ee"
)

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
		name:      "eciesjs, empty message",
		plaintext: "",
		ciphertext: "04083e92a7be6c759cbd1c0003b5cabbc2c6b63b11eb39f040e8c0278b2038ee63" + // ephemeral public key
			"13892c767a3795ebf54f4c103a2114fd88464201d61dd0a864d4d0d57e427706" +
			"ed5b6e9c050f85d4df391a0b48c57b58" + // nonce
			"9549b3b399ff92650e61b73eb3846169", // tag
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

// shortNonceCiphertextVectors are encrypted to receiverPubkeyHex by eciesjs
// 0.5.2 with ECIES_CONFIG.symmetricNonceLength = 12.
var shortNonceCiphertextVectors = []struct {
	name       string
	plaintext  string
	ciphertext string
}{
	{
		name:      "eciesjs",
		plaintext: "helloworld",
		ciphertext: "04fb98513482e88bfb6a051c49498cfe4401ab1f06eb4306653f90cf220c105dfd" + // ephemeral public key
			"98f2d9c453fefa8279442a204b050729edfb8f42cd0d4f9768a781f8c05f797a" +
			"f4cc467905264af4d9efec4b" + // nonce
			"0639058e57266bba717d614ac6fc588c" + // tag
			"8a46fc5cf3c5fe32518a", // encrypted message
	},
	{
		name:      "eciesjs, empty message",
		plaintext: "",
		ciphertext: "049640254bec8b37510a167f2afcb920056f7000c2526e391d4c1508fcdf3dbccb" + // ephemeral public key
			"44fdb2896a75de1a8d68e5b9bf6c83da5e9eaee99e4e985fd4a775ed3b3f799e" +
			"38f11670b17bf19e9332a8b7" + // nonce
			"53a4aac7989f8ee82adbcd8bd0d93cf4", // tag
	},
}

// compressedKeyCiphertextVectors are encrypted to receiverPubkeyHex by eciesjs
// 0.5.2, with the Config options isEphemeralKeyCompressed, isHkdfKeyCompressed
// and symmetricNonceLength set as config shows.
var compressedKeyCiphertextVectors = []struct {
	name       string
	config     ecies.Config
	plaintext  string
	ciphertext string
}{
	{
		name:      "eciesjs, ephemeral key compressed",
		config:    ecies.Config{IsEphemeralKeyCompressed: true},
		plaintext: "helloworld",
		ciphertext: "036d866bf41465f86b6e4d034341f3caf904ce7bb8019ce93c50715eaabeb3fcd5" + // ephemeral public key
			"fbe24259a2c07f37f75037c5c4bb8a39" + // nonce
			"25221341f0c3e018a5d54f97e328671e" + // tag
			"39880d790d0618ee0665", // encrypted message
	},
	{
		name:      "eciesjs, ephemeral key compressed, empty message",
		config:    ecies.Config{IsEphemeralKeyCompressed: true},
		plaintext: "",
		ciphertext: "037089fbc2c34e4fb0a6226a16eb55ced4fd01e3ed949a34401344a6bcefc6172f" + // ephemeral public key
			"7c1c9ae0a1edeb4afa0a1cdd083b21b1" + // nonce
			"f4d54124f602a8a3062e528bc28ef4d4", // tag
	},
	{
		name:      "eciesjs, HKDF key compressed",
		config:    ecies.Config{IsHKDFKeyCompressed: true},
		plaintext: "helloworld",
		ciphertext: "04e6f79d5f3c2786a7e2b8260e0d920d1648d833d60a4661c1fd5b8734b95ad5c2" + // ephemeral public key
			"c9e3b93bd021074aec2da809813ee18742c3224d5c2bbbc5a8e444f7456948f1" +
			"82180a5dff6bdfacbb15a683938e0c64" + // nonce
			"b98c9818bd8077df5bef7b580e4ce90a" + // tag
			"7e22547f55a6598fe29e", // encrypted message
	},
	{
		name:      "eciesjs, HKDF key compressed, empty message",
		config:    ecies.Config{IsHKDFKeyCompressed: true},
		plaintext: "",
		ciphertext: "04f7d4e237ec5d47780ca5425ae6433b4b82b84a5b483a059cc9f44851d4f373b3" + // ephemeral public key
			"e5dd93b678e516c531fbb6a91fa3637f96631693c4ae30ae6ada861dfa02759a" +
			"2bcd90c087b5d4b7ba8d9aa741c2d501" + // nonce
			"1657ef58dcd574c1efd8b6a8af6cb4d7", // tag
	},
	{
		name:      "eciesjs, both compressed",
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true},
		plaintext: "helloworld",
		ciphertext: "03021db2dbc694b8f553025f8d335ae3f05ec061d4091c45d827e93895a84553aa" + // ephemeral public key
			"e9331d12bd422eadd74d1004c6239a82" + // nonce
			"2d7483ae40ee011c3d4ed48dd6515553" + // tag
			"8d3edb36d771b5b28ff7", // encrypted message
	},
	{
		name:      "eciesjs, both compressed, empty message",
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true},
		plaintext: "",
		ciphertext: "026a324dda742bd82f630d6622cca0255244f8b6a8175ddb9ecf5e195224b91f18" + // ephemeral public key
			"53868227c462ca30ac800bf11d1f0497" + // nonce
			"1cbaf4558b03fe1ac7d6262b5460eb03", // tag
	},
	{
		name:      "eciesjs, both compressed, 12-byte nonce",
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricNonceLength: 12},
		plaintext: "helloworld",
		ciphertext: "020180a7d1d6f20f675bb65bd83380413ec1e22c3f824060e78a451d2269237d8c" + // ephemeral public key
			"2c8af9339576fa27de0fc08c" + // nonce
			"9d504d54ab412d21abd7d2dd35fa45a8" + // tag
			"bd74b84f617fe0ff1735", // encrypted message
	},
	{
		name:      "eciesjs, both compressed, 12-byte nonce, empty message",
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricNonceLength: 12},
		plaintext: "",
		ciphertext: "03193dd679860c1a56aad53af913ff822625439a20e68a262d481c6b5439b007a4" + // ephemeral public key
			"977a9d61f20d7ed65f439c74" + // nonce
			"1dabf7787af6740370d6a6c2b83d7ab6", // tag
	},
}

// xchachaCiphertextVectors use XChaCha20-Poly1305. eciesjs 0.5.2 encrypted
// the first six to receiverPubkeyHex, with ECIES_CONFIG.symmetricAlgorithm =
// "xchacha20" and the other options set as config shows. The last is
// test_known_encrypted_xchacha20 in src/elliptic/secp256k1.rs of eciesrs
// 0.2.15, built with the xchacha20 feature, and has its own private key.
var xchachaCiphertextVectors = []struct {
	name       string
	privkey    string
	config     ecies.Config
	plaintext  string
	ciphertext string
}{
	{
		name:      "eciesjs",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305},
		plaintext: "helloworld",
		ciphertext: "04712581808761e3a713834126bb43a0a90f932963201fcea23a8bd44741070ef3" + // ephemeral public key
			"c5f7266d67ab484da7620f754c33926a85a41d09a421832b4157b9e202992db7" +
			"dbf83842eaa36f06769b9457b018185a0e402d8880a945bf" + // nonce
			"e62204e2030c249c2d05396e8d15327e" + // tag
			"8598ed0cf52f5a3a2c87", // encrypted message
	},
	{
		name:      "eciesjs, empty message",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305},
		plaintext: "",
		ciphertext: "0479395abb2f96993cf4849999bc2f8ca6f06042474b318257f69571a6e99dbf3c" + // ephemeral public key
			"d6f1acf734b157bf30d668776c81dc59d278b4fe9ca8aaf7d01ce93fb68a0c86" +
			"25644be2036fae7371b6dfa3dc84da5a74583d479aefbc7f" + // nonce
			"0f64c64eac454692b707f4bcbdab8e39", // tag
	},
	{
		name:      "eciesjs, both compressed",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricAlgorithm: ecies.XChaCha20Poly1305},
		plaintext: "helloworld",
		ciphertext: "02078303c7eece6608c45112e340fc3146b8fa0d16038cce2802d27e4396c0a169" + // ephemeral public key
			"fa6134102ef2afe32244fd616a794e8c5f74026f75e5b3e6" + // nonce
			"4ce0685697fb81a9f426e68b9fe0151c" + // tag
			"0bef48d98445881349cc", // encrypted message
	},
	{
		name:      "eciesjs, both compressed, empty message",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{IsEphemeralKeyCompressed: true, IsHKDFKeyCompressed: true, SymmetricAlgorithm: ecies.XChaCha20Poly1305},
		plaintext: "",
		ciphertext: "0331f9691f414ec8cf4f64785dc416b3618f58956030d4617e109877ae067270ee" + // ephemeral public key
			"5471e937f908729cf99e0247a71e903002a808b37bd8d9d4" + // nonce
			"7d5cd775ea05262f0c2673d6a0d0bfc8", // tag
	},
	// eciesjs ignores symmetricNonceLength = 12 with XChaCha20-Poly1305: the
	// nonce is still 24 bytes.
	{
		name:      "eciesjs, 12-byte AES nonce",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305, SymmetricNonceLength: 12},
		plaintext: "helloworld",
		ciphertext: "049bd4adce13f0ec7230380a25db05b3f667d23b83ceff36a49cbd905f8fcc860c" + // ephemeral public key
			"e9c26925fdedc8fbf49a541ee65ccb3c29b8d6571ab284a8ee1f1a3461d99159" +
			"ac049dde2da125ab57290fd2e56b9927cd54e950abfaee5f" + // nonce
			"426b6bcf0fd3f916a9b19cea4e6748ba" + // tag
			"489d4ee943d091bd627a", // encrypted message
	},
	{
		name:      "eciesjs, 12-byte AES nonce, empty message",
		privkey:   receiverPrivkeyHex,
		config:    ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305, SymmetricNonceLength: 12},
		plaintext: "",
		ciphertext: "04a0270073b2d844f66597ecfd53a13921bf51e1d23d3b02cdcce08405ba3117a7" + // ephemeral public key
			"ccde5f5083a1ae2d8a64a0ace35ee4932fa885b1072c6968fab11b3b2c548b52" +
			"3945b3e8dc840b7eef7d06cedea761e9e90e22b8d1944a5e" + // nonce
			"1d46a280ba2418cbfa7de2bfb17c9904", // tag
	},
	{
		name:      "eciesrs",
		privkey:   "9445d8b9911622546a266b2e663bf2b498073a64279409afb9ef20f8259c651f",
		config:    ecies.Config{SymmetricAlgorithm: ecies.XChaCha20Poly1305},
		plaintext: "hello world🌍",
		ciphertext: "04eaf35ad4dde0ace3f673fec6be164dc68e11aa9c1988d4c1b91f0ccdef94cf59" + // ephemeral public key
			"1aae4e9daf5f8a87837136fc70811df852015a8b4e2cb374c27db16933536085" +
			"f34470ffef72667bbe984c145302fc8d37f66563339c47f4" + // nonce
			"1ef871ee0ebda8c1bad133c3b203c769" + // tag
			"cb694e5adbd6c9f02b2eedd939875a", // encrypted message
	},
}
