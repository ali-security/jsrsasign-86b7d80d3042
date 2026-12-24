// Seal: runs the CVE-2026-155023 DSA checks against the shipped npm bundle
// (npm/lib/jsrsasign.js, built from the minified jsrsasign-all-min.js), since the
// QUnit pages in test/qunit-do-dsa.html load src/dsa-2.0.js instead.
// Kept under .github/ so it is not packed into the published tarball.
var assert = require('assert');
var rs = require('../../npm/lib/jsrsasign.js');
var KJUR = rs.KJUR, BigInteger = rs.BigInteger;

var p = new BigInteger("9ed327a12407c8d2dc9a6b9359fbc48f2a317504f33b48661c4b03778f55b818af219285bbcdfa60f63f96f5c3c06738d72432a36f46d6490a0fe70238517671e7abdb430c4ffb74a17fb6d0ceceee28fddb49273bcd165a520e4a9717b4d27ef06f3417df6a9ea2da35058f119ae76ac8095a2c45ee576c3dfe8253f3449a4f", 16);
var q = new BigInteger("832124c3188298f8d6dd1ad84121c2ef33a5d52b", 16);
var g = new BigInteger("711ac4053baf502aa0a09abcb7af72885495e1efb0de129d93c7bb16f0e4b80a1a10d0409ed52bcd0df0b5511f6e08f74715517e9406edd45d78f0ef15d92b27ef398ea7bf9365fa13591322149fa84635187da277f15cbc8c9a28423feb233221e5d1ad36d926d2e1e0c770f34dc04a616f55685222a9b1cf4f8ecf87c19b7e", 16);
var y = new BigInteger("8cafd9654ce51818e154613bd0b14ee974fbdffc5a19802c4301302bc854d5e17daf0d6745a4aaa8e46ff96b57c89371fa72cca12a2248821645d1ff75869a2549ad7fd110ceefea5616d00be5941036e1a2d87bbcf0bfbe6c3b1e18ba0d3b3af6d34bacf613270a0b5f67c78668e4ba5b3ec0aa28e762ea1f9f2e0167e0523b", 16);
var x = new BigInteger("73b3538660ceac98a3bf48e53f88b4e124657c21", 16);

describe("DSA setPrivate key validation (shipped bundle, CVE-2026-155023)", function() {
    it('rejects g=1 and y=1, so the (r=1, s=1) forgery does not verify', function() {
	// with g=1 and y=1, v = ((g^u1 y^u2) mod p) mod q is always 1.
	var sHashHex = KJUR.crypto.Util.hashString("forged message", "sha1");
	var dsa = new KJUR.crypto.DSA();
	var forged = false;
	assert.throws(function() {
	    dsa.setPrivate(p, q, BigInteger.ONE, BigInteger.ONE, x);
	    forged = dsa.verifyWithMessageHash(sHashHex, "3006020101020101");
	}, /invalid DSA public key/);
	assert.equal(forged, false);
    });

    it('rejects g=1 with or without y', function() {
	assert.throws(function() {
	    new KJUR.crypto.DSA().setPrivate(p, q, BigInteger.ONE, y, x);
	}, /invalid DSA public key/);
	assert.throws(function() {
	    new KJUR.crypto.DSA().setPrivate(p, q, BigInteger.ONE, null, x);
	}, /invalid DSA public key/);
    });

    it('rejects y=1 and y=p', function() {
	assert.throws(function() {
	    new KJUR.crypto.DSA().setPrivate(p, q, g, BigInteger.ONE, x);
	}, /invalid DSA public key/);
	assert.throws(function() {
	    new KJUR.crypto.DSA().setPrivate(p, q, g, p, x);
	}, /invalid DSA public key/);
    });

    it('rejects g=1 and y=1 through setPrivateHex', function() {
	assert.throws(function() {
	    new KJUR.crypto.DSA().setPrivateHex(p.toString(16), q.toString(16),
						"01", "01", x.toString(16));
	}, /invalid DSA public key/);
    });

    it('accepts a valid key with and without y, and signs and verifies', function() {
	var dsa1 = new KJUR.crypto.DSA();
	dsa1.setPrivate(p, q, g, y, x);
	assert.equal(dsa1.isPrivate, true);
	assert.equal(y.compareTo(dsa1.y), 0);

	var dsa2 = new KJUR.crypto.DSA();
	dsa2.setPrivate(p, q, g, null, x);
	assert.equal(dsa2.isPrivate, true);
	assert.equal(dsa2.y, null);

	var sHashHex = KJUR.crypto.Util.hashString("message", "sha1");
	var hSig = dsa1.signWithMessageHash(sHashHex);
	var pub = new KJUR.crypto.DSA();
	pub.setPublic(p, q, g, y);
	assert.equal(pub.verifyWithMessageHash(sHashHex, hSig), true);
    });
});
