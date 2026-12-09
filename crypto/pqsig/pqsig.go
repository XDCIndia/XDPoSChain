// Copyright (c) 2026 XDC Network
// Package pqsig verifies and signs using the post-quantum schemes on XDC QNet
// 5051: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), both in pure
// mode with an empty context (docs/xdc/pq-5051-format.md).
package pqsig

import (
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// Key and signature sizes in bytes.
const (
	MLDSA65PublicKeySize        = mldsa65.PublicKeySize // 1,952
	MLDSA65SignatureSize        = mldsa65.SignatureSize // 3,309
	MLDSA65SeedSize             = mldsa65.SeedSize      // 32
	SLHDSASHA2128sPublicKeySize = 32
	SLHDSASHA2128sSignatureSize = 7856
)

// MLDSA65Verify reports whether sig is a valid ML-DSA-65 signature of msg by
// the encoded public key pk. Any malformed input gives false.
func MLDSA65Verify(pk, sig, msg []byte) bool {
	return verifyMLDSA65(pk, sig, msg, nil)
}

// MLDSA65KeyFromSeed returns the 1,952-byte ML-DSA-65 public key for seed.
func MLDSA65KeyFromSeed(seed [MLDSA65SeedSize]byte) []byte {
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	b, err := pk.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

// MLDSA65GenerateKey generates a fresh ML-DSA-65 key using rand.
func MLDSA65GenerateKey(rand io.Reader) (seed [MLDSA65SeedSize]byte, pk []byte, err error) {
	pub, sk, err := mldsa65.GenerateKey(rand)
	if err != nil {
		return seed, nil, err
	}
	copy(seed[:], sk.Seed())
	pk, err = pub.MarshalBinary()
	return seed, pk, err
}

// MLDSA65Sign returns the 3,309-byte deterministic ML-DSA-65 signature of msg
// under seed, using pure mode with an empty context (FIPS 204 Algorithm 2).
func MLDSA65Sign(seed [MLDSA65SeedSize]byte, msg []byte) (sig []byte, ok bool) {
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	buf := make([]byte, MLDSA65SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, buf); err != nil {
		return nil, false
	}
	return buf, true
}

// SLHDSASHA2128sVerify reports whether sig is a valid SLH-DSA-SHA2-128s
// signature of msg by the encoded public key pk. Any malformed input gives false.
func SLHDSASHA2128sVerify(pk, sig, msg []byte) bool {
	return verifySLHDSASHA2128s(pk, sig, msg, nil)
}

func verifyMLDSA65(pk, sig, msg, ctx []byte) bool {
	var key mldsa65.PublicKey
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return mldsa65.Verify(&key, msg, ctx, sig)
}

func verifySLHDSASHA2128s(pk, sig, msg, ctx []byte) bool {
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, ctx)
}
