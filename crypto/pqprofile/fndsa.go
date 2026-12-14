// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"math/bits"

	"golang.org/x/crypto/sha3"
)

// Verify side of fn-dsa 0.4.0 (Thomas Pornin, MIT or Unlicense), degrees 512
// and 1024: the exact crate xOneRS pins for the Falcon-512 and Falcon-1024
// profile pairs. It is not
// the round-3 Falcon verifier of crypto/pqsig. fn-dsa encodes the public key as
// h in NTT form (14-bit little-endian packing), decodes the compressed
// signature LSB first, reads HashToPoint words little-endian and hashes the key
// and the context into mu. The round-3 verifier refuses these signatures
// (TestProfileFalconIsNotRound3). The NTT, the Montgomery arithmetic and the
// norm check are ported line for line from fn-dsa-comm src/mq.rs.
const (
	fndsaQ      = 12289
	fndsaLogN   = 9
	fndsaN      = 1 << fndsaLogN
	fndsaBInf   = 840
	fndsaSQBeta = 34034726 // SQBETA[9]
	fndsaKeyLen = 1 + 7*(fndsaN/4)
	fndsaSigLen = 666
	fndsaHeader = 0x30 + fndsaLogN // the library's signature header

	// Degree 1024 (the ecdsa+falcon1024 pair, scheme row 0x000a).
	fndsa1024LogN   = 10
	fndsa1024N      = 1 << fndsa1024LogN
	fndsa1024SQBeta = 70265242 // SQBETA[10]
	fndsa1024KeyLen = 1 + 7*(fndsa1024N/4)
	fndsa1024SigLen = 1280
)

// fndsaParams is (key bytes, signature bytes, squared-norm bound) of fn-dsa at
// degree 2^logn for the two degrees the profile uses; ok false for any other.
func fndsaParams(logn uint) (keyLen, sigLen int, sqBeta uint32, ok bool) {
	switch logn {
	case fndsaLogN:
		return fndsaKeyLen, fndsaSigLen, fndsaSQBeta, true
	case fndsa1024LogN:
		return fndsa1024KeyLen, fndsa1024SigLen, fndsa1024SQBeta, true
	}
	return 0, 0, 0, false
}

// fndsaModqDecode is codec::modq_decode: 4 coefficients of 14 bits per 7 bytes,
// little-endian, each below q.
func fndsaModqDecode(d []byte, h []uint32) bool {
	if len(d) != 7*(len(h)/4) {
		return false
	}
	for i := 0; i < len(h)/4; i++ {
		var x uint64
		for k := 0; k < 7; k++ {
			x |= uint64(d[7*i+k]) << (8 * k)
		}
		for k := 0; k < 4; k++ {
			v := uint32(x>>(14*k)) & 0x3FFF
			if v >= fndsaQ {
				return false
			}
			h[4*i+k] = v
		}
	}
	return true
}

// fndsaCompDecode is codec::comp_decode (Golomb-Rice, LSB first).
func fndsaCompDecode(d []byte, v []int32) bool {
	j := 0
	var acc, accLen uint32
	for i := range v {
		if j >= len(d) {
			return false
		}
		acc |= uint32(d[j]) << accLen
		j++
		s := acc & 1
		m := (acc >> 1) & 0x7F
		acc >>= 8
		if acc == 0 {
			if j >= len(d) {
				return false
			}
			acc |= uint32(d[j]) << accLen
			j++
			accLen += 8
			if acc == 0 {
				return false
			}
		}
		tz := uint32(0)
		for (acc>>tz)&1 == 0 {
			tz++
		}
		m += tz << 7
		if m > fndsaBInf {
			return false
		}
		acc >>= tz + 1
		accLen -= tz + 1
		if s == 1 && m == 0 {
			return false // "-0"
		}
		if s == 1 {
			v[i] = -int32(m)
		} else {
			v[i] = int32(m)
		}
	}
	if acc != 0 {
		return false
	}
	for k := j; k < len(d); k++ {
		if d[k] != 0 {
			return false
		}
	}
	return true
}

// fndsaHashToPoint is fn_dsa_comm::hash_to_point (16-bit little-endian words).
func fndsaHashToPoint(nonce, mu []byte, c []uint32) {
	h := sha3.NewShake256()
	h.Write(nonce)
	h.Write(mu)
	var b [2]byte
	for i := 0; i < len(c); {
		h.Read(b[:])
		w := uint32(b[0]) | uint32(b[1])<<8
		if w < 61445 {
			c[i] = w % fndsaQ
			i++
		}
	}
}

// Arithmetic modulo q of fn-dsa-comm mq.rs: internal representation is [1, q]
// (zero is q), Montgomery multiplication by 2^32.
const (
	fndsaQ1I = 4143984639
	fndsaR2  = 5664
)

func mqAdd(x, y uint32) uint32 {
	a := fndsaQ - (x + y)
	b := a + (fndsaQ & (a >> 16))
	return fndsaQ - b
}

func mqSub(x, y uint32) uint32 {
	a := y - x
	b := a + (fndsaQ & (a >> 16))
	return fndsaQ - b
}

func mqHalf(x uint32) uint32 { return (x + ((-(x & 1)) & fndsaQ)) >> 1 }

func mqMred(x uint32) uint32 {
	b := x * fndsaQ1I
	c := (b >> 16) * fndsaQ
	return (c >> 16) + 1
}

func mqMmul(x, y uint32) uint32 { return mqMred(x * y) }

func mqExtToInt(a []uint32) {
	for i, x := range a {
		a[i] = x + (fndsaQ & ((x - 1) >> 16))
	}
}

func mqIntToExt(a []uint32) {
	for i, v := range a {
		x := v - fndsaQ
		a[i] = x + (fndsaQ & (x >> 16))
	}
}

func mqIntToNTT(a []uint32) {
	t := len(a)
	logn := bits.TrailingZeros(uint(len(a)))
	for lm := 0; lm < logn; lm++ {
		m := 1 << lm
		ht := t >> 1
		j0 := 0
		for i := 0; i < m; i++ {
			s := uint32(fndsaGM[i+m])
			for j := 0; j < ht; j++ {
				j1 := j0 + j
				j2 := j1 + ht
				x1 := a[j1]
				x2 := mqMmul(a[j2], s)
				a[j1] = mqAdd(x1, x2)
				a[j2] = mqSub(x1, x2)
			}
			j0 += t
		}
		t = ht
	}
}

func mqNTTToInt(a []uint32) {
	t := 1
	logn := bits.TrailingZeros(uint(len(a)))
	for lm := 0; lm < logn; lm++ {
		hm := 1 << (logn - 1 - lm)
		dt := t << 1
		j0 := 0
		for i := 0; i < hm; i++ {
			s := uint32(fndsaIGM[i+hm])
			for j := 0; j < t; j++ {
				j1 := j0 + j
				j2 := j1 + t
				x1, x2 := a[j1], a[j2]
				a[j1] = mqHalf(mqAdd(x1, x2))
				a[j2] = mqMmul(mqSub(x1, x2), s)
			}
			j0 += dt
		}
		t = dt
	}
}

// mqSqnormBinf is mqpoly_sqnorm_binf: the squared norm of a polynomial in
// external representation, or 2^32-1 when it exceeds 2^31-1 or a coefficient
// is above B_INF in absolute value.
func mqSqnormBinf(a []uint32) uint32 {
	var s, sat uint32
	for _, x := range a {
		m := (((fndsaQ - 1) >> 1) - x) >> 16
		y := int32(x - (m & fndsaQ))
		s += uint32(y * y)
		sat |= s
		sat |= uint32(fndsaBInf - y)
		sat |= uint32(fndsaBInf + y)
	}
	return s | (-(sat >> 31))
}

// fndsaVerifyMu is verify_inner of fn-dsa-vrfy 0.4.0 for degree 512: sig with
// the library header 0x39 over the 64-byte mu. The encoded key is h in NTT form.
func fndsaVerifyMu(pk, sig, mu []byte) bool { return fndsaVerifyMuLogN(fndsaLogN, pk, sig, mu) }

// fndsaVerifyMuLogN is verify_inner of fn-dsa-vrfy 0.4.0 at degree 2^logn
// (9 or 10): sig with the library header 0x30|logn over the 64-byte mu, the
// key header logn. Every step is the degree-generic one of the crate; the GM
// and iGM tables are the crate's 1024-entry tables, of which degree 512 reads
// the first half.
func fndsaVerifyMuLogN(logn uint, pk, sig, mu []byte) bool {
	keyLen, sigLen, sqBeta, ok := fndsaParams(logn)
	if !ok || len(pk) != keyLen || pk[0] != byte(logn) || len(sig) != sigLen || sig[0] != byte(0x30+logn) || len(mu) != 64 {
		return false
	}
	n := 1 << logn
	h := make([]uint32, n)
	if !fndsaModqDecode(pk[1:], h) {
		return false
	}
	mqExtToInt(h)
	s2 := make([]int32, n)
	if !fndsaCompDecode(sig[41:], s2) {
		return false
	}
	var norm2 uint32
	for _, x := range s2 {
		norm2 += uint32(x * x)
	}
	t1 := make([]uint32, n)
	fndsaHashToPoint(sig[1:41], mu, t1)
	mqExtToInt(t1)
	t2 := make([]uint32, n)
	for i, v := range s2 {
		x := uint32(v)
		t2[i] = (x + ((x >> 16) & fndsaQ)) & 0xFFFF // mqpoly_signed_to_ext
	}
	mqExtToInt(t2)
	mqIntToNTT(t2)
	for i := range t2 {
		t2[i] = mqMmul(mqMmul(t2[i], h[i]), fndsaR2)
	}
	mqNTTToInt(t2)
	for i := range t1 {
		t1[i] = mqSub(t1[i], t2[i])
	}
	mqIntToExt(t1)
	norm1 := mqSqnormBinf(t1)
	return norm1 < -norm2 && norm1+norm2 <= sqBeta
}

// falconMu is fn-dsa compute_mu for HASH_ID_RAW:
// SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || m), 64 bytes.
func falconMu(pk, ctx, m []byte) []byte {
	hk := make([]byte, 64)
	sha3.ShakeSum256(hk, pk)
	h := sha3.NewShake256()
	h.Write(hk)
	h.Write([]byte{0x00, byte(len(ctx))})
	h.Write(ctx)
	h.Write(m)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu
}

// VerifyFalcon512 is pair.rs falcon_verify: a 666-byte signature with the
// profile header 0x29 over m with context ctx under an 897-byte key. The header
// is swapped to the library's 0x39 before the library check.
func VerifyFalcon512(pk, m, ctx, sig []byte) bool {
	if len(sig) != fndsaSigLen || sig[0] != 0x29 || len(ctx) > 255 {
		return false
	}
	if len(pk) != fndsaKeyLen || pk[0] != fndsaLogN {
		return false
	}
	s := append([]byte(nil), sig...)
	s[0] = fndsaHeader
	return fndsaVerifyMu(pk, s, falconMu(pk, ctx, m))
}

// VerifyFalcon1024 is pair.rs falcon1024_verify: a 1,280-byte signature with
// the profile header 0x2a over m with context ctx under a 1,793-byte key
// (header 0x0a). The header is swapped to the library's 0x3a before the check.
func VerifyFalcon1024(pk, m, ctx, sig []byte) bool {
	if len(sig) != fndsa1024SigLen || sig[0] != 0x2a || len(ctx) > 255 {
		return false
	}
	if len(pk) != fndsa1024KeyLen || pk[0] != fndsa1024LogN {
		return false
	}
	s := append([]byte(nil), sig...)
	s[0] = 0x30 + fndsa1024LogN
	return fndsaVerifyMuLogN(fndsa1024LogN, pk, s, falconMu(pk, ctx, m))
}
