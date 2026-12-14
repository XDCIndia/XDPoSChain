// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"bytes"
	"encoding/binary"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// leanXMSS over Keccak-256, the 144-bit profile of leanVM crates/lean_xmss at
// c61a17c4349fc810cb3715cf6d7ae71a871da365 (tag bindings-v0.23.0-beta.3), the
// revision xOneRS pins in crates/xone-pq-profile/Cargo.toml. Verify only.
// This parameter set has no scheme id: it is not 0x0006 (2,404-byte signature).
const (
	leanN           = 18
	leanV           = 72 // 8*N/W
	leanChainLen    = 4  // 2^W, W = 2
	leanTargetSum   = 147
	leanLogLifetime = 32

	LeanXMSSPublicKeySize = leanN + leanN                                   // 36: root || public parameter
	LeanXMSSSignatureSize = 4 + leanN + leanV*leanN + leanLogLifetime*leanN // 1,894

	adrsChain  = 0
	adrsWotsPK = 1
	adrsTree   = 2
)

var leanContext = []byte("leanXMSS:n18:h32:w4v72T147")

// leanFrame is FIPS 205's pure framing 0 || len(ctx) || ctx.
var leanFrame = append([]byte{0, byte(len(leanContext))}, leanContext...)

// leanAdrs is FIPS 205's 22-byte compressed address at layer 0 and tree 0.
func leanAdrs(typ byte, keypair, w2, w3 uint32) []byte {
	a := make([]byte, 22)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], keypair)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}

// leanTh is Th(P, A, x) = Truncate_18(Keccak-256(P || A || x)).
func leanTh(pp, a []byte, x ...[]byte) []byte {
	parts := append([][]byte{pp, a}, x...)
	return crypto.Keccak256(parts...)[:leanN]
}

// LeanXMSSLeafIndex returns the leaf index a signature carries (little-endian u32).
func LeanXMSSLeafIndex(sig []byte) (uint32, bool) {
	if len(sig) != LeanXMSSSignatureSize {
		return 0, false
	}
	return binary.LittleEndian.Uint32(sig[:4]), true
}

// VerifyLeanXMSS checks a 1,894-byte signature over a 36-byte message under a
// 36-byte public key. It returns the carried leaf index and whether it verified.
func VerifyLeanXMSS(pk, msg, sig []byte) (uint32, bool) {
	if len(pk) != LeanXMSSPublicKeySize || len(msg) != 36 || len(sig) != LeanXMSSSignatureSize {
		return 0, false
	}
	root, pp := pk[:leanN], pk[leanN:]
	e := binary.LittleEndian.Uint32(sig[:4])
	randomizer := sig[4 : 4+leanN]
	values := sig[4+leanN : 4+leanN+leanV*leanN]
	path := sig[4+leanN+leanV*leanN:]

	var be [4]byte
	binary.BigEndian.PutUint32(be[:], e)
	digest := crypto.Keccak256(randomizer, pp, root, leanFrame, msg, be[:])
	// The digest's first n bytes as v two-bit digits, most significant first,
	// must sum to T (a codeword).
	var x [leanV]byte
	sum := 0
	for i := 0; i < leanV; i++ {
		x[i] = (digest[i/4] >> (6 - 2*(i%4))) & 3
		sum += int(x[i])
	}
	if sum != leanTargetSum {
		return e, false
	}
	ends := make([]byte, 0, leanV*leanN)
	for i := 0; i < leanV; i++ {
		v := values[i*leanN : (i+1)*leanN]
		for j := int(x[i]); j < leanChainLen-1; j++ {
			v = leanTh(pp, leanAdrs(adrsChain, e, uint32(i), uint32(j)), v)
		}
		ends = append(ends, v...)
	}
	cur := leanTh(pp, leanAdrs(adrsWotsPK, e, 0, 0), ends)
	idx := uint64(e)
	for z := 0; z < leanLogLifetime; z++ {
		sib := path[z*leanN : (z+1)*leanN]
		var left, right []byte
		if (idx>>z)&1 == 0 {
			left, right = cur, sib
		} else {
			left, right = sib, cur
		}
		cur = leanTh(pp, leanAdrs(adrsTree, 0, uint32(z+1), uint32((idx>>z)>>1)), left, right)
	}
	return e, bytes.Equal(cur, root)
}
