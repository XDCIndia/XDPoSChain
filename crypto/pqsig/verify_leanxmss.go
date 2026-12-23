// Copyright (c) 2026 XDC Network

package pqsig

import (
	"bytes"
	"encoding/binary"
	"math/bits"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// Verify-only leanXMSS for the generic PQ_VERIFY precompile (0x0101). These
// stateful schemes are never account schemes: Verify keeps refusing 0x0006.
//
// Ports of xOneRS crates/xone-evm/src/pq_leanxmss.rs (0x0006) and
// pq_leanxmss_160.rs (0x0016), as xOneGo pkg/pqcrypto/leanxmss.go.

// AlgLeanXMSS160 is leanXMSS-Keccak256-160 (h=32, w=4, T=160).
const AlgLeanXMSS160 uint16 = 0x0016

// Sizes of the two leanXMSS schemes of PQ_VERIFY.
const (
	LeanXMSS2L16PublicKeySize = 32
	LeanXMSS2L16SignatureSize = 2404
	LeanXMSS160PublicKeySize  = 40
	LeanXMSS160SignatureSize  = 2264
)

// leanXMSS-Keccak256-2L16 (0x0006): two layers of XMSS of height 16 over
// WOTS+C keys, Th(P, A, M) = Keccak-256(P | A | M)[:16] with the 16-byte
// address [lo:4 LE | hi:3 LE | t + 32*step:1 | zero:8].
const (
	x16N          = 16
	x16MsgLen     = 32
	x16RandLen    = 16
	x16V          = 58  // chains: 64 digest digits less the 6 ground to zero
	x16TargetSum  = 106 // digit sum of a codeword
	x16ChainLen   = 4   // 2^w, w = 2
	x16Height     = 16  // height of each layer's tree
	x16LayerSig   = x16RandLen + (x16V+x16Height)*x16N
	x16TweakChain = 1
	x16TweakLeaf  = 2
	x16TweakNode  = 3
	x16TweakMsg   = 12
	x16Top        = 1 << 23 // the top layer's flag in hi
)

func x16Th(pp []byte, t, step byte, hi, lo uint32, parts ...[]byte) [x16N]byte {
	var a [16]byte
	binary.LittleEndian.PutUint32(a[0:4], lo)
	var h [4]byte
	binary.LittleEndian.PutUint32(h[:], hi)
	copy(a[4:7], h[:3])
	a[7] = t | step<<5
	var out [x16N]byte
	copy(out[:], crypto.Keccak256(append([][]byte{pp, a[:]}, parts...)...))
	return out
}

func x16LayerHi(layer, field uint32) uint32 { return field | layer*x16Top }

// x16Codeword returns the first V digits of d if it is a codeword: its digits
// past the Vth are zero and the others sum to the target.
func x16Codeword(d *[x16N]byte, digits *[x16V]byte) bool {
	lo, hi := binary.LittleEndian.Uint64(d[0:8]), binary.LittleEndian.Uint64(d[8:16])
	const low = 0x5555555555555555
	sum := bits.OnesCount64(lo&low) + bits.OnesCount64(hi&low) + 2*(bits.OnesCount64(lo&^low)+bits.OnesCount64(hi&^low))
	if hi>>(2*x16V-64) != 0 || sum != x16TargetSum {
		return false
	}
	for i := 0; i < x16V; i++ {
		if i < 32 {
			digits[i] = byte(lo>>(2*i)) & 3
		} else {
			digits[i] = byte(hi>>(2*(i-32))) & 3
		}
	}
	return true
}

// x16LayerRoot is the root one layer's signature of message by key e reaches.
func x16LayerRoot(pp []byte, layer, e uint32, message, sig []byte) ([x16N]byte, bool) {
	randomizer := sig[:x16RandLen]
	chains := sig[x16RandLen : x16RandLen+x16V*x16N]
	path := sig[x16RandLen+x16V*x16N:]
	d := x16Th(pp, x16TweakMsg, 0, x16LayerHi(layer, 0), e, message, randomizer)
	var digits [x16V]byte
	if !x16Codeword(&d, &digits) {
		return d, false
	}
	ends := make([]byte, 0, x16V*x16N)
	var idx [16]byte
	for i := 0; i < x16V; i++ {
		var value [x16N]byte
		copy(value[:], chains[i*x16N:])
		binary.LittleEndian.PutUint64(idx[:8], uint64(i))
		for from := int(digits[i]); from < x16ChainLen-1; from++ {
			value = x16Th(pp, x16TweakChain, byte(from), x16LayerHi(layer, 0), e, value[:], idx[:])
		}
		ends = append(ends, value[:]...)
	}
	cur := x16Th(pp, x16TweakLeaf, 0, x16LayerHi(layer, 0), e, ends)
	for z := 0; z < x16Height; z++ {
		sib := path[z*x16N : (z+1)*x16N]
		var children [2 * x16N]byte
		if (e>>z)&1 == 0 {
			copy(children[:x16N], cur[:])
			copy(children[x16N:], sib)
		} else {
			copy(children[:x16N], sib)
			copy(children[x16N:], cur[:])
		}
		cur = x16Th(pp, x16TweakNode, 0, x16LayerHi(layer, uint32(z+1)), e>>(z+1), children[:])
	}
	return cur, true
}

// VerifyLeanXMSS2L16 checks a 0x0006 signature: 32-byte key (root then public
// parameter), 32-byte message, 2,404-byte signature (4-byte little-endian leaf
// index, then the bottom and top layer signatures).
func VerifyLeanXMSS2L16(pk, msg, sig []byte) bool {
	if len(pk) != LeanXMSS2L16PublicKeySize || len(msg) != x16MsgLen || len(sig) != 4+2*x16LayerSig {
		return false
	}
	leaf := binary.LittleEndian.Uint32(sig[0:4])
	pp := pk[x16N:]
	bottom, ok := x16LayerRoot(pp, 0, leaf, msg, sig[4:4+x16LayerSig])
	if !ok {
		return false
	}
	top, ok := x16LayerRoot(pp, 1, leaf>>x16Height, bottom[:], sig[4+x16LayerSig:])
	return ok && bytes.Equal(top[:], pk[:x16N])
}

// leanXMSS-Keccak256-160 (0x0016): one XMSS tree of height 32 over WOTS+C
// keys, n = 20, w = 4, v = 80 chains, target sum 160; 22-byte addresses; a
// 40-byte message (32- and 36-byte messages are right-zero-padded to 40).
const (
	x160N         = 20
	x160MsgLen    = 40
	x160V         = 80
	x160Target    = 160
	x160ChainLen  = 4
	x160Height    = 32
	x160AdrsChain = 0
	x160AdrsWOTS  = 1
	x160AdrsTree  = 2
)

var x160Frame = append([]byte{0, 18}, "leanXMSS:h32w4T160"...)

func x160Th(pp []byte, typ byte, keypair, w2, w3 uint32, payload ...[]byte) [x160N]byte {
	var a [22]byte
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], keypair)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	var out [x160N]byte
	copy(out[:], crypto.Keccak256(append([][]byte{pp, a[:]}, payload...)...))
	return out
}

// VerifyLeanXMSS160 checks a 0x0016 signature: 40-byte key (root then public
// parameter), a 32-, 36- or 40-byte message, 2,264-byte signature (leaf index
// LE 4 | randomizer 20 | chain values 80*20 | path 32*20).
func VerifyLeanXMSS160(pk, msg, sig []byte) bool {
	if len(pk) != LeanXMSS160PublicKeySize || len(sig) != LeanXMSS160SignatureSize {
		return false
	}
	var msg40 [x160MsgLen]byte
	switch len(msg) {
	case 32, 36, 40:
		copy(msg40[:], msg)
	default:
		return false
	}
	root, pp := pk[:x160N], pk[x160N:]
	leaf := binary.LittleEndian.Uint32(sig[0:4])
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], leaf)
	// Message digest: Keccak-256(R || P || root || FRAME || M || BE32(leaf)).
	d := crypto.Keccak256(sig[4:4+x160N], pp, root, x160Frame, msg40[:], be[:])
	var digits [x160V]byte
	sum := 0
	for i := 0; i < x160V; i++ {
		digits[i] = (d[i/4] >> (6 - 2*(i%4))) & 3
		sum += int(digits[i])
	}
	if sum != x160Target {
		return false
	}
	const chains = 4 + x160N
	ends := make([]byte, 0, x160V*x160N)
	for i := 0; i < x160V; i++ {
		var cur [x160N]byte
		copy(cur[:], sig[chains+i*x160N:])
		for j := int(digits[i]); j < x160ChainLen-1; j++ {
			cur = x160Th(pp, x160AdrsChain, leaf, uint32(i), uint32(j), cur[:])
		}
		ends = append(ends, cur[:]...)
	}
	cur := x160Th(pp, x160AdrsWOTS, leaf, 0, 0, ends)
	const path = chains + x160V*x160N
	var pair [2 * x160N]byte
	for z := 0; z < x160Height; z++ {
		sib := sig[path+z*x160N : path+(z+1)*x160N]
		if (leaf>>z)&1 == 0 {
			copy(pair[:x160N], cur[:])
			copy(pair[x160N:], sib)
		} else {
			copy(pair[:x160N], sib)
			copy(pair[x160N:], cur[:])
		}
		cur = x160Th(pp, x160AdrsTree, 0, uint32(z+1), (leaf>>z)>>1, pair[:])
	}
	return bytes.Equal(cur[:], root)
}
