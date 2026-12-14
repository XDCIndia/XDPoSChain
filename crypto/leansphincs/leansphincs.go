// Copyright (c) 2026 XDC Network

// Package leansphincs verifies leanSPHINCS signatures as the EIP-8141
// LEANSPHINCS_VERIFIER (0x81a3) of ethereum/EIPs 2a8d5a46622e does: a
// 5,646-byte signature by a 36-byte public key over a 36-byte message (the
// 32-byte msg followed by four zero bytes). The scheme is
// formal/Scheme/Spec.lean of ethereum/lean-sphincs at e03316df, ported from
// xOneRS crates/xone-evm/src/frame_sphincs.rs. Verification only: it reads
// public inputs, so nothing here is secret-dependent.
//
// Th(P, A, x) = Keccak-256(P | A | x)[:18] with P = PK.seed and A the 22-byte
// address layer(1) | tree(8) | type(1) | keypair(4) | word2(4) | word3(4). The
// signature is R, 16 FORS openings (secret and a 10-node path), then per
// layer (heights 5, 5, 18, bottom first) a 4-byte counter, 36 WOTS+C chain
// values and the Merkle path.
package leansphincs

import (
	"bytes"
	"encoding/binary"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

const (
	n          = 18
	v          = 36
	targetSum  = 340
	h          = 28
	forsTrees  = 16
	forsHeight = 10
	mdBytes    = forsTrees * forsHeight / 8

	// PublicKeyLen is PK.seed | PK.root.
	PublicKeyLen = 2 * n
	// MessageLen is the signed message: msg and four zero bytes.
	MessageLen = 36
	// SignatureLen is R, the FORS openings and the three layers.
	SignatureLen = n + forsTrees*(n+forsHeight*n) + (4 + v*n + 5*n) + (4 + v*n + 5*n) + (4 + v*n + 18*n)

	adrsChain     = 0
	adrsWotsPK    = 1
	adrsTree      = 2
	adrsForsTree  = 3
	adrsForsRoots = 4
	adrsEncoding  = 7
)

var heights = [3]int{5, 5, 18}

var context = []byte("leanSPHINCS:n18:h5.5.18:k16a10w16v36T340")

type digest [n]byte

func adrs(layer int, tree uint64, typ byte, keypair, w2, w3 uint32) []byte {
	a := make([]byte, 22)
	a[0] = byte(layer)
	binary.BigEndian.PutUint64(a[1:9], tree)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], keypair)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}

func th(seed []byte, a []byte, parts ...[]byte) digest {
	buf := make([]byte, 0, n+22+64)
	buf = append(buf, seed...)
	buf = append(buf, a...)
	for _, p := range parts {
		buf = append(buf, p...)
	}
	var d digest
	copy(d[:], crypto.Keccak256(buf)[:n])
	return d
}

type key struct {
	layer int
	tree  uint64
	leaf  uint32
}

func keyOfIndex(layer int, idx uint64) key {
	shift := 0
	for _, hh := range heights[:layer] {
		shift += hh
	}
	e := idx >> uint(shift)
	hh := heights[layer]
	return key{layer: layer, tree: e >> uint(hh), leaf: uint32(e & ((1 << uint(hh)) - 1))}
}

func (k key) adrs(typ byte, w2, w3 uint32) []byte {
	return adrs(k.layer, k.tree, typ, k.leaf, w2, w3)
}

// pathFold is the root a leaf at index e and its path reach.
func pathFold(leaf digest, e int, path []digest, node func(z, i int, l, r digest) digest) digest {
	cur := leaf
	for z, sib := range path {
		l, r := cur, sib
		if (e>>uint(z))&1 != 0 {
			l, r = sib, cur
		}
		cur = node(z+1, (e>>uint(z))>>1, l, r)
	}
	return cur
}

type reader struct {
	b  []byte
	at int
}

func (r *reader) d() digest {
	var out digest
	copy(out[:], r.b[r.at:r.at+n])
	r.at += n
	return out
}

func (r *reader) take(k int) []byte {
	out := r.b[r.at : r.at+k]
	r.at += k
	return out
}

// Verify reports whether sig is a valid leanSPHINCS signature of msg (36
// bytes) under pk (36 bytes). Wrong lengths are invalid.
func Verify(pk, msg, sig []byte) bool {
	if len(pk) != PublicKeyLen || len(msg) != MessageLen || len(sig) != SignatureLen {
		return false
	}
	seed, root := pk[:n], pk[n:]
	rd := &reader{b: sig}
	r := rd.d()

	// H_msg: Keccak-256(R | P | root | FRAME | M), FRAME = 0 | len | context
	x := make([]byte, 0, 3*n+2+len(context)+MessageLen)
	x = append(x, r[:]...)
	x = append(x, seed...)
	x = append(x, root...)
	x = append(x, 0, byte(len(context)))
	x = append(x, context...)
	x = append(x, msg...)
	dg := crypto.Keccak256(x)
	bit := func(p int) int { return int(dg[p/8]>>(7-uint(p%8))) & 1 }
	var leaves [forsTrees]int
	for c := 0; c < forsTrees; c++ {
		vv := 0
		for j := 0; j < forsHeight; j++ {
			vv = vv<<1 | bit(forsHeight*c+j)
		}
		leaves[c] = vv
	}
	var tb [8]byte
	copy(tb[5:], dg[mdBytes:mdBytes+3])
	tree := binary.BigEndian.Uint64(tb[:]) & ((1 << uint(h-heights[0])) - 1)
	leaf := uint64(dg[mdBytes+3]) & ((1 << uint(heights[0])) - 1)
	idx := tree<<uint(heights[0]) | leaf

	// FORS: the public key the openings reach
	key0 := keyOfIndex(0, idx)
	roots := make([]byte, 0, forsTrees*n)
	for c, s := range leaves {
		secret := rd.d()
		path := make([]digest, forsHeight)
		for i := range path {
			path[i] = rd.d()
		}
		fa := func(z, i int) []byte {
			return key0.adrs(adrsForsTree, uint32(z), uint32((c<<uint(forsHeight-z))|i))
		}
		l := th(seed, fa(0, s), secret[:])
		rt := pathFold(l, s, path, func(z, i int, a, b digest) digest { return th(seed, fa(z, i), a[:], b[:]) })
		roots = append(roots, rt[:]...)
	}
	signed := th(seed, key0.adrs(adrsForsRoots, 0, 0), roots)

	// the hypertree: each layer signs what the one below reached
	for layer, hh := range heights {
		k := keyOfIndex(layer, idx)
		counter := rd.take(4)
		var wots [v]digest
		for i := range wots {
			wots[i] = rd.d()
		}
		path := make([]digest, hh)
		for i := range path {
			path[i] = rd.d()
		}
		// WOTS+C: the encoding must be a codeword of digit sum T
		encIn := make([]byte, 0, n+22+n+4)
		encIn = append(encIn, seed...)
		encIn = append(encIn, k.adrs(adrsEncoding, 0, 0)...)
		encIn = append(encIn, signed[:]...)
		encIn = append(encIn, counter...)
		enc := crypto.Keccak256(encIn)
		var xs [v]int
		sum := 0
		for i := range xs {
			xs[i] = int(enc[i/2]>>(4-4*uint(i%2))) & 15
			sum += xs[i]
		}
		if sum != targetSum {
			return false
		}
		ends := make([]byte, 0, v*n)
		for i, val := range wots {
			cur := val
			for j := xs[i]; j < 15; j++ {
				cur = th(seed, k.adrs(adrsChain, uint32(i), uint32(j)), cur[:])
			}
			ends = append(ends, cur[:]...)
		}
		wleaf := th(seed, k.adrs(adrsWotsPK, 0, 0), ends)
		kk := k
		signed = pathFold(wleaf, int(kk.leaf), path, func(z, i int, a, b digest) digest {
			return th(seed, adrs(kk.layer, kk.tree, adrsTree, 0, uint32(z), uint32(i)), a[:], b[:])
		})
	}
	return bytes.Equal(signed[:], root)
}
