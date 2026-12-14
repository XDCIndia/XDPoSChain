// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"encoding/binary"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// PopCode is the trailer code of a proof of possession. It is not a Kind.
const PopCode = 4

// PopTag is the proof-of-possession domain tag, also the context string.
var PopTag = []byte("xone-pq/v1/pop")

// PopMsg36 is the 36 bytes a key signs at leaf 0 to prove possession.
func PopMsg36(chainID uint64, profileID uint32, owner [20]byte, pk []byte) Msg36 {
	v := make([]byte, 0, 2+len(PopTag)+8+4+20+4+len(pk))
	v = append(v, byte(len(PopTag)))
	v = append(v, PopTag...)
	v = append(v, PopCode)
	v = binary.BigEndian.AppendUint64(v, chainID)
	v = binary.BigEndian.AppendUint32(v, profileID)
	v = append(v, owner[:]...)
	v = binary.BigEndian.AppendUint32(v, uint32(len(pk)))
	v = append(v, pk...)
	var m Msg36
	copy(m[:32], crypto.Keccak256(v))
	copy(m[32:35], TrailerMagic[:])
	m[35] = PopCode
	return m
}

// VerifyPop reports whether sig is a valid proof of possession of pk for owner:
// exact lengths, a valid signature over the rebuilt message and, for a stateful
// pair, carried leaf 0.
func VerifyPop(p Pair, chainID uint64, profileID uint32, owner [20]byte, pk, sig []byte) bool {
	m := PopMsg36(chainID, profileID, owner, pk)
	leaf, carried, ok := p.verifyRaw(pk, &m, PopTag, sig)
	if !ok {
		return false
	}
	if p.Stateful() {
		return carried && leaf == 0
	}
	return !carried
}
