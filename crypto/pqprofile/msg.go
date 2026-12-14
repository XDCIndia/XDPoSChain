// Copyright (c) 2026 XDC Network
//
// Package pqprofile is the verify side of the xOne lab signature profile used
// by the profile chains 5052 (ECDSA + leanXMSS) and 5053 (ECDSA + Falcon-512).
// It ports crates/xone-pq-profile of xOneSH/xOneRS byte for byte: the typed
// 36-byte message, the leaf rule, the pair verifiers and the proof of
// possession. It holds no signer and no state.

package pqprofile

import (
	"encoding/binary"
	"errors"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// Msg36 is keccak256(preimage) || 0x58 0x44 0x01 || kind.
type Msg36 [36]byte

// TrailerMagic is bytes 32..35 of every typed message: 'X', 'D', profile version 1.
var TrailerMagic = [3]byte{0x58, 0x44, 0x01}

// Kind is a consensus signature kind. Code 4 is the proof of possession and is
// not a Kind.
type Kind uint8

const (
	KindVote    Kind = 1
	KindTimeout Kind = 2
	KindSeal    Kind = 3
)

// Valid reports whether k is one of the three consensus kinds.
func (k Kind) Valid() bool { return k == KindVote || k == KindTimeout || k == KindSeal }

// Tag is the domain tag of the kind, also the ML-DSA and Falcon context string.
func (k Kind) Tag() []byte {
	switch k {
	case KindVote:
		return []byte("xone-pq/v1/vote")
	case KindTimeout:
		return []byte("xone-pq/v1/timeout")
	case KindSeal:
		return []byte("xone-pq/v1/seal")
	}
	return nil
}

func (k Kind) String() string {
	switch k {
	case KindVote:
		return "vote"
	case KindTimeout:
		return "timeout"
	case KindSeal:
		return "seal"
	}
	return "unknown"
}

// Intent is the typed consensus intent (xone_pq_profile::msg::Intent).
type Intent struct {
	Kind          Kind
	ChainID       uint64
	Genesis       [32]byte
	ForkID        uint32
	ProfileID     uint32
	Round         uint64
	Epoch         uint64
	Gap           uint64
	KeysetVersion uint32
	KeysetHash    [32]byte
	// Payload: vote keccak256(rlp(BlockInfo)), seal the V2 seal hash, timeout zero.
	Payload [32]byte
}

// Preimage is u8(len(tag)) || tag || kind || chain_id(8) || genesis(32) ||
// fork_id(4) || profile_id(4) || epoch(8) || round(8) || gap(8) ||
// keyset_version(4) || keyset_hash(32) || payload(32), big-endian.
func (i *Intent) Preimage() []byte {
	tag := i.Kind.Tag()
	v := make([]byte, 0, 1+len(tag)+1+8+32+4+4+24+4+32+32)
	v = append(v, byte(len(tag)))
	v = append(v, tag...)
	v = append(v, byte(i.Kind))
	v = binary.BigEndian.AppendUint64(v, i.ChainID)
	v = append(v, i.Genesis[:]...)
	v = binary.BigEndian.AppendUint32(v, i.ForkID)
	v = binary.BigEndian.AppendUint32(v, i.ProfileID)
	v = binary.BigEndian.AppendUint64(v, i.Epoch)
	v = binary.BigEndian.AppendUint64(v, i.Round)
	v = binary.BigEndian.AppendUint64(v, i.Gap)
	v = binary.BigEndian.AppendUint32(v, i.KeysetVersion)
	v = append(v, i.KeysetHash[:]...)
	v = append(v, i.Payload[:]...)
	return v
}

// Msg36 is the 36 bytes both halves of an item sign.
func (i *Intent) Msg36() Msg36 {
	var m Msg36
	copy(m[:32], crypto.Keccak256(i.Preimage()))
	copy(m[32:35], TrailerMagic[:])
	m[35] = byte(i.Kind)
	return m
}

// RoundOnlyTimeout zeroes every head-view field (epoch, gap, key-set version
// and hash, payload) and sets the profile id of the form.
func (i Intent) RoundOnlyTimeout(profileID uint32) Intent {
	i.Kind = KindTimeout
	i.ProfileID = profileID
	i.Epoch, i.Gap, i.KeysetVersion = 0, 0, 0
	i.KeysetHash = [32]byte{}
	i.Payload = [32]byte{}
	return i
}

// TrailerOK is the check a verifier runs on rebuilt bytes before any signature.
func TrailerOK(m *Msg36, kind Kind) bool {
	return m[32] == TrailerMagic[0] && m[33] == TrailerMagic[1] && m[34] == TrailerMagic[2] && m[35] == byte(kind)
}

// Leaf rule errors, named as in xOneRS (LeafError).
var (
	ErrBeforeOrigin    = errors.New("BeforeOrigin")
	ErrUnassignedSlot  = errors.New("UnassignedSlot")
	ErrOverflow        = errors.New("Overflow")
	ErrPastLastLeaf    = errors.New("PastLastLeaf")
	ErrOutsideKeyRange = errors.New("OutsideKeyRange")
)

// LeafRule is leaf = 1 + stride*(round-origin_round) + slot, checked arithmetic only.
type LeafRule struct {
	OriginRound uint64
	Stride      uint64 // 3 or 4
	EpochLen    uint64
	GapLen      uint64
}

// Slot is the slot of kind; gap matters only for the timeout under stride 4.
func (r LeafRule) Slot(kind Kind, gap uint64) uint64 {
	switch {
	case kind == KindVote:
		return 0
	case r.Stride == 3 && kind == KindTimeout:
		return 1
	case r.Stride == 3 && kind == KindSeal:
		return 2
	case kind == KindTimeout:
		return 1 + r.gapIndex(gap)%2
	default:
		return 3
	}
}

func (r LeafRule) gapIndex(gap uint64) uint64 {
	if r.EpochLen == 0 {
		return 0
	}
	q := gap / r.EpochLen
	rem := gap % r.EpochLen
	s := rem + r.GapLen
	if s < rem {
		s = ^uint64(0)
	}
	carry := s / r.EpochLen
	if q+carry < q {
		return ^uint64(0)
	}
	return q + carry
}

// LeafForSlot returns the leaf of (round, slot).
func (r LeafRule) LeafForSlot(round, slot uint64) (uint32, error) {
	if slot >= r.Stride {
		return 0, ErrUnassignedSlot
	}
	if round < r.OriginRound {
		return 0, ErrBeforeOrigin
	}
	d := round - r.OriginRound
	if r.Stride != 0 && d > (^uint64(0))/r.Stride {
		return 0, ErrOverflow
	}
	leaf := d * r.Stride
	if leaf+1 < leaf {
		return 0, ErrOverflow
	}
	leaf++
	if leaf+slot < leaf {
		return 0, ErrOverflow
	}
	leaf += slot
	if leaf > 0xffffffff {
		return 0, ErrPastLastLeaf
	}
	return uint32(leaf), nil
}

// Leaf is the leaf the rule gives the intent.
func (r LeafRule) Leaf(i *Intent) (uint32, error) {
	return r.LeafForSlot(i.Round, r.Slot(i.Kind, i.Gap))
}
