// Copyright (c) 2026 XDC Network
// WP v0.6 block format: the header epoch proof slot, the body epoch proof and
// the Extra v3 header extra data. Rule source: xOneSH/xOneRS
// crates/xone-primitives (header.rs, v2.rs) and xOneSH/xOneGo pkg/core/types
// and pkg/consensus/xdpos/v2/extrav3.go.

package types

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// v06HeaderTailLen is the item count of a v0.6 header tail: the seven
// placeholders of slots 2 to 8 and the epoch proof hash in slot 9.
const v06HeaderTailLen = 8

// MaxBodyEpochProof is the largest proof of a body epoch proof item (512 KiB).
const MaxBodyEpochProof = 512 << 10

var (
	rlpEmptyString = rlp.RawValue{0x80}

	// ErrV06HeaderTail is a header tail other than the v0.6 slot 9 layout.
	ErrV06HeaderTail = errors.New("invalid v0.6 header tail: want seven empty placeholders and a 32-byte epochProofHash")
	// ErrBodyEpochProof is a malformed body epoch proof item.
	ErrBodyEpochProof = errors.New("invalid v0.6 block body epoch proof")
)

func copyRawValues(in []rlp.RawValue) []rlp.RawValue {
	if len(in) == 0 {
		return nil
	}
	out := make([]rlp.RawValue, len(in))
	for i, v := range in {
		out[i] = bytes.Clone(v)
	}
	return out
}

// EpochProofHash returns slot 9 of a v0.6 header: nil when the header has no
// tail, else the hash (zero when the body carries no epoch proof). A tail of
// any other layout is ErrV06HeaderTail.
func (h *Header) EpochProofHash() (*common.Hash, error) {
	if len(h.V06Tail) == 0 {
		return nil, nil
	}
	if len(h.V06Tail) != v06HeaderTailLen {
		return nil, ErrV06HeaderTail
	}
	for _, item := range h.V06Tail[:v06HeaderTailLen-1] {
		if !bytes.Equal(item, rlpEmptyString) {
			return nil, ErrV06HeaderTail
		}
	}
	var b []byte
	if err := rlp.DecodeBytes(h.V06Tail[v06HeaderTailLen-1], &b); err != nil || len(b) != common.HashLength {
		return nil, ErrV06HeaderTail
	}
	hash := common.BytesToHash(b)
	return &hash, nil
}

// SetEpochProofHash writes slot 9; nil removes the tail. A v0.6 header carries
// BaseFee (EIP-1559 is active before the row on every v0.6 chain).
func (h *Header) SetEpochProofHash(hash *common.Hash) {
	if hash == nil {
		h.V06Tail = nil
		return
	}
	tail := make([]rlp.RawValue, v06HeaderTailLen)
	for i := range tail[:v06HeaderTailLen-1] {
		tail[i] = bytes.Clone(rlpEmptyString)
	}
	tail[v06HeaderTailLen-1], _ = rlp.EncodeToBytes(hash.Bytes())
	h.V06Tail = tail
}

// BodyEpochProof is the decoded body epoch proof item rlp([epoch, proof]).
type BodyEpochProof struct {
	Epoch uint64
	Proof []byte
}

// Hash is keccak256(Proof): the header epochProofHash of a body that carries p.
func (p *BodyEpochProof) Hash() common.Hash { return crypto.Keccak256Hash(p.Proof) }

// DecodeBodyEpochProof strictly decodes rlp([epoch, proof]) with a proof of 1
// to MaxBodyEpochProof bytes.
func DecodeBodyEpochProof(item []byte) (*BodyEpochProof, error) {
	var p BodyEpochProof
	if err := rlp.DecodeBytes(item, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBodyEpochProof, err)
	}
	if len(p.Proof) == 0 || len(p.Proof) > MaxBodyEpochProof {
		return nil, fmt.Errorf("%w: proof of %d bytes (1 to %d)", ErrBodyEpochProof, len(p.Proof), MaxBodyEpochProof)
	}
	return &p, nil
}

// BodyEpochProofItem returns the epoch proof item of a body tail: nil without
// a tail, else the proof item of [0x80, rlp([epoch, proof])]. XDC bodies carry
// no withdrawals, so the placeholder must be the empty string.
func BodyEpochProofItem(tail []rlp.RawValue) ([]byte, error) {
	switch {
	case len(tail) == 0:
		return nil, nil
	case len(tail) != 2 || !bytes.Equal(tail[0], rlpEmptyString):
		return nil, fmt.Errorf("%w: body tail is not [0x80, proof]", ErrBodyEpochProof)
	}
	if _, err := DecodeBodyEpochProof(tail[1]); err != nil {
		return nil, err
	}
	return tail[1], nil
}

// NewBodyEpochProofTail is the body tail that carries item.
func NewBodyEpochProofTail(item []byte) []rlp.RawValue {
	return []rlp.RawValue{bytes.Clone(rlpEmptyString), bytes.Clone(item)}
}

// V06Tail returns the body tail of b (see Body.V06Tail).
func (b *Block) V06Tail() []rlp.RawValue { return b.v06Tail }

// VerifyEpochProofCommitment is the WP v0.6 body rule: before the row neither
// the header slot 9 nor a body proof; from it the header carries slot 9, zero
// without a body proof, else keccak256 of the body proof.
func VerifyEpochProofCommitment(h *Header, bodyTail []rlp.RawValue, v06 bool) error {
	hash, err := h.EpochProofHash()
	if err != nil {
		return err
	}
	item, err := BodyEpochProofItem(bodyTail)
	if err != nil {
		return err
	}
	if !v06 {
		if hash != nil || len(bodyTail) != 0 {
			return fmt.Errorf("%w: epoch proof before pqV06SidecarBlock in block %v", ErrBodyEpochProof, h.Number)
		}
		return nil
	}
	switch {
	case hash == nil:
		return fmt.Errorf("%w: block %v omits epochProofHash", ErrBodyEpochProof, h.Number)
	case item == nil && *hash != (common.Hash{}):
		return fmt.Errorf("%w: block %v commits to a proof its body does not carry", ErrBodyEpochProof, h.Number)
	case item == nil:
		return nil
	case *hash == (common.Hash{}):
		return fmt.Errorf("%w: block %v carries a proof under a zero epochProofHash", ErrBodyEpochProof, h.Number)
	}
	p, _ := DecodeBodyEpochProof(item) // checked by BodyEpochProofItem
	if p.Hash() != *hash {
		return fmt.Errorf("%w: block %v proof hash does not match epochProofHash", ErrBodyEpochProof, h.Number)
	}
	return nil
}

// BodyMatchesHeader reports whether a body tail is the one the header commits to: no tail
// without slot 9 or under a zero slot 9, else the proof whose hash is slot 9. It is the
// delivery check of a fetched body; the fork row is the engine's.
func BodyMatchesHeader(h *Header, bodyTail []rlp.RawValue) bool {
	hash, err := h.EpochProofHash()
	return err == nil && VerifyEpochProofCommitment(h, bodyTail, hash != nil) == nil
}

// Extra v3 (WP v0.6): 0x03 || rlp([round, [info, gap, bitmap, sigsRoot]]). The
// QC signatures and the seal travel in the consensus sidecar; the header keeps a
// 108-slot signer bitmap and SigsRoot, a commitment over them.
const (
	ExtraV3Version    = 3
	SignerBitmapBytes = 14
	MaxSignerSlots    = 108
	MaxExtraV3        = 512

	bitmapReserved = 0xf0 // the top 4 bits of byte 13 (slots 108 to 111)
)

// SignerBitmap is the signer bitmap of an Extra v3 QC: bit i is
// (b[i/8] >> (i%8)) & 1, the signer in masternode slot i.
type SignerBitmap [SignerBitmapBytes]byte

var (
	ErrExtraV3Bitmap  = errors.New("extra v3 signer bitmap sets a reserved bit or slot")
	ErrExtraV3Length  = errors.New("extra v3 field is too long")
	ErrExtraV3Empty   = errors.New("extra field is 0 length")
	ErrExtraV3Version = errors.New("extra field is not consensus version 3")
)

// NewSignerBitmap sets the given slots; a slot outside 0..107 is an error.
func NewSignerBitmap(slots []int) (SignerBitmap, error) {
	var b SignerBitmap
	for _, s := range slots {
		if s < 0 || s >= MaxSignerSlots {
			return SignerBitmap{}, fmt.Errorf("%w: slot %d", ErrExtraV3Bitmap, s)
		}
		b[s/8] |= 1 << (s % 8)
	}
	return b, nil
}

// Valid reports whether the reserved top 4 bits of byte 13 are zero.
func (b *SignerBitmap) Valid() bool { return b[SignerBitmapBytes-1]&bitmapReserved == 0 }

// Count is the number of set bits.
func (b *SignerBitmap) Count() int {
	n := 0
	for _, x := range b {
		n += bits.OnesCount8(x)
	}
	return n
}

// Slots are the set slots, ascending.
func (b *SignerBitmap) Slots() []int {
	out := make([]int, 0, b.Count())
	for i := 0; i < SignerBitmapBytes*8; i++ {
		if b[i/8]>>(i%8)&1 == 1 {
			out = append(out, i)
		}
	}
	return out
}

// QuorumCertV3 is the compact QC of Extra v3.
type QuorumCertV3 struct {
	ProposedBlockInfo BlockInfo
	GapNumber         uint64
	Bitmap            SignerBitmap
	SigsRoot          common.Hash
}

// ExtraFields_v3 is the extra data of a WP v0.6 header, without the version byte.
type ExtraFields_v3 struct {
	Round      Round
	QuorumCert QuorumCertV3
}

// EncodeToBytes returns 0x03 || rlp([round, qc]).
func (e *ExtraFields_v3) EncodeToBytes() ([]byte, error) {
	b, err := rlp.EncodeToBytes(e)
	if err != nil {
		return nil, err
	}
	return append([]byte{ExtraV3Version}, b...), nil
}

// DecodeExtraV3 strictly decodes Extra v3 in the reference order: empty, over
// MaxExtraV3, version, the canonical RLP value with no trailing bytes, then the
// reserved bitmap bits. It is not fork-gated; the engine refuses Extra v3
// before pqV06SidecarBlock.
func DecodeExtraV3(extra []byte) (*ExtraFields_v3, error) {
	switch {
	case len(extra) == 0:
		return nil, ErrExtraV3Empty
	case len(extra) > MaxExtraV3:
		return nil, fmt.Errorf("%w: %d bytes", ErrExtraV3Length, len(extra))
	case extra[0] != ExtraV3Version:
		return nil, fmt.Errorf("%w: %d", ErrExtraV3Version, extra[0])
	}
	e := new(ExtraFields_v3)
	if err := rlp.DecodeBytes(extra[1:], e); err != nil {
		return nil, fmt.Errorf("decode V3 extra: %w", err)
	}
	if n := e.QuorumCert.ProposedBlockInfo.Number; n == nil || !n.IsUint64() {
		return nil, errors.New("decode V3 extra: block number is not a uint64")
	}
	if !e.QuorumCert.Bitmap.Valid() {
		return nil, ErrExtraV3Bitmap
	}
	return e, nil
}

// ToV2 is the V2 view of e with the QC signatures in slot order: the round and
// block info as Extra v2 carries them. sigs nil leaves the signatures empty.
func (e *ExtraFields_v3) ToV2(sigs []Signature) *ExtraFields_v2 {
	info := e.QuorumCert.ProposedBlockInfo
	info.Number = new(big.Int).Set(info.Number)
	return &ExtraFields_v2{
		Round: e.Round,
		QuorumCert: &QuorumCert{
			ProposedBlockInfo: &info,
			Signatures:        sigs,
			GapNumber:         e.QuorumCert.GapNumber,
		},
	}
}
