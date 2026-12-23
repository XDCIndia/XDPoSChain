// Copyright (c) 2026 XDC Network

package pqsidecar

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// The post-quantum eth wire versions (reference crates/xone-net/src/eth/codes.rs). Both carry
// the eth/100 code layout of the fleet plus the PQ codes; 111 adds announce-and-fetch vote
// gossip and the sidecar request.
const (
	Version   = 110  // the PQ wire version of the eth capability
	VersionAF = 111  // with the announce-and-fetch codes
	Length    = 0xe9 // code space of 110: 0x00 to 0xe8
	LengthAF  = 0xed // code space of 111: 0x00 to 0xec

	SidecarMsg      = 0xe5 // one sidecar chunk, a TC sidecar or a certificate answer
	NewEpochProof   = 0xe6
	GetEpochProof   = 0xe7
	EpochProofMsg   = 0xe8
	VoteAnnounceMsg = 0xe9 // 111 only
	GetVoteMsg      = 0xea // 111 only
	VoteBodyMsg     = 0xeb // 111 only
	GetSidecarMsg   = 0xec // 111 only; also carries a certificate request ("XONECQ06")

	MaxSidecarFrame = MaxChunkBytes + 128 // one 0xe5 body: a chunk plus its framing
	MaxEpochProof   = 512 << 10           // 0xe6 to 0xe8
	MaxVoteGossip   = 16<<10 + 128        // 0xe9 to 0xeb
	MaxGetSidecar   = 128                 // 0xec

	frameVersion = 1
)

// Refusals of the frame decoders. Each wraps ErrMalformed except ErrTooLarge.
var (
	ErrBadVersion   = fmt.Errorf("%w: unsupported version", ErrMalformed)
	ErrBadScheme    = fmt.Errorf("%w: scheme id is zero", ErrMalformed)
	ErrBadChunk     = fmt.Errorf("%w: invalid chunk index or count", ErrMalformed)
	ErrEmptyPayload = fmt.Errorf("%w: empty chunk payload", ErrMalformed)
	errNotCanonical = fmt.Errorf("%w: not canonical", ErrMalformed)
)

// MaxMsgSize is the cap of a PQ code on a session of eth version; 0 when the code is not a PQ
// code of that version (the caller applies its own cap).
func MaxMsgSize(version uint, code uint64) int {
	if version != Version && version != VersionAF {
		return 0
	}
	switch code {
	case SidecarMsg:
		return MaxSidecarFrame
	case NewEpochProof, GetEpochProof, EpochProofMsg:
		return MaxEpochProof
	}
	if version == VersionAF {
		switch code {
		case VoteAnnounceMsg, GetVoteMsg, VoteBodyMsg:
			return MaxVoteGossip
		case GetSidecarMsg:
			return MaxGetSidecar
		}
	}
	return 0
}

// Frame is one 0xe5 chunk: [version, epoch, blockHash, schemeId, chunkIndex, chunkCount,
// payload]. Version is always 1.
type Frame struct {
	Epoch                uint64
	Block                common.Hash
	Scheme, Index, Count uint16
	Payload              []byte
}

func checkFrame(version uint64, scheme, index, count uint16, n int) error {
	switch {
	case version != frameVersion:
		return ErrBadVersion
	case scheme == 0:
		return ErrBadScheme
	case count == 0 || count > MaxChunks || index >= count:
		return ErrBadChunk
	case n == 0:
		return ErrEmptyPayload
	case n > MaxChunkBytes:
		return ErrTooLarge
	}
	return nil
}

// Encode builds the canonical body; it refuses a frame DecodeFrame would refuse.
func (f *Frame) Encode() ([]byte, error) {
	if err := checkFrame(frameVersion, f.Scheme, f.Index, f.Count, len(f.Payload)); err != nil {
		return nil, err
	}
	inner := 1 + rlp.IntSize(f.Epoch) + 33 + rlp.IntSize(uint64(f.Scheme)) + rlp.IntSize(uint64(f.Index)) +
		rlp.IntSize(uint64(f.Count)) + bytesSize(f.Payload)
	b := appendListHeader(make([]byte, 0, listSize(inner)), inner)
	b = rlp.AppendUint64(b, frameVersion)
	b = rlp.AppendUint64(b, f.Epoch)
	b = appendBytes(b, f.Block[:])
	b = rlp.AppendUint64(b, uint64(f.Scheme))
	b = rlp.AppendUint64(b, uint64(f.Index))
	b = rlp.AppendUint64(b, uint64(f.Count))
	b = appendBytes(b, f.Payload)
	if len(b) > MaxSidecarFrame {
		return nil, ErrTooLarge
	}
	return b, nil
}

// DecodeFrame reads one 0xe5 body strictly: the size cap first, then the fields, the frame
// rules and the canonical form. The payload does not alias body.
func DecodeFrame(body []byte) (*Frame, error) {
	if len(body) > MaxSidecarFrame {
		return nil, ErrTooLarge
	}
	f := new(Frame)
	var version uint64
	var vals [3]uint64
	items, rest, err := list(body)
	if err == nil && len(rest) != 0 {
		err = errNotCanonical
	}
	if err == nil {
		version, items, err = uint64Item(items)
	}
	if err == nil {
		f.Epoch, items, err = uint64Item(items)
	}
	var h []byte
	if err == nil {
		h, items, err = fixed(items, 32)
	}
	for i := 0; err == nil && i < 3; i++ {
		vals[i], items, err = uint64Item(items)
		if err == nil && vals[i] > 0xffff {
			err = fmt.Errorf("%w: integer out of range", ErrMalformed)
		}
	}
	if err == nil {
		f.Payload, items, err = str(items)
	}
	if err == nil && len(items) != 0 {
		err = fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if err == nil && version > 0xff {
		err = fmt.Errorf("%w: version out of range", ErrMalformed)
	}
	if err != nil {
		return nil, err
	}
	copy(f.Block[:], h)
	f.Scheme, f.Index, f.Count = uint16(vals[0]), uint16(vals[1]), uint16(vals[2])
	if err := checkFrame(version, f.Scheme, f.Index, f.Count, len(f.Payload)); err != nil {
		return nil, err
	}
	enc, err := f.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc, body) {
		return nil, errNotCanonical
	}
	f.Payload = bytes.Clone(f.Payload)
	return f, nil
}

// SplitSidecar cuts payload into 0xe5 bodies of at most 128 KiB of payload each (at most 8).
func SplitSidecar(epoch uint64, block common.Hash, scheme uint16, payload []byte) ([][]byte, error) {
	if len(payload) == 0 {
		return nil, ErrEmptyPayload
	}
	count := (len(payload) + MaxChunkBytes - 1) / MaxChunkBytes
	if count > MaxChunks {
		return nil, ErrTooLarge
	}
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		end := min((i+1)*MaxChunkBytes, len(payload))
		b, err := (&Frame{Epoch: epoch, Block: block, Scheme: scheme, Index: uint16(i), Count: uint16(count), Payload: payload[i*MaxChunkBytes : end]}).Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// GetSidecar is a 0xec request: [version, epoch, blockHash], version 1.
type GetSidecar struct {
	Epoch uint64
	Block common.Hash
}

// Encode builds the canonical body.
func (g *GetSidecar) Encode() []byte {
	inner := 1 + rlp.IntSize(g.Epoch) + 33
	b := appendListHeader(make([]byte, 0, listSize(inner)), inner)
	b = rlp.AppendUint64(b, 1)
	b = rlp.AppendUint64(b, g.Epoch)
	return appendBytes(b, g.Block[:])
}

// DecodeGetSidecar reads a request; the size cap is checked before the body is read.
func DecodeGetSidecar(body []byte) (*GetSidecar, error) {
	if len(body) > MaxGetSidecar {
		return nil, ErrTooLarge
	}
	g := new(GetSidecar)
	var version uint64
	items, rest, err := list(body)
	if err == nil && len(rest) != 0 {
		err = errNotCanonical
	}
	if err == nil {
		version, items, err = uint64Item(items)
	}
	if err == nil {
		g.Epoch, items, err = uint64Item(items)
	}
	var h []byte
	if err == nil {
		h, items, err = fixed(items, 32)
	}
	if err == nil && len(items) != 0 {
		err = fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if err != nil {
		return nil, err
	}
	copy(g.Block[:], h)
	switch {
	case version != 1:
		return nil, ErrBadVersion
	case g.Block == (common.Hash{}):
		return nil, fmt.Errorf("%w: zero hash", ErrMalformed)
	case !bytes.Equal(g.Encode(), body):
		return nil, errNotCanonical
	}
	return g, nil
}

// EpochProofMessage is one decoded epoch-proof message: 0xe6 [epoch, proofHash, size], 0xe7
// [requestId, epoch], 0xe8 [requestId, proof or the empty string].
type EpochProofMessage struct {
	Code      uint64
	Epoch     uint64
	ProofHash common.Hash // 0xe6
	Size      uint64      // 0xe6
	RequestID uint64      // 0xe7, 0xe8
	Proof     []byte      // 0xe8: the proof list item; nil: the empty answer
}

// Encode builds the body.
func (m *EpochProofMessage) Encode() []byte {
	var inner []byte
	switch m.Code {
	case NewEpochProof:
		inner = rlp.AppendUint64(inner, m.Epoch)
		inner = appendBytes(inner, m.ProofHash[:])
		inner = rlp.AppendUint64(inner, m.Size)
	case GetEpochProof:
		inner = rlp.AppendUint64(inner, m.RequestID)
		inner = rlp.AppendUint64(inner, m.Epoch)
	default:
		inner = rlp.AppendUint64(inner, m.RequestID)
		if m.Proof == nil {
			inner = append(inner, 0x80)
		} else {
			inner = append(inner, m.Proof...)
		}
	}
	return append(appendListHeader(nil, len(inner)), inner...)
}

// DecodeEpochProofMessage reads an epoch-proof message. The proof item is checked as
// [epoch, circuitVersion, lastBlockHash, headersRoot, pqKeysRoot, proof]; the body must
// re-encode to itself.
func DecodeEpochProofMessage(code uint64, body []byte) (*EpochProofMessage, error) {
	if code < NewEpochProof || code > EpochProofMsg {
		return nil, fmt.Errorf("%w: code %#x", ErrMalformed, code)
	}
	if len(body) > MaxEpochProof {
		return nil, ErrTooLarge
	}
	m := &EpochProofMessage{Code: code}
	items, rest, err := list(body)
	if err == nil && len(rest) != 0 {
		err = errNotCanonical
	}
	switch code {
	case NewEpochProof:
		var h []byte
		if err == nil {
			m.Epoch, items, err = uint64Item(items)
		}
		if err == nil {
			h, items, err = fixed(items, 32)
			copy(m.ProofHash[:], h)
		}
		if err == nil {
			m.Size, items, err = uint64Item(items)
		}
	case GetEpochProof:
		if err == nil {
			m.RequestID, items, err = uint64Item(items)
		}
		if err == nil {
			m.Epoch, items, err = uint64Item(items)
		}
	default:
		if err == nil {
			m.RequestID, items, err = uint64Item(items)
		}
		if err == nil && len(items) > 0 && items[0] != 0x80 {
			var k rlp.Kind
			var r []byte
			if k, _, r, err = rlp.Split(items); err == nil && k == rlp.List {
				m.Proof = bytes.Clone(items[:len(items)-len(r)])
				items = r
				m.Epoch, err = checkProof(m.Proof)
			} else if err == nil {
				err = fmt.Errorf("%w: proof is not a list", ErrMalformed)
			}
		} else if err == nil && len(items) > 0 {
			items = items[1:]
		} else if err == nil {
			err = fmt.Errorf("%w: missing proof", ErrMalformed)
		}
	}
	if err == nil && len(items) != 0 {
		err = fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if err == nil && !bytes.Equal(m.Encode(), body) {
		err = errNotCanonical
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

func checkProof(item []byte) (uint64, error) {
	items, _, err := list(item)
	if err != nil {
		return 0, err
	}
	epoch, items, err := uint64Item(items)
	if err != nil {
		return 0, err
	}
	cv, items, err := uint64Item(items)
	if err != nil {
		return 0, err
	}
	if cv > 0xffff {
		return 0, errors.New("circuit version above 16 bits")
	}
	for i := 0; i < 3; i++ {
		if _, items, err = fixed(items, 32); err != nil {
			return 0, err
		}
	}
	if _, items, err = str(items); err != nil {
		return 0, err
	}
	if len(items) != 0 {
		return 0, fmt.Errorf("%w: trailing proof items", ErrMalformed)
	}
	return epoch, nil
}

// PrunedHistorical reports whether block number lies strictly outside the sidecar retention
// window: more than retention epochs behind the epoch of highest, the highest head known from
// peers. Peers that are no archive have pruned such a sidecar, so full sync goes past it. A
// block inside the window, at or above highest, or with no known head (highest 0) is never
// pruned: its sidecar is always verified.
func PrunedHistorical(number, highest, epochLen, retention uint64) bool {
	if epochLen == 0 || highest == 0 || number >= highest {
		return false
	}
	hi := highest / epochLen
	if hi <= retention {
		return false
	}
	return number/epochLen < hi-retention
}
