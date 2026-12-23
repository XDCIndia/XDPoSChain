// Copyright (c) 2026 XDC Network
//
// Package pqsidecar holds the post-quantum WP v0.6 consensus sidecar: the payload that carries
// a block's QC signatures and proposer seal beside the block, the header commitments to it
// (SigsRoot and the 32-byte Validator seal hash), the timeout-certificate sidecar, the
// certificate request and answer payloads, the eth/110 and eth/111 frames that carry them
// (0xe5, 0xec, 0xe6 to 0xe8), and the bounded store with its retention window.
//
// The package is pure apart from the store's database: bytes in, bytes out. It checks no
// signature. Rule source: xOneSH/xOneRS crates/xone-net/src/pq_sidecar.rs and
// crates/xone-primitives/src/v2.rs, as ported by xOneSH/xOneGo pkg/consensus/pq/sidecar.
package pqsidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// Limits and store budgets.
const (
	MaxPayload             = 512 << 10 // consensus sidecar, TC sidecar and fetched certificate payload
	MaxQCSigs              = 108       // signer slots of a v0.6 bitmap
	MaxVariants            = 4         // competing views kept for one (epoch, block)
	DefaultRetentionEpochs = 10
	MaxEntries             = 16 << 10
	MaxStoreBytes          = 32 << 20
	MaxPeerBytes           = 4 << 20

	MaxChunkBytes  = 128 << 10 // payload bytes of one 0xe5 chunk
	MaxChunks      = 8         // chunks of one sidecar
	MaxCertRequest = 128       // encoded certificate request

	ECDSASigLen  = 65
	BitmapBytes  = 14
	bitmapUnused = 0xf0 // top four bits of the last bitmap byte (slots 108..111)
)

// Errors. Each decode or check failure wraps exactly one of them; the names follow the
// reference error variants.
var (
	ErrTooLarge                  = errors.New("sidecar: payload exceeds the size cap")
	ErrMalformed                 = errors.New("sidecar: malformed payload")
	ErrTooManySignatures         = errors.New("sidecar: too many signatures")
	ErrEmptySeal                 = errors.New("sidecar: seal signature is empty")
	ErrBlockHashMismatch         = errors.New("sidecar: block hash does not match the header")
	ErrBitmapCountMismatch       = errors.New("sidecar: signature count does not match the signer bitmap")
	ErrSigsRootMismatch          = errors.New("sidecar: SigsRoot does not match the header")
	ErrValidatorSealHashMismatch = errors.New("sidecar: seal hash does not match the header Validator field")
	ErrMissingECDSA              = errors.New("sidecar: hybrid stage needs ECDSA halves")
	ErrUnexpectedECDSA           = errors.New("sidecar: PQ-only stage forbids ECDSA halves")
	ErrECDSACountMismatch        = errors.New("sidecar: ECDSA QC signature count does not match the QC signatures")
	ErrBadECDSALength            = errors.New("sidecar: ECDSA signature is not 65 bytes")
	ErrInvalidBitmap             = errors.New("sidecar: signer bitmap sets reserved bits above slot 107")
	ErrHashMismatch              = errors.New("sidecar: TC hash does not match the computed commitment")
	ErrZeroHash                  = errors.New("sidecar: certificate hash is zero")
)

var (
	sigsRootDomain       = []byte("XDC-PQ-V06-SIGS-ROOT-V1")
	sigsRootHybridDomain = []byte("XDC-PQ-V06-SIGS-ROOT-P1-V1")
	sealHybridDomain     = []byte("XDC-PQ-V06-SEAL-P1-V1")
	tcSigsRootDomain     = []byte("XDC-PQ-V06-TC-SIGS-ROOT-V1")

	magicSidecar = []byte("XONESC06")
	magicTC      = []byte("XONETC06")
	magicCertReq = []byte("XONECQ06")
	magicCertRes = []byte("XONECR06")
)

// hasher streams the length-prefixed parts of a commitment.
type hasher struct {
	k   crypto.KeccakState
	tmp [8]byte
}

func newHasher(domain []byte) *hasher {
	h := &hasher{k: crypto.NewKeccakState()}
	h.k.Write(domain)
	return h
}

func (h *hasher) bytes(b []byte) { h.k.Write(b) }

func (h *hasher) u32(n int) {
	v := uint32(0xffffffff) // the reference saturates; no input reaches it
	if n >= 0 && uint64(n) < 0xffffffff {
		v = uint32(n)
	}
	binary.BigEndian.PutUint32(h.tmp[:4], v)
	h.k.Write(h.tmp[:4])
}

func (h *hasher) u64(v uint64) {
	binary.BigEndian.PutUint64(h.tmp[:], v)
	h.k.Write(h.tmp[:])
}

func (h *hasher) sigs(list [][]byte) {
	h.u32(len(list))
	for _, s := range list {
		h.u32(len(s))
		h.bytes(s)
	}
}

func (h *hasher) sum() (out common.Hash) {
	h.k.Read(out[:])
	return out
}

// SigsRoot is the PQ-only commitment of an Extra v3 header to its sidecar:
// keccak256(domain || u32(n) || (u32(len) || sig)* || u32(len) || seal), lengths big endian.
func SigsRoot(qcSigs [][]byte, seal []byte) common.Hash {
	h := newHasher(sigsRootDomain)
	h.sigs(qcSigs)
	h.u32(len(seal))
	h.bytes(seal)
	return h.sum()
}

// SigsRootHybrid is the Stage P1 commitment: the PQ part as in SigsRoot under its own domain,
// then u32(len(ecdsaQC)), the 65-byte ECDSA QC halves and the ECDSA seal half.
func SigsRootHybrid(qcSigs [][]byte, seal []byte, ecdsaQC [][65]byte, ecdsaSeal *[65]byte) common.Hash {
	h := newHasher(sigsRootHybridDomain)
	h.sigs(qcSigs)
	h.u32(len(seal))
	h.bytes(seal)
	h.u32(len(ecdsaQC))
	for i := range ecdsaQC {
		h.bytes(ecdsaQC[i][:])
	}
	if ecdsaSeal != nil {
		h.bytes(ecdsaSeal[:])
	}
	return h.sum()
}

// SealHash is the PQ-only header Validator field: keccak256(seal).
func SealHash(seal []byte) common.Hash {
	h := newHasher(nil)
	h.bytes(seal)
	return h.sum()
}

// SealHashHybrid is the Stage P1 header Validator field:
// keccak256(domain || u32(len(seal)) || seal || ecdsaSeal).
func SealHashHybrid(seal []byte, ecdsaSeal *[65]byte) common.Hash {
	h := newHasher(sealHybridDomain)
	h.u32(len(seal))
	h.bytes(seal)
	if ecdsaSeal != nil {
		h.bytes(ecdsaSeal[:])
	}
	return h.sum()
}

// TCSigsRoot is the TC sidecar commitment: keccak256(domain || u64(round) || u64(gap) ||
// u32(n) || (u32(len) || sig)*).
func TCSigsRoot(round, gap uint64, sigs [][]byte) common.Hash {
	h := newHasher(tcSigsRootDomain)
	h.u64(round)
	h.u64(gap)
	h.sigs(sigs)
	return h.sum()
}

// BitmapCount returns the number of set bits of a signer bitmap.
func BitmapCount(b *[BitmapBytes]byte) int {
	n := 0
	for _, x := range b {
		n += bits.OnesCount8(x)
	}
	return n
}

// Stage is the signature stage of a consensus sidecar.
type Stage uint8

// Sidecar stages.
const (
	P1Hybrid Stage = 1 // PQ signatures with 65-byte ECDSA halves
	P2PQOnly Stage = 2 // PQ signatures only
)

// Payload is the consensus sidecar of one v0.6 block.
type Payload struct {
	BlockHash common.Hash
	QCSigs    [][]byte
	Seal      []byte
	ECDSAQC   [][65]byte
	ECDSASeal *[65]byte // nil: the PQ-only form
}

// Stage returns P1Hybrid when the payload carries ECDSA halves, else P2PQOnly.
func (p *Payload) Stage() Stage {
	if p.ECDSASeal != nil {
		return P1Hybrid
	}
	return P2PQOnly
}

// QCSig is QC signature i as an Extra v2 QC carries it: ecdsa || pq for a hybrid pair.
func (p *Payload) QCSig(i int) []byte {
	if p.ECDSASeal == nil {
		return p.QCSigs[i]
	}
	return append(append(make([]byte, 0, ECDSASigLen+len(p.QCSigs[i])), p.ECDSAQC[i][:]...), p.QCSigs[i]...)
}

// SealSig is the seal as a pre-v0.6 header Validator carries it: ecdsa || pq for a hybrid pair.
func (p *Payload) SealSig() []byte {
	if p.ECDSASeal == nil {
		return p.Seal
	}
	return append(append(make([]byte, 0, ECDSASigLen+len(p.Seal)), p.ECDSASeal[:]...), p.Seal...)
}

// Encode returns "XONESC06" || rlp([blockHash, qcSigs, seal]) or, with ECDSA halves,
// "XONESC06" || rlp([blockHash, qcSigs, seal, ecdsaQC, ecdsaSeal]).
func (p *Payload) Encode() ([]byte, error) {
	if len(p.QCSigs) > MaxQCSigs {
		return nil, ErrTooManySignatures
	}
	if len(p.Seal) == 0 {
		return nil, ErrEmptySeal
	}
	if p.ECDSASeal == nil && len(p.ECDSAQC) != 0 {
		return nil, fmt.Errorf("%w: ECDSA QC halves without a seal half", ErrMissingECDSA)
	}
	if p.ECDSASeal != nil && len(p.ECDSAQC) != len(p.QCSigs) {
		return nil, ErrECDSACountMismatch
	}
	sigs := 0
	for _, s := range p.QCSigs {
		sigs += bytesSize(s)
	}
	inner := 33 + listSize(sigs) + bytesSize(p.Seal)
	if p.ECDSASeal != nil {
		inner += listSize(len(p.ECDSAQC)*(ECDSASigLen+2)) + ECDSASigLen + 2
	}
	n := len(magicSidecar) + listSize(inner)
	if n > MaxPayload {
		return nil, ErrTooLarge
	}
	out := append(make([]byte, 0, n), magicSidecar...)
	out = appendListHeader(out, inner)
	out = appendBytes(out, p.BlockHash[:])
	out = appendListHeader(out, sigs)
	for _, s := range p.QCSigs {
		out = appendBytes(out, s)
	}
	out = appendBytes(out, p.Seal)
	if p.ECDSASeal != nil {
		out = appendListHeader(out, len(p.ECDSAQC)*(ECDSASigLen+2))
		for i := range p.ECDSAQC {
			out = appendBytes(out, p.ECDSAQC[i][:])
		}
		out = appendBytes(out, p.ECDSASeal[:])
	}
	return out, nil
}

// Decode strictly decodes either form of a consensus sidecar. Caps are checked before any byte
// is copied; the result does not alias raw.
func Decode(raw []byte) (*Payload, error) { return decodePayload(raw, 0) }

// DecodeForStage is Decode that refuses ECDSA halves in P2PQOnly and requires them in P1Hybrid.
func DecodeForStage(raw []byte, st Stage) (*Payload, error) {
	if st != P1Hybrid && st != P2PQOnly {
		return nil, fmt.Errorf("sidecar: unknown stage %d", st)
	}
	return decodePayload(raw, st)
}

func decodePayload(raw []byte, st Stage) (*Payload, error) {
	if len(raw) > MaxPayload {
		return nil, ErrTooLarge
	}
	body, err := unwrap(raw, magicSidecar)
	if err != nil {
		return nil, err
	}
	var p Payload
	hash, body, err := fixed(body, 32)
	if err != nil {
		return nil, fmt.Errorf("block hash: %w", err)
	}
	copy(p.BlockHash[:], hash)
	// The 108-signature cap is checked from the list header before any signature is kept.
	if n, err := countItems(body); err != nil {
		return nil, fmt.Errorf("qc signatures: %w", err)
	} else if n > MaxQCSigs {
		return nil, ErrTooManySignatures
	}
	qc, body, err := list(body)
	if err != nil {
		return nil, fmt.Errorf("qc signatures: %w", err)
	}
	var sigs [MaxQCSigs][]byte
	n, total := 0, 0
	for len(qc) > 0 {
		if sigs[n], qc, err = str(qc); err != nil {
			return nil, fmt.Errorf("qc signature %d: %w", n, err)
		}
		total += len(sigs[n])
		n++
	}
	seal, body, err := str(body)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	if len(seal) == 0 {
		return nil, ErrEmptySeal
	}
	if len(body) == 0 {
		if st == P1Hybrid {
			return nil, ErrMissingECDSA
		}
	} else {
		if st == P2PQOnly {
			return nil, ErrUnexpectedECDSA
		}
		if err := p.decodeECDSA(body, n); err != nil {
			return nil, err
		}
	}
	// One copy of the signature bytes, after every cap held.
	own := make([]byte, 0, total+len(seal))
	p.QCSigs = make([][]byte, n)
	for i, s := range sigs[:n] {
		own = append(own, s...)
		p.QCSigs[i] = own[len(own)-len(s) : len(own) : len(own)]
	}
	own = append(own, seal...)
	p.Seal = own[len(own)-len(seal):]
	return &p, nil
}

func (p *Payload) decodeECDSA(body []byte, qcSigs int) error {
	if n, err := countItems(body); err != nil {
		return fmt.Errorf("ecdsa qc: %w", err)
	} else if n > MaxQCSigs {
		return ErrTooManySignatures
	}
	items, body, err := list(body)
	if err != nil {
		return fmt.Errorf("ecdsa qc: %w", err)
	}
	var halves [MaxQCSigs][65]byte
	n := 0
	for len(items) > 0 {
		if items, err = ecdsaSig(items, &halves[n]); err != nil {
			return err
		}
		n++
	}
	var seal [65]byte
	if body, err = ecdsaSig(body, &seal); err != nil {
		return err
	}
	if len(body) != 0 {
		return fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if n != qcSigs {
		return ErrECDSACountMismatch
	}
	p.ECDSAQC = append([][65]byte(nil), halves[:n]...)
	p.ECDSASeal = &seal
	return nil
}

func ecdsaSig(b []byte, dst *[65]byte) ([]byte, error) {
	s, rest, err := str(b)
	if err != nil {
		return nil, fmt.Errorf("ecdsa signature: %w", err)
	}
	if len(s) != ECDSASigLen {
		return nil, ErrBadECDSALength
	}
	copy(dst[:], s)
	return rest, nil
}

// Check is the structural check against an Extra v3 header: block hash, len(QCSigs) == signers,
// SigsRoot and the Validator seal hash for the payload's stage. It checks no signature.
func (p *Payload) Check(blockHash common.Hash, signers int, sigsRoot common.Hash, validator []byte) error {
	if p.BlockHash != blockHash {
		return ErrBlockHashMismatch
	}
	if len(p.QCSigs) != signers {
		return ErrBitmapCountMismatch
	}
	var root, seal common.Hash
	if p.ECDSASeal != nil {
		if len(p.ECDSAQC) != len(p.QCSigs) {
			return ErrECDSACountMismatch
		}
		root = SigsRootHybrid(p.QCSigs, p.Seal, p.ECDSAQC, p.ECDSASeal)
		seal = SealHashHybrid(p.Seal, p.ECDSASeal)
	} else {
		if len(p.ECDSAQC) != 0 {
			return ErrUnexpectedECDSA
		}
		root = SigsRoot(p.QCSigs, p.Seal)
		seal = SealHash(p.Seal)
	}
	if root != sigsRoot {
		return ErrSigsRootMismatch
	}
	if len(p.Seal) == 0 || !bytes.Equal(validator, seal[:]) {
		return ErrValidatorSealHashMismatch
	}
	return nil
}

// TCPayload is the ephemeral timeout-certificate sidecar. It is checked and dropped, never stored.
type TCPayload struct {
	Round, GapNumber uint64
	TCHash           common.Hash // TCSigsRoot(Round, GapNumber, Sigs)
	Bitmap           [BitmapBytes]byte
	Sigs             [][]byte
}

// Encode returns "XONETC06" || rlp([round, gapNumber, tcHash, bitmap, sigs]).
func (t *TCPayload) Encode() ([]byte, error) {
	if len(t.Sigs) > MaxQCSigs {
		return nil, ErrTooManySignatures
	}
	if t.Bitmap[BitmapBytes-1]&bitmapUnused != 0 {
		return nil, ErrInvalidBitmap
	}
	sigs := 0
	for _, s := range t.Sigs {
		sigs += bytesSize(s)
	}
	inner := rlp.IntSize(t.Round) + rlp.IntSize(t.GapNumber) + 33 + 15 + listSize(sigs)
	n := len(magicTC) + listSize(inner)
	if n > MaxPayload {
		return nil, ErrTooLarge
	}
	out := append(make([]byte, 0, n), magicTC...)
	out = appendListHeader(out, inner)
	out = rlp.AppendUint64(out, t.Round)
	out = rlp.AppendUint64(out, t.GapNumber)
	out = appendBytes(out, t.TCHash[:])
	out = appendBytes(out, t.Bitmap[:])
	out = appendListHeader(out, sigs)
	for _, s := range t.Sigs {
		out = appendBytes(out, s)
	}
	return out, nil
}

// DecodeTC strictly decodes a TC sidecar: size, encoding, at most 108 signatures and the
// bitmap rule. The commitment is checked by Check.
func DecodeTC(raw []byte) (*TCPayload, error) {
	if len(raw) > MaxPayload {
		return nil, ErrTooLarge
	}
	body, err := unwrap(raw, magicTC)
	if err != nil {
		return nil, err
	}
	var t TCPayload
	if t.Round, body, err = uint64Item(body); err != nil {
		return nil, fmt.Errorf("round: %w", err)
	}
	if t.GapNumber, body, err = uint64Item(body); err != nil {
		return nil, fmt.Errorf("gap number: %w", err)
	}
	b, body, err := fixed(body, 32)
	if err != nil {
		return nil, fmt.Errorf("tc hash: %w", err)
	}
	copy(t.TCHash[:], b)
	if b, body, err = fixed(body, BitmapBytes); err != nil {
		return nil, fmt.Errorf("bitmap: %w", err)
	}
	copy(t.Bitmap[:], b)
	items, body, err := list(body)
	if err != nil {
		return nil, fmt.Errorf("tc signatures: %w", err)
	}
	if len(body) != 0 {
		return nil, fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	// Every item is checked before the count, as the reference decodes the whole list first.
	n, total := 0, 0
	for rest := items; len(rest) > 0; n++ {
		if b, rest, err = str(rest); err != nil {
			return nil, fmt.Errorf("tc signature %d: %w", n, err)
		}
		total += len(b)
	}
	if n > MaxQCSigs {
		return nil, ErrTooManySignatures
	}
	if t.Bitmap[BitmapBytes-1]&bitmapUnused != 0 {
		return nil, ErrInvalidBitmap
	}
	own := make([]byte, 0, total)
	t.Sigs = make([][]byte, n)
	for i := range t.Sigs {
		b, items, _ = str(items) // checked above
		own = append(own, b...)
		t.Sigs[i] = own[len(own)-len(b) : len(own) : len(own)]
	}
	return &t, nil
}

// Check applies the TC sidecar rules before any signature: the bitmap rule, one signature per
// set bit, and TCHash equal to TCSigsRoot(Round, GapNumber, Sigs).
func (t *TCPayload) Check() error {
	if t.Bitmap[BitmapBytes-1]&bitmapUnused != 0 {
		return ErrInvalidBitmap
	}
	if len(t.Sigs) != BitmapCount(&t.Bitmap) {
		return ErrBitmapCountMismatch
	}
	if TCSigsRoot(t.Round, t.GapNumber, t.Sigs) != t.TCHash {
		return ErrHashMismatch
	}
	return nil
}

// CertKind names the certificate a request asks for.
type CertKind uint8

// Certificate kinds.
const (
	CertQC CertKind = 0
	CertTC CertKind = 1
)

// CertRequest asks a peer for the certificate a compact SyncInfo references by hash.
type CertRequest struct {
	ID   uint64
	Kind CertKind
	Hash common.Hash
}

// CertResponse answers a CertRequest.
type CertResponse struct {
	ID      uint64
	Kind    CertKind
	Hash    common.Hash
	Payload []byte // empty: not held
}

// IsCertRequest reports whether a 0xec body is a certificate request.
func IsCertRequest(body []byte) bool { return bytes.HasPrefix(body, magicCertReq) }

// IsTCSidecar and IsCertResponse report the magic of a 0xe5 body that is no sidecar frame.
func IsTCSidecar(body []byte) bool    { return bytes.HasPrefix(body, magicTC) }
func IsCertResponse(body []byte) bool { return bytes.HasPrefix(body, magicCertRes) }

// DecodeCertRequest strictly decodes "XONECQ06" || rlp([id, kind, hash]) of at most 128 bytes.
func DecodeCertRequest(raw []byte) (*CertRequest, error) {
	if len(raw) > MaxCertRequest {
		return nil, ErrTooLarge
	}
	body, err := unwrap(raw, magicCertReq)
	if err != nil {
		return nil, err
	}
	var r CertRequest
	if body, err = certHead(body, &r.ID, &r.Kind, &r.Hash); err != nil {
		return nil, err
	}
	if len(body) != 0 {
		return nil, fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if r.Hash == (common.Hash{}) {
		return nil, ErrZeroHash
	}
	return &r, nil
}

// Encode returns "XONECQ06" || rlp([id, kind, hash]).
func (r *CertRequest) Encode() []byte {
	inner := rlp.IntSize(r.ID) + rlp.IntSize(uint64(r.Kind)) + 33
	out := append(make([]byte, 0, len(magicCertReq)+listSize(inner)), magicCertReq...)
	out = appendListHeader(out, inner)
	out = rlp.AppendUint64(out, r.ID)
	out = rlp.AppendUint64(out, uint64(r.Kind))
	return appendBytes(out, r.Hash[:])
}

// DecodeCertResponse strictly decodes "XONECR06" || rlp([id, kind, hash, payload]): at most
// 512 KiB + 128 bytes, a payload of at most 512 KiB. The payload does not alias raw.
func DecodeCertResponse(raw []byte) (*CertResponse, error) {
	if len(raw) > MaxPayload+128 {
		return nil, ErrTooLarge
	}
	body, err := unwrap(raw, magicCertRes)
	if err != nil {
		return nil, err
	}
	var r CertResponse
	if body, err = certHead(body, &r.ID, &r.Kind, &r.Hash); err != nil {
		return nil, err
	}
	payload, body, err := str(body)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if len(body) != 0 {
		return nil, fmt.Errorf("%w: trailing items", ErrMalformed)
	}
	if r.Hash == (common.Hash{}) {
		return nil, ErrZeroHash
	}
	if len(payload) > MaxPayload {
		return nil, ErrTooLarge
	}
	if len(payload) > 0 {
		r.Payload = bytes.Clone(payload)
	}
	return &r, nil
}

// Encode returns "XONECR06" || rlp([id, kind, hash, payload]).
func (r *CertResponse) Encode() ([]byte, error) {
	if len(r.Payload) > MaxPayload {
		return nil, ErrTooLarge
	}
	inner := rlp.IntSize(r.ID) + rlp.IntSize(uint64(r.Kind)) + 33 + bytesSize(r.Payload)
	out := append(make([]byte, 0, len(magicCertRes)+listSize(inner)), magicCertRes...)
	out = appendListHeader(out, inner)
	out = rlp.AppendUint64(out, r.ID)
	out = rlp.AppendUint64(out, uint64(r.Kind))
	out = appendBytes(out, r.Hash[:])
	return appendBytes(out, r.Payload), nil
}

func certHead(b []byte, id *uint64, kind *CertKind, hash *common.Hash) ([]byte, error) {
	var (
		k   uint64
		h   []byte
		err error
	)
	if *id, b, err = uint64Item(b); err != nil {
		return nil, fmt.Errorf("request id: %w", err)
	}
	if k, b, err = uint64Item(b); err != nil || k > uint64(CertTC) {
		return nil, fmt.Errorf("%w: certificate kind", ErrMalformed)
	}
	*kind = CertKind(k)
	if h, b, err = fixed(b, 32); err != nil {
		return nil, fmt.Errorf("certificate hash: %w", err)
	}
	copy(hash[:], h)
	return b, nil
}

// unwrap strips magic and returns the payload of the one RLP list that must fill the rest.
func unwrap(raw, magic []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(raw, magic)
	if !ok {
		return nil, fmt.Errorf("%w: magic", ErrMalformed)
	}
	payload, rest, err := list(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes", ErrMalformed)
	}
	return payload, nil
}

func malformed(err error) error { return fmt.Errorf("%w: %w", ErrMalformed, err) }

// list cuts one list item off b and returns its payload.
func list(b []byte) (payload, rest []byte, err error) {
	payload, rest, err = rlp.SplitList(b)
	if err != nil {
		return nil, nil, malformed(err)
	}
	return payload, rest, nil
}

// str cuts one string item off b.
func str(b []byte) (payload, rest []byte, err error) {
	payload, rest, err = rlp.SplitString(b)
	if err != nil {
		return nil, nil, malformed(err)
	}
	return payload, rest, nil
}

func fixed(b []byte, n int) (payload, rest []byte, err error) {
	payload, rest, err = str(b)
	if err == nil && len(payload) != n {
		err = fmt.Errorf("%w: %d bytes, want %d", ErrMalformed, len(payload), n)
	}
	return payload, rest, err
}

func uint64Item(b []byte) (v uint64, rest []byte, err error) {
	v, rest, err = rlp.SplitUint64(b)
	if err != nil {
		return 0, nil, malformed(err)
	}
	return v, rest, nil
}

// countItems counts the items of the list at the front of b from their headers, without
// keeping them, and stops at MaxQCSigs+1 as the reference does.
func countItems(b []byte) (int, error) {
	items, _, err := list(b)
	if err != nil {
		return 0, err
	}
	n := 0
	for len(items) > 0 && n <= MaxQCSigs {
		if _, _, items, err = rlp.Split(items); err != nil {
			return 0, malformed(err)
		}
		n++
	}
	return n, nil
}

// RLP append helpers of the canonical encoding.

func headerSize(n int) int {
	if n < 56 {
		return 1
	}
	return 1 + (bits.Len(uint(n))+7)/8
}

func listSize(n int) int { return headerSize(n) + n }

func bytesSize(b []byte) int {
	if len(b) == 1 && b[0] < 0x80 {
		return 1
	}
	return headerSize(len(b)) + len(b)
}

func appendHeader(dst []byte, n int, short byte) []byte {
	if n < 56 {
		return append(dst, short+byte(n))
	}
	size := (bits.Len(uint(n)) + 7) / 8
	dst = append(dst, short+55+byte(size))
	for i := size - 1; i >= 0; i-- {
		dst = append(dst, byte(n>>(8*i)))
	}
	return dst
}

func appendListHeader(dst []byte, n int) []byte { return appendHeader(dst, n, 0xc0) }

func appendBytes(dst, b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return append(dst, b[0])
	}
	return append(appendHeader(dst, len(b), 0x80), b...)
}
