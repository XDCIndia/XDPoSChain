// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package pqsidecar

// Option B epoch attestation: what a validator signs for a completed epoch and
// how it travels in a 0xe5 sidecar chunk. Rule source: xOneRS
// crates/xone-consensus/src/v2/pq_epoch_prover.rs (compute_headers_root,
// compute_epoch_sidecar_commitment, epoch_attestation_digest,
// v06_epoch_attestation_digest, V06EpochPublicInputs, encode_epoch_attestation_sidecar).
// A client attests and relays; only xOneRS proves.

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

var (
	headersRootDomain   = []byte("XDC-PQ-V05-HEADERS-ROOT-V1")
	sidecarCommitDomain = []byte("XDC-PQ-V05-SIDECAR-COMMIT-V1")
	attestDomain        = []byte("XDC-PQ-V05-EPOCH-ATTEST-V1")
	bitmapsRootDomain   = []byte("XDC-PQ-V06-SIGNER-BITMAPS-ROOT-V1")
	publicInputsDomain  = []byte("XDC-PQ-V06-EPOCH-PUBLIC-INPUTS-V1")
	v06AttestDomain     = []byte("XDC-PQ-V06-EPOCH-ATTEST-V1")

	// AttestationMagic starts the payload of an attestation chunk.
	AttestationMagic = []byte("XONEATT1")
)

const (
	maxAttestationField  = 65_535
	attestationHeaderLen = 8 + 8 + 20 + 2 + 4
	maxQuorumCertsEpoch  = 4096
)

// ErrBadAttestation is a payload that is not a well-formed attestation.
var ErrBadAttestation = errors.New("pqv06: malformed epoch attestation")

func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func keccakParts(parts ...[]byte) common.Hash { return crypto.Keccak256Hash(parts...) }

// HeadersRoot commits to the canonical header hashes of an epoch; zero for none.
func HeadersRoot(hashes []common.Hash) common.Hash {
	if len(hashes) == 0 {
		return common.Hash{}
	}
	buf := append(append([]byte{}, headersRootDomain...), be64(uint64(len(hashes)))...)
	for _, h := range hashes {
		buf = append(buf, h[:]...)
	}
	return crypto.Keccak256Hash(buf)
}

// SidecarCommitment is the sidecar commitment of an epoch's header root.
func SidecarCommitment(epoch uint64, last, headersRoot common.Hash) common.Hash {
	return keccakParts(sidecarCommitDomain, be64(epoch), last[:], headersRoot[:])
}

// SignerBitmapsRoot commits to the per-block signer bitmaps of an epoch.
func SignerBitmapsRoot(bitmaps [][BitmapBytes]byte) common.Hash {
	if len(bitmaps) == 0 {
		return common.Hash{}
	}
	buf := append(append([]byte{}, bitmapsRootDomain...), be32(uint32(len(bitmaps)))...)
	for i := range bitmaps {
		buf = append(buf, bitmaps[i][:]...)
	}
	return crypto.Keccak256Hash(buf)
}

// PublicInputsHash is the WP v0.6 section 5.3 commitment for a steady-state
// epoch (no key switch inside it). ok is false when the inputs are refused:
// a zero root, no or too many bitmaps, or a bitmap with a reserved bit.
func PublicInputsHash(epoch uint64, last, headersRoot, keysRoot common.Hash, bitmaps [][BitmapBytes]byte) (h common.Hash, ok bool) {
	if last == (common.Hash{}) || headersRoot == (common.Hash{}) || keysRoot == (common.Hash{}) ||
		len(bitmaps) == 0 || len(bitmaps) > maxQuorumCertsEpoch {
		return common.Hash{}, false
	}
	for i := range bitmaps {
		if bitmaps[i][BitmapBytes-1]&0xf0 != 0 {
			return common.Hash{}, false
		}
	}
	root := SignerBitmapsRoot(bitmaps)
	return keccakParts(publicInputsDomain, be64(epoch), last[:], headersRoot[:], keysRoot[:],
		[]byte{0x00}, []byte{0x00}, root[:], be32(uint32(len(bitmaps)))), true
}

// AttestationDigest is the 32 bytes a validator signs for an epoch. epochLen is
// the blocks per epoch (the certificate count); publicInputs is nil before the
// v0.6 row, else the PublicInputsHash.
func AttestationDigest(epoch, epochLen uint64, last, headersRoot, keysRoot common.Hash, publicInputs *common.Hash) common.Hash {
	count := uint32(60)
	if epochLen <= 0xffffffff {
		count = uint32(epochLen)
	}
	if count == 0 {
		count = 1
	}
	commit := SidecarCommitment(epoch, last, headersRoot)
	base := keccakParts(attestDomain, be64(epoch), last[:], headersRoot[:], keysRoot[:], make([]byte, 32), commit[:], be32(count))
	if publicInputs == nil {
		return base
	}
	return keccakParts(v06AttestDomain, base[:], publicInputs[:])
}

// Attestation is one validator's signature over an epoch digest.
type Attestation struct {
	Epoch     uint64
	Candidate common.Address
	Scheme    uint16
	Signature []byte
}

// Encode returns magic(8) || epoch(8) || candidate(20) || scheme(2) || sigLen(4) || signature.
func (a *Attestation) Encode() []byte {
	out := make([]byte, 0, attestationHeaderLen+len(a.Signature))
	out = append(out, AttestationMagic...)
	out = append(out, be64(a.Epoch)...)
	out = append(out, a.Candidate[:]...)
	out = binary.BigEndian.AppendUint16(out, a.Scheme)
	out = append(out, be32(uint32(len(a.Signature)))...)
	return append(out, a.Signature...)
}

// IsAttestation reports whether a chunk payload carries the attestation magic.
func IsAttestation(payload []byte) bool { return bytes.HasPrefix(payload, AttestationMagic) }

// DecodeAttestation reads an attestation strictly, as the reference does.
func DecodeAttestation(p []byte) (*Attestation, error) {
	if len(p) <= attestationHeaderLen || !IsAttestation(p) {
		return nil, ErrBadAttestation
	}
	n := binary.BigEndian.Uint32(p[38:42])
	a := &Attestation{
		Epoch:  binary.BigEndian.Uint64(p[8:16]),
		Scheme: binary.BigEndian.Uint16(p[36:38]),
	}
	copy(a.Candidate[:], p[16:36])
	if a.Scheme == 0 || n == 0 || n > maxAttestationField || uint64(len(p)) != attestationHeaderLen+uint64(n) {
		return nil, ErrBadAttestation
	}
	a.Signature = append([]byte(nil), p[attestationHeaderLen:]...)
	return a, nil
}
