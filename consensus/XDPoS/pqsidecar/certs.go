// Copyright (c) 2026 XDC Network

package pqsidecar

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// WP v0.6 SyncInfo by certificate hash (reference crates/xone-primitives/src/v2.rs
// SyncInfoRef, quorum_cert_hash, timeout_cert_hash; xOneGo pkg/consensus/xdpos/v06.go).

var (
	qcHashDomain = []byte("XDC-PQ-V06-QC-HASH-V1")
	tcHashDomain = []byte("XDC-PQ-V06-TC-HASH-V1")
)

// MaxSyncInfoRef is the byte cap of an encoded SyncInfoRef: a 0xe2 body of at most this many
// bytes on eth/111 is read as one.
const MaxSyncInfoRef = 160

// SyncInfoRef names the highest QC and TC by round and certificate hash.
type SyncInfoRef struct {
	QCRound uint64
	QCHash  common.Hash
	TCRound uint64
	TCHash  common.Hash
}

// DecodeSyncInfoRef strictly decodes rlp([qcRound, qcHash, tcRound, tcHash]).
func DecodeSyncInfoRef(b []byte) (*SyncInfoRef, error) {
	if len(b) > MaxSyncInfoRef {
		return nil, ErrTooLarge
	}
	r := new(SyncInfoRef)
	if err := rlp.DecodeBytes(b, r); err != nil {
		return nil, malformed(err)
	}
	if enc, _ := rlp.EncodeToBytes(r); !bytes.Equal(enc, b) {
		return nil, errNotCanonical
	}
	return r, nil
}

// QCHash is keccak256("XDC-PQ-V06-QC-HASH-V1" || rlp(qc)).
func QCHash(qc *types.QuorumCert) common.Hash {
	enc, _ := rlp.EncodeToBytes(qc)
	return crypto.Keccak256Hash(qcHashDomain, enc)
}

// TCHash is zero for the blank TC, else keccak256("XDC-PQ-V06-TC-HASH-V1" || rlp(tc)) with
// the signatures in byte order, so a TC in arrival order and one rebuilt from its sidecar
// have one hash.
func TCHash(tc *types.TimeoutCert) common.Hash {
	if tc == nil || (tc.Round == 0 && tc.GapNumber == 0 && len(tc.Signatures) == 0) {
		return common.Hash{}
	}
	c := *tc
	c.Signatures = slices.Clone(tc.Signatures)
	slices.SortFunc(c.Signatures, func(a, b types.Signature) int { return bytes.Compare(a, b) })
	enc, _ := rlp.EncodeToBytes(&c)
	return crypto.Keccak256Hash(tcHashDomain, enc)
}

// CertHash is the certificate hash of a QC or TC payload (its RLP); an error when the
// payload is not one certificate of kind.
func CertHash(kind CertKind, payload []byte) (common.Hash, any, error) {
	switch kind {
	case CertQC:
		qc := new(types.QuorumCert)
		if err := rlp.DecodeBytes(payload, qc); err != nil || qc.ProposedBlockInfo == nil || qc.ProposedBlockInfo.Number == nil {
			return common.Hash{}, nil, fmt.Errorf("%w: QC payload", ErrMalformed)
		}
		return QCHash(qc), qc, nil
	case CertTC:
		tc := new(types.TimeoutCert)
		if err := rlp.DecodeBytes(payload, tc); err != nil {
			return common.Hash{}, nil, fmt.Errorf("%w: TC payload", ErrMalformed)
		}
		return TCHash(tc), tc, nil
	}
	return common.Hash{}, nil, fmt.Errorf("%w: certificate kind %d", ErrMalformed, kind)
}
