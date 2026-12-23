// Copyright (c) 2026 XDC Network
// Post-quantum WP v0.6 block format on the follower: Extra v3 headers whose QC
// signatures and seal travel in the consensus sidecar. Rule source: xOneSH/xOneGo
// pkg/consensus/xdpos/v06.go and verify/header.go at d655c3f9.

package engine_v2

import (
	"errors"
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// SidecarSource gives the engine the consensus sidecar of a v0.6 header;
// *pqsidecar.Source implements it.
type SidecarSource interface {
	// Sidecar returns the sidecar of h after its structural check against h (block hash,
	// signature count, SigsRoot, Validator seal hash); false when none is held.
	Sidecar(h *types.Header) (*pqsidecar.Payload, bool)
	// PrunedHistorical reports that block number lies outside the sidecar retention window
	// behind the highest peer head, so its sidecar is not checked.
	PrunedHistorical(number uint64) bool
}

var (
	errExtraV3BeforeRow = errors.New("extra v3 before pqV06SidecarBlock")
	errV06Validator     = errors.New("v0.6 header Validator is not the 32-byte seal hash")
	errV06Slot          = errors.New("v0.6 signer bitmap names a slot past the masternode list")
)

type sidecarSourceBox struct{ s SidecarSource }

// SetSidecarSource wires the sidecar store; nil leaves every v0.6 block waiting for its
// sidecar (consensus.ErrSidecarMissing).
func (x *XDPoS_v2) SetSidecarSource(s SidecarSource) { x.sidecars.Store(&sidecarSourceBox{s}) }

func (x *XDPoS_v2) sidecarSource() SidecarSource {
	if b := x.sidecars.Load(); b != nil {
		return b.s
	}
	return nil
}

// checkV06Layout applies the v0.6 header rules of the row: slot 9 (epochProofHash) is
// present exactly from pqV06SidecarBlock, and Extra v3 is refused before it. From the row a
// header may still carry Extra v2 (the V2 rules apply); an Extra v3 header has a 32-byte
// Validator, the seal hash. It returns the Extra v3 of h, or nil for an Extra v2 header.
func (x *XDPoS_v2) checkV06Layout(h *types.Header) (*types.ExtraFields_v3, error) {
	v06 := x.chainConfig.IsPQV06Sidecar(h.Number)
	hash, err := h.EpochProofHash()
	if err != nil {
		return nil, fmt.Errorf("block %v: %w", h.Number, err)
	}
	if v06 != (hash != nil) {
		return nil, fmt.Errorf("block %v: %w: epochProofHash present %t, pqV06SidecarBlock active %t", h.Number, types.ErrV06HeaderTail, hash != nil, v06)
	}
	if len(h.Extra) == 0 || h.Extra[0] != types.ExtraV3Version {
		return nil, nil
	}
	if !v06 {
		return nil, fmt.Errorf("block %v: %w", h.Number, errExtraV3BeforeRow)
	}
	x3, err := types.DecodeExtraV3(h.Extra)
	if err != nil {
		return nil, fmt.Errorf("block %v: %w", h.Number, err)
	}
	if len(h.Validator) != common.HashLength {
		return nil, fmt.Errorf("block %v: %w: %d bytes", h.Number, errV06Validator, len(h.Validator))
	}
	return x3, nil
}

// v06Expand reads the sidecar of the Extra v3 header h and returns the header in the form it
// was sealed in: Extra v2 carrying the sidecar's QC signatures in slot order (hybrid halves
// joined as ecdsa || pq) and Validator the seal, so the seal digest is the V2 seal hash of
// that form (reference SealDigestV06). qc is the QC with its signatures. A block outside the
// retention window whose sidecar is not held gives nil, nil, nil: its signatures are not
// checked. Any other missing sidecar is consensus.ErrSidecarMissing.
func (x *XDPoS_v2) v06Expand(h *types.Header, x3 *types.ExtraFields_v3) (*types.Header, *types.QuorumCert, error) {
	src := x.sidecarSource()
	if src == nil {
		return nil, nil, fmt.Errorf("%w: block %v %s (no sidecar store)", consensus.ErrSidecarMissing, h.Number, h.Hash().TerminalString())
	}
	p, ok := src.Sidecar(h)
	if !ok {
		if src.PrunedHistorical(h.Number.Uint64()) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("%w: block %v %s", consensus.ErrSidecarMissing, h.Number, h.Hash().TerminalString())
	}
	sigs := make([]types.Signature, len(p.QCSigs))
	for i := range p.QCSigs {
		sigs[i] = p.QCSig(i)
	}
	v2 := x3.ToV2(sigs)
	extra, err := v2.EncodeToBytes()
	if err != nil {
		return nil, nil, err
	}
	exp := types.CopyHeader(h)
	exp.Extra, exp.Validator = extra, p.SealSig()
	return exp, v2.QuorumCert, nil
}

// v06SealForm returns the sealed form of h for the hybrid seal and QC checks of VerifyPQSeal:
// h itself for an Extra v2 header, the expanded header for Extra v3, nil for a pruned
// historical v0.6 block.
func (x *XDPoS_v2) v06SealForm(h *types.Header) (*types.Header, error) {
	x3, err := x.checkV06Layout(h)
	if err != nil || x3 == nil {
		return h, err
	}
	exp, _, err := x.v06Expand(h, x3)
	return exp, err
}

// checkV06Slots refuses a bitmap slot past the masternode list of the QC's epoch.
func checkV06Slots(x3 *types.ExtraFields_v3, masternodes int) error {
	if slots := x3.QuorumCert.Bitmap.Slots(); len(slots) > 0 && slots[len(slots)-1] >= masternodes {
		return fmt.Errorf("%w: slot %d of %d masternodes", errV06Slot, slots[len(slots)-1], masternodes)
	}
	return nil
}
