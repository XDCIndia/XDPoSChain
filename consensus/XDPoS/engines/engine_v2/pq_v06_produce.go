// Copyright (c) 2026 XDC Network
// Post-quantum WP v0.6 block production. From pqV06SidecarBlock the proposer orders the
// parent QC's signatures by masternode slot, seals the V2 form of the header with them, then
// moves the signatures and the seal into the consensus sidecar and commits to them in Extra v3
// and Validator. Rule source: xOneSH/xOneGo pkg/consensus/xdpos/production.go (SealV06,
// AssembleV06, OrderedQCSigners), reference xOneRS crates/xone-node/src/services/producer.rs.

package engine_v2

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// sidecarScheme is the scheme id of a consensus sidecar's 0xe5 chunks (reference chain.rs
// pq_drain_local_sidecars).
const sidecarScheme = 1

// errQCBelowThreshold: the QC a block would carry has fewer signers than the certificate
// threshold, so every peer refuses the block. No block is sealed on it.
var errQCBelowThreshold = errors.New("QC below the certificate threshold")

// v06OrderedQC resolves the masternode slot of each signature of qc in the epoch of the QC's
// block and returns the signatures in ascending slot order; the first signature of a slot is
// kept, a signature of no masternode is an error, and so is a QC of a round above 0 with
// fewer signers than the threshold.
func (x *XDPoS_v2) v06OrderedQC(chain consensus.ChainReader, qc *types.QuorumCert) ([]int, []types.Signature, error) {
	info, err := x.getEpochSwitchInfo(chain, nil, qc.ProposedBlockInfo.Hash)
	if err != nil {
		return nil, nil, fmt.Errorf("QC of block %v: epoch switch: %w", qc.ProposedBlockInfo.Number, err)
	}
	digest := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	gap, index, hybrid := x.pqCertEpoch(info)
	var (
		msg  []byte
		keys map[common.Address][]byte
		pure = hybrid && x.pqPureGap(qc.GapNumber)
		spec = x.roleSpec(qc.GapNumber)
	)
	if hybrid {
		msg = x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber)
	}
	if pure { // a Stage 4 signature names its signer by its PQ half alone
		if keys, err = x.pqKeysAt(chain, gap, index, pqRoleVote); err != nil {
			return nil, nil, err
		}
	}
	type item struct {
		slot int
		sig  types.Signature
	}
	var items []item
	for i, s := range qc.Signatures {
		var who common.Address
		if hybrid {
			who, err = pqSigner("vote", s, digest, msg, keys, spec.alg, spec.total, pure)
		} else {
			var pub []byte
			if pub, err = crypto.Ecrecover(digest[:], s); err == nil {
				copy(who[:], crypto.Keccak256(pub[1:])[12:])
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("QC of block %v: signature %d: %w", qc.ProposedBlockInfo.Number, i, err)
		}
		slot := slices.Index(info.Masternodes, who)
		if slot < 0 || slot >= types.MaxSignerSlots {
			return nil, nil, fmt.Errorf("QC of block %v: signer %s is not in the masternode list", qc.ProposedBlockInfo.Number, who)
		}
		if !slices.ContainsFunc(items, func(it item) bool { return it.slot == slot }) {
			items = append(items, item{slot, s})
		}
	}
	sort.Slice(items, func(a, b int) bool { return items[a].slot < items[b].slot })
	slots, sigs := make([]int, len(items)), make([]types.Signature, len(items))
	for i, it := range items {
		slots[i], sigs[i] = it.slot, it.sig
	}
	threshold := x.config.V2.Config(uint64(qc.ProposedBlockInfo.Round)).CertThreshold
	if qc.ProposedBlockInfo.Round > 0 && float64(len(slots)) < float64(info.MasternodesLen)*threshold {
		return nil, nil, fmt.Errorf("%w: QC of block %v round %d has %d signers of %d masternodes", errQCBelowThreshold,
			qc.ProposedBlockInfo.Number, qc.ProposedBlockInfo.Round, len(slots), info.MasternodesLen)
	}
	return slots, sigs, nil
}

// v06PrepareSeal rewrites the V2 extra of header with its QC signatures in slot order, the
// form the seal signs. It returns the extra and the slots.
func (x *XDPoS_v2) v06PrepareSeal(chain consensus.ChainReader, header *types.Header) (*types.ExtraFields_v2, []int, error) {
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(header.Extra, &extra); err != nil {
		return nil, nil, err
	}
	if extra.QuorumCert == nil {
		return nil, nil, fmt.Errorf("block %v has no QC to seal", header.Number)
	}
	slots, sigs, err := x.v06OrderedQC(chain, extra.QuorumCert)
	if err != nil {
		return nil, nil, err
	}
	extra.QuorumCert = &types.QuorumCert{ProposedBlockInfo: extra.QuorumCert.ProposedBlockInfo, Signatures: sigs, GapNumber: extra.QuorumCert.GapNumber}
	if header.Extra, err = extra.EncodeToBytes(); err != nil {
		return nil, nil, err
	}
	return &extra, slots, nil
}

// v06Assemble turns the sealed V2 form of header into its v0.6 form (Extra v3, Validator the
// seal hash) and returns the PQ-only sidecar payload: the QC signatures as the V2 QC carried
// them and the seal, under the final block hash.
func v06Assemble(header *types.Header, extra *types.ExtraFields_v2, slots []int, seal []byte) (*pqsidecar.Payload, error) {
	if len(seal) == 0 {
		return nil, pqsidecar.ErrEmptySeal
	}
	bm, err := types.NewSignerBitmap(slots)
	if err != nil {
		return nil, err
	}
	sigs := make([][]byte, len(extra.QuorumCert.Signatures))
	for i, s := range extra.QuorumCert.Signatures {
		sigs[i] = s
	}
	x3 := types.ExtraFields_v3{Round: extra.Round, QuorumCert: types.QuorumCertV3{
		ProposedBlockInfo: *extra.QuorumCert.ProposedBlockInfo,
		GapNumber:         extra.QuorumCert.GapNumber,
		Bitmap:            bm,
		SigsRoot:          pqsidecar.SigsRoot(sigs, seal),
	}}
	if header.Extra, err = x3.EncodeToBytes(); err != nil {
		return nil, err
	}
	sh := pqsidecar.SealHash(seal)
	header.Validator = sh[:]
	return &pqsidecar.Payload{BlockHash: header.Hash(), QCSigs: sigs, Seal: slices.Clone(seal)}, nil
}

// storeOwnSidecar puts the node's own sidecar straight into the local sidecar store (not
// under a peer budget), so the import of its own block finds it; a full store drops its
// oldest settled sidecars first. The wire sends it from the store with the block.
func (x *XDPoS_v2) storeOwnSidecar(number uint64, p *pqsidecar.Payload) error {
	src, ok := x.sidecarSource().(*pqsidecar.Source)
	if !ok || src == nil {
		return errors.New("no sidecar store at pqV06SidecarBlock")
	}
	enc, err := p.Encode()
	if err != nil {
		return err
	}
	epoch := src.Epoch(number)
	count := (len(enc) + pqsidecar.MaxChunkBytes - 1) / pqsidecar.MaxChunkBytes
	if count > pqsidecar.MaxChunks {
		return pqsidecar.ErrTooLarge
	}
	for i := 0; i < count; i++ {
		chunk := enc[i*pqsidecar.MaxChunkBytes : min((i+1)*pqsidecar.MaxChunkBytes, len(enc))]
		_, err := src.Store.Insert("", epoch, p.BlockHash, sidecarScheme, uint16(i), uint16(count), chunk)
		if errors.Is(err, pqsidecar.ErrStoreFull) || errors.Is(err, pqsidecar.ErrBudgetExceeded) {
			if src.Store.EvictOldestSettled(p.BlockHash, len(chunk)) > 0 {
				_, err = src.Store.Insert("", epoch, p.BlockHash, sidecarScheme, uint16(i), uint16(count), chunk)
			}
		}
		if err != nil && !errors.Is(err, pqsidecar.ErrDuplicateChunk) {
			return fmt.Errorf("own sidecar of block %d: %w", number, err)
		}
	}
	return nil
}

// TCSidecar builds the WP v0.6 TC sidecar of tc: its signatures in ascending masternode-slot
// order of the head epoch, the bitmap of those slots and the TC commitment (reference xOneGo
// Engine.TCSidecar, xOneRS pq_gossip.rs tc_sidecar_for). It goes out before the SyncInfo
// that names the TC.
func (x *XDPoS_v2) TCSidecar(chain consensus.ChainReader, tc *types.TimeoutCert) (*pqsidecar.TCPayload, error) {
	if tc == nil || len(tc.Signatures) == 0 {
		return nil, errors.New("blank TC")
	}
	head := chain.CurrentHeader()
	info, err := x.getEpochSwitchInfo(chain, nil, head.Hash())
	if err != nil {
		return nil, err
	}
	digest := types.TimeoutSigHash(&types.TimeoutForSign{Round: tc.Round, GapNumber: tc.GapNumber})
	index, hybrid := x.pqGapEpoch(tc.GapNumber)
	var (
		msg  []byte
		keys map[common.Address][]byte
		pure = hybrid && x.pqPureGap(tc.GapNumber)
		spec = x.roleSpec(tc.GapNumber)
	)
	if hybrid {
		msg = x.timeoutMessage(tc.Round, tc.GapNumber)
	}
	if pure {
		if keys, err = x.pqKeysAt(chain, tc.GapNumber, index, pqRoleTimeout); err != nil {
			return nil, err
		}
	}
	bySlot := map[int][]byte{}
	for i, s := range tc.Signatures {
		var who common.Address
		if hybrid {
			who, err = pqSigner("timeout", s, digest, msg, keys, spec.alg, spec.total, pure)
		} else {
			var pub []byte
			if pub, err = crypto.Ecrecover(digest[:], s); err == nil {
				copy(who[:], crypto.Keccak256(pub[1:])[12:])
			}
		}
		if err != nil {
			return nil, fmt.Errorf("TC of round %d: signature %d: %w", tc.Round, i, err)
		}
		slot := slices.Index(info.Masternodes, who)
		if slot < 0 || slot >= types.MaxSignerSlots {
			return nil, fmt.Errorf("TC of round %d: signer %s is not in the masternode list", tc.Round, who)
		}
		if _, ok := bySlot[slot]; !ok {
			bySlot[slot] = s
		}
	}
	slots := slices.Sorted(maps.Keys(bySlot))
	t := &pqsidecar.TCPayload{Round: uint64(tc.Round), GapNumber: tc.GapNumber}
	for _, slot := range slots {
		t.Bitmap[slot/8] |= 1 << (slot % 8)
		t.Sigs = append(t.Sigs, bySlot[slot])
	}
	t.TCHash = pqsidecar.TCSigsRoot(t.Round, t.GapNumber, t.Sigs)
	return t, nil
}
