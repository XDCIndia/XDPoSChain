// Copyright (c) 2026 XDC Network
// XDC QNet 5051 hybrid votes, timeouts, QCs and TCs (#2271).
// Byte format: docs/xdc/pq-5051-format.md sections 2.2, 3 and 4.2.

package engine_v2

import (
	"errors"
	"fmt"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	xdposutils "github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// pqCertByteCap bounds the signature bytes of one certificate to 108 hybrid
// signatures, checked before any signature is verified.
const pqCertByteCap = 108 * hybridSealSize

// voteMessage is M' of a vote (tag xone/vote-v2).
func (x *XDPoS_v2) voteMessage(info *types.BlockInfo, gap uint64) []byte {
	payload, _ := rlp.EncodeToBytes(&types.VoteForSign{ProposedBlockInfo: info, GapNumber: gap})
	return hybridMessage("xone/vote-v2", x.roleSpec(gap).alg, x.chainConfig.ChainID.Uint64(), x.genesisHash(), payload)
}

// timeoutMessage is M' of a timeout (tag xone/timeout-v2).
func (x *XDPoS_v2) timeoutMessage(round types.Round, gap uint64) []byte {
	payload, _ := rlp.EncodeToBytes(&types.TimeoutForSign{Round: round, GapNumber: gap})
	return hybridMessage("xone/timeout-v2", x.roleSpec(gap).alg, x.chainConfig.ChainID.Uint64(), x.genesisHash(), payload)
}

// pqCertEpoch returns the gap block and registry epoch index of the epoch in
// info, and whether it is hybrid.
func (x *XDPoS_v2) pqCertEpoch(info *types.EpochSwitchInfo) (gap, index uint64, hybrid bool) {
	if x.chainConfig.PQConsensusBlock == nil || info == nil || info.EpochSwitchBlockInfo == nil || info.EpochSwitchBlockInfo.Number == nil {
		return 0, 0, false
	}
	return x.pqSealEpoch(info.EpochSwitchBlockInfo.Number.Uint64())
}

// pqGapEpoch returns the registry epoch index of the epoch whose gap block is
// gap, and whether it is hybrid.
func (x *XDPoS_v2) pqGapEpoch(gap uint64) (index uint64, hybrid bool) {
	if x.chainConfig.PQConsensusBlock == nil {
		return 0, false
	}
	_, index, hybrid = x.pqSealEpoch(gap + x.config.Gap)
	return index, hybrid
}

// pqKeysAt returns the keys of role in registry epoch index, stored at gap block gap.
func (x *XDPoS_v2) pqKeysAt(chain consensus.ChainReader, gap, index, role uint64) (map[common.Address][]byte, error) {
	h := chain.GetHeaderByNumber(gap)
	if h == nil {
		return nil, fmt.Errorf("PQ %s keys: gap block %d not found", pqRoleNames[role], gap)
	}
	return x.pqRoleKeys(chain, h, role, index)
}

// hybridCertSigners checks the signatures of a certificate in a hybrid epoch:
// byte cap first, then every distinct signature must pass hybridSigner.
// Returns one signature per signer and the signers, in input order.
func hybridCertSigners(kind string, sigs []types.Signature, legacy common.Hash, msg []byte, keys map[common.Address][]byte) ([]types.Signature, []common.Address, error) {
	return hybridCertSignersAlg(kind, sigs, legacy, msg, keys, pqAlgMLDSA65, hybridSealSize, pqCertByteCap)
}

func hybridCertSignersAlg(kind string, sigs []types.Signature, legacy common.Hash, msg []byte, keys map[common.Address][]byte, alg uint16, item, byteCap int) ([]types.Signature, []common.Address, error) {
	return pqCertSigners(kind, sigs, legacy, msg, keys, alg, item, byteCap, false)
}

// pqCertSigners is hybridCertSignersAlg with the Stage 4 rule of pqSigner
// when pure.
func pqCertSigners(kind string, sigs []types.Signature, legacy common.Hash, msg []byte, keys map[common.Address][]byte, alg uint16, item, byteCap int, pure bool) ([]types.Signature, []common.Address, error) {
	total := 0
	for _, s := range sigs {
		total += len(s)
	}
	if byteCap > 0 && total > byteCap {
		return nil, nil, fmt.Errorf("%s certificate has %d signature bytes, want at most %d", kind, total, byteCap)
	}
	var (
		unique  []types.Signature
		signers []common.Address
		seen    = make(map[string]struct{}, len(sigs))
	)
	for _, s := range sigs {
		if _, dup := seen[string(s)]; dup {
			continue
		}
		seen[string(s)] = struct{}{}
		who, err := pqSigner(kind, s, legacy, msg, keys, alg, item, pure)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(signers, who) {
			unique = append(unique, s)
			signers = append(signers, who)
		}
	}
	return unique, signers, nil
}

// verifyRoleSignature is verifyMsgSignature for one vote or timeout message
// (role) of the epoch of gap. In a hybrid epoch it uses hybridSigner.
func (x *XDPoS_v2) verifyRoleSignature(chain consensus.ChainReader, role, gap uint64, digest common.Hash, msg func() []byte, sig types.Signature, members []common.Address, prof *profileScheme) (bool, common.Address, error) {
	if prof != nil {
		if len(members) == 0 {
			return false, common.Address{}, fmt.Errorf("empty masternode list")
		}
		who, err := prof.item(sig)
		if err != nil {
			return false, who, err
		}
		return slices.Contains(members, who), who, nil
	}
	index, hybrid := x.pqGapEpoch(gap)
	if !hybrid {
		return x.verifyMsgSignature(digest, sig, members)
	}
	if len(members) == 0 {
		return false, common.Address{}, fmt.Errorf("empty masternode list")
	}
	keys, err := x.pqKeysAt(chain, gap, index, role)
	if err != nil {
		return false, common.Address{}, err
	}
	spec := x.roleSpec(gap)
	who, err := pqSigner(pqRoleNames[role], sig, digest, msg(), keys, spec.alg, spec.total, x.pqPureGap(gap))
	if err != nil {
		return false, who, err
	}
	return slices.Contains(members, who), who, nil
}

// verifyPoolSignatures is verifyAllSignatures for the pooled votes or timeouts
// (role) of the epoch of gap, digest being their legacy digest. In a hybrid
// epoch every signature is checked on its own by hybridSigner with the role
// keys of that epoch (the ECDSA half signs keccak256(M'), not digest), so one
// bad signature drops only itself. Elsewhere it is verifyAllSignatures.
func (x *XDPoS_v2) verifyPoolSignatures(chain consensus.ChainReader, role, gap uint64, digest common.Hash, msg []byte, sigs []types.Signature, members []common.Address, prof *profileScheme) (valid []types.Signature, signers []common.Address, duplicates []common.Address, err error) {
	if prof != nil {
		var errs []error
		for i, sig := range sigs {
			who, perr := prof.item(sig)
			switch {
			case perr != nil:
				errs = append(errs, fmt.Errorf("verify sig %d: %w", i, perr))
			case !slices.Contains(members, who):
				errs = append(errs, fmt.Errorf("verify sig %d: signer %v not in masternodes", i, who))
			case slices.Contains(signers, who):
				if !slices.Contains(duplicates, who) {
					duplicates = append(duplicates, who)
				}
			default:
				signers = append(signers, who)
				valid = append(valid, sig)
			}
		}
		return valid, signers, duplicates, errors.Join(errs...)
	}
	index, hybrid := x.pqGapEpoch(gap)
	if !hybrid {
		return x.verifyAllSignatures(digest, sigs, members)
	}
	keys, err := x.pqKeysAt(chain, gap, index, role)
	if err != nil {
		return nil, nil, nil, err
	}
	var errs []error
	for i, sig := range sigs {
		spec := x.roleSpec(gap)
		one, who, herr := pqCertSigners(pqRoleNames[role], []types.Signature{sig}, digest, msg, keys, spec.alg, spec.total, spec.certCap, x.pqPureGap(gap))
		if herr != nil {
			errs = append(errs, fmt.Errorf("verify sig %d: %w", i, herr))
			continue
		}
		if !slices.Contains(members, who[0]) {
			errs = append(errs, fmt.Errorf("verify sig %d: signer %v not in masternodes", i, who[0]))
			continue
		}
		if slices.Contains(signers, who[0]) {
			if !slices.Contains(duplicates, who[0]) {
				duplicates = append(duplicates, who[0])
			}
			continue
		}
		signers = append(signers, who[0])
		valid = append(valid, one[0])
	}
	return valid, signers, duplicates, errors.Join(errs...)
}

// hybridQCSigners checks the signatures of qc in a hybrid epoch.
// Before Stage 4, on header import keys are nil (VerifyPQSeal checks the
// ML-DSA halves); a QC from a peer (fromPeer) needs the Vote keys.
func (x *XDPoS_v2) hybridQCSigners(chain consensus.ChainReader, qc *types.QuorumCert, gap, index uint64, masternodes []common.Address, fromPeer bool) ([]types.Signature, error) {
	// A Stage 4 signature names its signer by its PQ half alone, so it needs
	// the keys on header import too. Headers imported ahead of the gap block
	// state get the length and uniqueness checks only; VerifyPQSeal checks
	// the full QC when the block is imported.
	pure := x.pqPureGap(qc.GapNumber)
	spec := x.roleSpec(qc.GapNumber)
	var keys map[common.Address][]byte
	if fromPeer || pure {
		var err error
		if keys, err = x.pqKeysAt(chain, gap, index, pqRoleVote); err != nil {
			if fromPeer {
				return nil, err
			}
			return pqPureShape(qc.Signatures, spec.total, spec.certCap)
		}
	}
	digest := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	sigs, signers, err := pqCertSigners("vote", qc.Signatures, digest, x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber), keys, spec.alg, spec.total, spec.certCap, pure)
	if err != nil {
		return nil, err
	}
	for _, s := range signers {
		if !slices.Contains(masternodes, s) {
			return nil, fmt.Errorf("QC signer %s is not a masternode of the epoch", s)
		}
	}
	return sigs, nil
}

// verifyPQQC checks the ML-DSA halves of the QC in header with the Vote keys
// of the epoch of the QC's block, in import order.
func (x *XDPoS_v2) verifyPQQC(chain consensus.ChainReader, header *types.Header) error {
	if len(header.Extra) == 0 {
		return nil
	}
	var extra types.ExtraFields_v2
	if err := xdposutils.DecodeBytesExtraFields(header.Extra, &extra); err != nil {
		return fmt.Errorf("block %d: QC check: %v", header.Number, err)
	}
	qc := extra.QuorumCert
	if qc == nil || qc.ProposedBlockInfo == nil || qc.ProposedBlockInfo.Number == nil || qc.ProposedBlockInfo.Number.Cmp(x.chainConfig.PQConsensusBlock) < 0 {
		return nil
	}
	info, err := x.getEpochSwitchInfo(chain, nil, qc.ProposedBlockInfo.Hash)
	if err != nil {
		return fmt.Errorf("block %d: QC check: epoch switch: %v", header.Number, err)
	}
	gap, index, hybrid := x.pqCertEpoch(info)
	if !hybrid {
		return nil
	}
	if _, err := x.hybridQCSigners(chain, qc, gap, index, info.Masternodes, true); err != nil {
		return fmt.Errorf("block %d: QC for block %d: %v", header.Number, qc.ProposedBlockInfo.Number, err)
	}
	return nil
}
