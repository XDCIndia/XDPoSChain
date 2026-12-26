// Copyright (c) 2026 XDC Network
// XDC QNet 5051 hybrid signing: seal, vote and timeout.
// Byte format: docs/xdc/pq-5051-format.md sections 2 and 2.2.
//
// Every produced signature is self-verified against the signer's own keys
// before the block is sealed or the message is sent. A self-verify failure
// means the keys are mismatched or the signing function is broken; it is an
// error, not a warning.
//
// Safety:
//   - One vote per round is enforced by verifyVotingRule / highestVotedRound (unchanged).
//   - Highest-voted-round never goes back (unchanged).
//   - A 65-byte classical signature in a hybrid epoch is refused at import by
//     hybridSigner when the signer has a registered key (verify side, unchanged).
//   - On the sign side, if AuthorizePQ has been called, we always produce a
//     3,374-byte hybrid signature in hybrid epochs.

package engine_v2

import (
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// PqSignerFn is called with the full hybrid message M' (not a hash) and must
// return the 3,309-byte deterministic ML-DSA-65 signature. The function must
// not log its argument or any derived value; key bytes must never appear in
// logs.
type PqSignerFn func(msg []byte) ([]byte, error)

// pqSignerState holds the PQ signing function and the validator's public key.
// Both are set atomically under signLock in XDPoS_v2.
type pqSignerState struct {
	fn func([]byte) ([]byte, error) // PqSignerFn
	pk []byte                       // 1,952-byte ML-DSA-65 public key (for self-verify)
}

// AuthorizePQ sets the PQ signing function and the validator's ML-DSA-65
// public key (1,952 bytes). Call after Authorize on every node that will
// produce blocks on chain 5051. A nil fn disables PQ signing (node will
// produce classical 65-byte signatures, which are refused from pqConsensusBlock).
func (x *XDPoS_v2) AuthorizePQ(pk []byte, fn PqSignerFn) {
	x.signLock.Lock()
	defer x.signLock.Unlock()
	if fn == nil {
		x.pqSigner = nil
		return
	}
	x.pqSigner = &pqSignerState{fn: fn, pk: pk}
}

// signHybridRole builds the 3,374-byte hybrid signature for a vote or timeout
// message: the ECDSA half signs keccak256(M') and the ML-DSA half signs M'
// itself (pure mode, empty context). Both halves are self-verified against the
// validator's registered PQ key before returning.
//
// legacyHash is the hash the classical verifier uses (VoteSigHash or
// TimeoutSigHash); it is passed to hybridSigner for the ECDSA recovery check.
// role is "vote" or "timeout" and is used in error messages only.
func (x *XDPoS_v2) signHybridRole(role string, legacyHash common.Hash, msg []byte) (types.Signature, error) {
	x.signLock.RLock()
	signer, signFn, pqs := x.signer, x.signFn, x.pqSigner
	x.signLock.RUnlock()

	if pqs == nil {
		return nil, fmt.Errorf("signHybridRole %s: PQ signer not authorized", role)
	}

	// ECDSA half: sign keccak256(M').
	digest := crypto.Keccak256Hash(msg)
	ecSig, err := signFn(accounts.Account{Address: signer}, digest[:])
	if err != nil {
		return nil, fmt.Errorf("signHybridRole %s: ECDSA: %w", role, err)
	}
	if len(ecSig) != 65 {
		return nil, fmt.Errorf("signHybridRole %s: ECDSA returned %d B, want 65", role, len(ecSig))
	}
	if !hasLowS(ecSig) {
		return nil, fmt.Errorf("signHybridRole %s: ECDSA signature has high S", role)
	}

	// ML-DSA half: sign M'.
	pqSig, err := pqs.fn(msg)
	if err != nil {
		return nil, fmt.Errorf("signHybridRole %s: ML-DSA: %w", role, err)
	}
	spec := x.hybridSpec()
	if len(pqSig) != spec.total-65 {
		return nil, fmt.Errorf("signHybridRole %s: PQ signature is %d B, want %d", role, len(pqSig), spec.total-65)
	}

	sig := append(append([]byte(nil), ecSig...), pqSig...)

	// Self-verify: both halves must be valid under our own keys before we send.
	keys := map[common.Address][]byte{signer: pqs.pk}
	if _, err := hybridSignerAlg(role, sig, legacyHash, msg, keys, spec.alg, spec.total); err != nil {
		return nil, fmt.Errorf("signHybridRole %s: self-verify failed: %w", role, err)
	}
	return sig, nil
}

// signHybridSeal builds the 3,374-byte hybrid seal for header when the node
// is in a hybrid epoch with an authorized PQ signer. Falls back to the
// classical 65-byte ECDSA seal otherwise. The returned bytes are placed in
// header.Validator by Seal().
//
// Hybrid mode requires BOTH conditions:
//   - header.Number >= pqConsensusBlock (IsPQConsensus)
//   - the current epoch's start block >= pqConsensusBlock (pqSealEpoch)
//
// The second condition mirrors VerifyPQSeal, which derives the epoch switch
// from getEpochSwitchInfo and checks pqSealEpoch. Using only the first
// condition causes a mismatch when the XDPoS v2 epoch switch happens before
// pqConsensusBlock (the switch block depends on round count, not block count).
func (x *XDPoS_v2) signHybridSeal(chain consensus.ChainReader, header *types.Header) ([]byte, error) {
	x.signLock.RLock()
	signer, signFn, pqs := x.signer, x.signFn, x.pqSigner
	x.signLock.RUnlock()

	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(header.Extra, &extra); err != nil {
		return nil, fmt.Errorf("seal: round of block %d: %w", header.Number, err)
	}
	// Fast path: classical for blocks before pqConsensusBlock.
	if !x.chainConfig.IsPQConsensus(header.Number) {
		if err := x.recordSign(safetySeal, uint64(extra.Round), header.Number.Uint64(), x.sealHash(header)); err != nil {
			return nil, err
		}
		return signFn(accounts.Account{Address: signer}, x.sealHash(header).Bytes())
	}

	// Epoch-based check: mirror VerifyPQSeal's switchNum derivation.
	switchNum := header.Number.Uint64()
	isSwitch, _, err := x.IsEpochSwitch(header)
	if err == nil && !isSwitch {
		if info, err2 := x.getEpochSwitchInfo(chain, nil, header.ParentHash); err2 == nil {
			switchNum = info.EpochSwitchBlockInfo.Number.Uint64()
		}
	}
	gap, index, hybrid := x.pqSealEpoch(switchNum)
	if hybrid {
		// The loaded key must be the registered Seal key. Without a PQ signer, a
		// signer with a registered key gets an error, not a 65 B seal that peers refuse.
		if hybrid, err = x.pqSignMode(chain, pqRoleSeal, gap, index, x.pqPureSeal(header.Number)); err != nil {
			return nil, err
		}
	}
	// The record is written after the key check (a refused seal burns no round) and
	// before any signature is made.
	if err := x.recordSign(safetySeal, uint64(extra.Round), header.Number.Uint64(), x.sealHash(header)); err != nil {
		return nil, err
	}
	if !hybrid {
		// Classical epoch: even though block >= pqConsensusBlock, the epoch
		// whose switch block is switchNum has start < pqConsensusBlock.
		return signFn(accounts.Account{Address: signer}, x.sealHash(header).Bytes())
	}

	// Hybrid path.
	if pqs == nil {
		return nil, fmt.Errorf("hybrid seal: no PQ signer loaded")
	}
	msg := x.sealMessage(header)
	digest := crypto.Keccak256Hash(msg)

	ecSig, err := signFn(accounts.Account{Address: signer}, digest[:])
	if err != nil {
		return nil, fmt.Errorf("hybrid seal: ECDSA: %w", err)
	}
	if len(ecSig) != 65 {
		return nil, fmt.Errorf("hybrid seal: ECDSA returned %d B, want 65", len(ecSig))
	}
	if !hasLowS(ecSig) {
		return nil, fmt.Errorf("hybrid seal: ECDSA signature has high S")
	}

	pqSig, err := pqs.fn(msg)
	if err != nil {
		return nil, fmt.Errorf("hybrid seal: ML-DSA: %w", err)
	}
	spec := x.hybridSpec()
	if len(pqSig) != spec.total-65 {
		return nil, fmt.Errorf("hybrid seal: PQ signature is %d B, want %d", len(pqSig), spec.total-65)
	}

	sig := append(append([]byte(nil), ecSig...), pqSig...)

	// Self-verify before sealing.
	keys := map[common.Address][]byte{signer: pqs.pk}
	if _, err := hybridSignerAlg("seal", sig, x.sealHash(header), msg, keys, spec.alg, spec.total); err != nil {
		return nil, fmt.Errorf("hybrid seal: self-verify: %w", err)
	}
	return sig, nil
}

// signVoteHybrid signs a vote, using hybrid signing in hybrid epochs and the
// classical path otherwise. Called by sendVote.
func (x *XDPoS_v2) signVoteHybrid(chain consensus.ChainReader, blockInfo *types.BlockInfo, gapNumber uint64) (types.Signature, error) {
	if x.pqBackupGap(gapNumber) {
		return nil, errPQBackupSigning
	}
	index, hybrid := x.pqGapEpoch(gapNumber)
	if hybrid {
		var err error
		if hybrid, err = x.pqSignMode(chain, pqRoleVote, gapNumber, index, x.pqPureGap(gapNumber)); err != nil {
			return nil, err
		}
	}
	legacyVote := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: gapNumber})
	if err := x.recordSign(safetyVote, uint64(blockInfo.Round), blockInfo.Number.Uint64(), legacyVote); err != nil {
		return nil, err
	}
	if !hybrid {
		return x.signSignature(legacyVote)
	}
	msg := x.voteMessage(blockInfo, gapNumber)
	return x.signHybridRole("vote", legacyVote, msg)
}

// signTimeoutHybrid signs a timeout, using hybrid signing in hybrid epochs and
// the classical path otherwise. Called by sendTimeout.
func (x *XDPoS_v2) signTimeoutHybrid(chain consensus.ChainReader, round types.Round, gapNumber uint64) (types.Signature, error) {
	if x.pqBackupGap(gapNumber) {
		return nil, errPQBackupSigning
	}
	index, hybrid := x.pqGapEpoch(gapNumber)
	if hybrid {
		var err error
		if hybrid, err = x.pqSignMode(chain, pqRoleTimeout, gapNumber, index, x.pqPureGap(gapNumber)); err != nil {
			return nil, err
		}
	}
	legacyTimeout := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: gapNumber})
	if err := x.recordSign(safetyTimeout, uint64(round), 0, legacyTimeout); err != nil {
		return nil, err
	}
	if !hybrid {
		return x.signSignature(legacyTimeout)
	}
	msg := x.timeoutMessage(round, gapNumber)
	return x.signHybridRole("timeout", legacyTimeout, msg)
}

// LogPQSignerLoaded emits a "PQ signer ready" log line without key bytes.
// Called from eth/backend.go after AuthorizePQ succeeds.
func LogPQSignerLoaded(signer common.Address, pk []byte) {
	pkHash := crypto.Keccak256(pk)
	log.Info("[PQ signer] ML-DSA-65 key loaded",
		"signer", signer,
		"pkHash", fmt.Sprintf("%x...", pkHash[:4]))
}

// SetSafetyRecord makes r the anti-double-signing record of every vote, timeout and seal
// this node signs, and raises the voted round to the floor it holds, so a restarted node
// never votes again in a round it voted in.
func (x *XDPoS_v2) SetSafetyRecord(r *SafetyRecord) {
	x.signLock.Lock()
	x.safety = r
	x.signLock.Unlock()
	if r == nil {
		return
	}
	vote, _ := r.Floor()
	x.lock.Lock()
	if types.Round(vote) > x.highestVotedRound {
		x.highestVotedRound = types.Round(vote)
	}
	x.lock.Unlock()
}

// recordSign writes the safety record for a signature of kind at round before it is made;
// nil without a record.
func (x *XDPoS_v2) recordSign(kind safetyKind, round, number uint64, d common.Hash) error {
	x.signLock.RLock()
	r := x.safety
	x.signLock.RUnlock()
	if r == nil {
		return nil
	}
	return r.Sign(kind, round, number, d)
}

// PQAttestSigner returns what an epoch attestation needs: the validator
// address, its ML-DSA-65 public key and the signing function. ok is false on
// a node that is not a validator or has no PQ key loaded.
func (x *XDPoS_v2) PQAttestSigner() (signer common.Address, pk []byte, sign PqSignerFn, ok bool) {
	x.signLock.RLock()
	defer x.signLock.RUnlock()
	if x.pqSigner == nil || x.pqSigner.fn == nil || x.signer == (common.Address{}) {
		return common.Address{}, nil, nil, false
	}
	return x.signer, x.pqSigner.pk, x.pqSigner.fn, true
}
