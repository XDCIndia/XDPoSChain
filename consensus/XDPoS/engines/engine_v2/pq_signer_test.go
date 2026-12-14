// Copyright (c) 2026 XDC Network
// Tests for hybrid signing (pq_signer.go, step 3 of #2290).
package engine_v2

import (
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/clique"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// makeHybridSigners returns an ECDSA sign function and a PQ sign function +
// public key for a fresh key pair.
func makeHybridSigners(t *testing.T) (ecAddr common.Address, ecSign clique.SignerFn, pqPK []byte, pqSign PqSignerFn) {
	t.Helper()
	ecKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ecAddr = crypto.PubkeyToAddress(ecKey.PublicKey)
	ecSign = func(_ accounts.Account, hash []byte) ([]byte, error) {
		return crypto.Sign(hash, ecKey)
	}
	var seed [pqsig.MLDSA65SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	pqPK = pqsig.MLDSA65KeyFromSeed(seed)
	pqSign = func(msg []byte) ([]byte, error) {
		sig, ok := pqsig.MLDSA65Sign(seed, msg)
		if !ok {
			return nil, errors.New("MLDSA65Sign failed")
		}
		return sig, nil
	}
	return
}

// TestSignHybridRoleVote checks that signHybridRole("vote") produces a
// 3,374-byte hybrid signature that hybridSigner accepts.
func TestSignHybridRoleVote(t *testing.T) {
	ecAddr, ecSign, pqPK, pqSign := makeHybridSigners(t)

	x := &XDPoS_v2{}
	x.signer = ecAddr
	x.signFn = ecSign
	x.pqSigner = &pqSignerState{fn: pqSign, pk: pqPK}

	blockInfo := &types.BlockInfo{
		Hash:   common.HexToHash("0xaabbcc"),
		Round:  1800,
		Number: big.NewInt(2700),
	}
	gapNumber := uint64(2250)

	msg := hybridMessage("xone/vote-v2", 2, 5051, common.Hash{}, func() []byte {
		p, _ := encodeVotePayload(blockInfo, gapNumber)
		return p
	}())
	legacyHash := types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         gapNumber,
	})

	sig, err := x.signHybridRole("vote", legacyHash, msg)
	if err != nil {
		t.Fatalf("signHybridRole: %v", err)
	}
	if len(sig) != hybridSealSize {
		t.Fatalf("signature length %d, want %d", len(sig), hybridSealSize)
	}

	// Verify with hybridSigner using our own key.
	keys := map[common.Address][]byte{ecAddr: pqPK}
	who, err := hybridSigner("vote", sig, legacyHash, msg, keys)
	if err != nil {
		t.Fatalf("hybridSigner verify: %v", err)
	}
	if who != ecAddr {
		t.Errorf("recovered signer %s, want %s", who, ecAddr)
	}
}

// TestSignHybridRoleTimeout mirrors the vote test for the timeout role.
func TestSignHybridRoleTimeout(t *testing.T) {
	ecAddr, ecSign, pqPK, pqSign := makeHybridSigners(t)

	x := &XDPoS_v2{}
	x.signer = ecAddr
	x.signFn = ecSign
	x.pqSigner = &pqSignerState{fn: pqSign, pk: pqPK}

	round := types.Round(1800)
	gapNumber := uint64(2250)

	msg := hybridMessage("xone/timeout-v2", 2, 5051, common.Hash{}, func() []byte {
		p, _ := encodeTimeoutPayload(round, gapNumber)
		return p
	}())
	legacyHash := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     round,
		GapNumber: gapNumber,
	})

	sig, err := x.signHybridRole("timeout", legacyHash, msg)
	if err != nil {
		t.Fatalf("signHybridRole: %v", err)
	}
	if len(sig) != hybridSealSize {
		t.Fatalf("signature length %d, want %d", len(sig), hybridSealSize)
	}

	keys := map[common.Address][]byte{ecAddr: pqPK}
	who, err := hybridSigner("timeout", sig, legacyHash, msg, keys)
	if err != nil {
		t.Fatalf("hybridSigner verify: %v", err)
	}
	if who != ecAddr {
		t.Errorf("recovered signer %s, want %s", who, ecAddr)
	}
}

// TestSignHybridRoleSelfVerifyFails checks that a wrong PQ public key causes
// self-verify to fail (the signer rejects its own output when misconfigured).
func TestSignHybridRoleSelfVerifyFails(t *testing.T) {
	ecAddr, ecSign, _, pqSign := makeHybridSigners(t)
	_, wrongPK, _ := pqsig.MLDSA65GenerateKey(rand.Reader)

	x := &XDPoS_v2{}
	x.signer = ecAddr
	x.signFn = ecSign
	// Store the WRONG public key alongside the sign function.
	x.pqSigner = &pqSignerState{fn: pqSign, pk: wrongPK}

	msg := hybridMessage("xone/vote-v2", 2, 5051, common.Hash{}, []byte{})
	legacyHash := common.Hash{}
	_, err := x.signHybridRole("vote", legacyHash, msg)
	if err == nil {
		t.Error("expected self-verify to fail with a wrong public key, got nil")
	}
}

// TestPQSealEpochMidActivation verifies that when the PQ activation block falls
// mid-epoch (between two epoch switches), the epoch predicate used by
// signHybridSeal agrees with the one used by VerifyPQSeal.
//
// Chain 5052: epoch=900, gap=450, pqConsensusBlock=2700.
// The v2 epoch-3 switch happened at block 2514 (start = 2514-714 = 1800 < 2700).
// Blocks 2700–2766 are AFTER the activation block but still in epoch 3.
// The old signer used IsPQConsensus(block.Number) → hybrid for block ≥ 2700.
// The verifier calls pqSealEpoch(epochSwitchNum=2514) → start=1800 < 2700 → classical.
// Result: "seal is 3374 B, want 65" on every GP5 block in [2700, epoch-4-switch).
// After the fix, signHybridSeal calls pqSealEpoch(epochSwitchNum) the same way.
func TestPQSealEpochMidActivation(t *testing.T) {
	x := &XDPoS_v2{
		config:      &params.XDPoSConfig{Epoch: 900, Gap: 450},
		chainConfig: &params.ChainConfig{PQConsensusBlock: big.NewInt(2700)},
	}

	// Epoch 3: switch=2514, start = 2514-2514%900 = 1800. 1800 < 2700 → classical.
	if _, _, h := x.pqSealEpoch(2514); h {
		t.Error("epoch 3 (switch=2514, start=1800): want classical, got hybrid")
	}
	// Epoch 4: switch=3414, start = 3414-3414%900 = 2700. 2700 >= 2700 → hybrid.
	if _, _, h := x.pqSealEpoch(3414); !h {
		t.Error("epoch 4 (switch=3414, start=2700): want hybrid, got classical")
	}
	// Epoch switch exactly at activation block → hybrid (inclusive boundary).
	if _, _, h := x.pqSealEpoch(2700); !h {
		t.Error("switch=2700 (start=2700): want hybrid (activation inclusive), got classical")
	}
	// Epoch 2: switch=1800, start=1800. 1800 < 2700 → classical.
	if _, _, h := x.pqSealEpoch(1800); h {
		t.Error("epoch 2 (switch=1800, start=1800): want classical, got hybrid")
	}
}

// TestHybridQCFrom3Votes verifies that hybridCertSigners builds a valid
// quorum certificate from three distinct hybrid (3374-byte) vote signatures.
// This exercises the fix for the bug where onVotePoolThresholdReached called
// lowSSignatures+recoverUniqueSigners on hybrid signatures (which filtered
// them all out as "invalid length"), producing accepted=0 and no QC.
func TestHybridQCFrom3Votes(t *testing.T) {
	blockInfo := &types.BlockInfo{
		Hash:   common.HexToHash("0xdeadbeef"),
		Round:  types.Round(2800),
		Number: big.NewInt(3394),
	}
	gapNumber := uint64(2250)
	legacyHash := types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: blockInfo,
		GapNumber:         gapNumber,
	})
	msg := hybridMessage("xone/vote-v2", 2, 5052, common.Hash{}, func() []byte {
		p, _ := encodeVotePayload(blockInfo, gapNumber)
		return p
	}())

	// Build 3 signers and their hybrid vote signatures.
	keys := make(map[common.Address][]byte, 3)
	var sigs []types.Signature
	for i := 0; i < 3; i++ {
		addr, ecSign, pqPK, pqSign := makeHybridSigners(t)
		keys[addr] = pqPK
		eng := &XDPoS_v2{}
		eng.signer = addr
		eng.signFn = ecSign
		eng.pqSigner = &pqSignerState{fn: pqSign, pk: pqPK}
		sig, err := eng.signHybridRole("vote", legacyHash, msg)
		if err != nil {
			t.Fatalf("signer %d: signHybridRole: %v", i, err)
		}
		sigs = append(sigs, sig)
	}

	// hybridCertSigners must accept all 3 and return 3 unique entries.
	accepted, signers, err := hybridCertSigners("vote", sigs, legacyHash, msg, keys)
	if err != nil {
		t.Fatalf("hybridCertSigners: %v", err)
	}
	if len(accepted) != 3 {
		t.Errorf("accepted %d sigs, want 3", len(accepted))
	}
	if len(signers) != 3 {
		t.Errorf("recovered %d signers, want 3", len(signers))
	}
}

// signHybridSeal integration: sealHash and sealMessage both require a
// DB-backed XDPoS_v2.config, so they cannot be exercised in a simple unit
// test without a full chain setup. The ECDSA+ML-DSA signing code path in
// signHybridSeal is structurally identical to the one tested by
// TestSignHybridRoleVote and TestSignHybridRoleTimeout above. The seal-
// specific path is covered by TestVerifySeal* in pq_seal_5051_test.go via
// the fixture-backed chain.

// encodeVotePayload is a helper used in tests.
func encodeVotePayload(info *types.BlockInfo, gap uint64) ([]byte, error) {
	return rlp.EncodeToBytes(&types.VoteForSign{ProposedBlockInfo: info, GapNumber: gap})
}

// encodeTimeoutPayload is a helper used in tests.
func encodeTimeoutPayload(round types.Round, gap uint64) ([]byte, error) {
	return rlp.EncodeToBytes(&types.TimeoutForSign{Round: round, GapNumber: gap})
}
