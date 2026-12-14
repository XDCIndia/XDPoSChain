// Copyright (c) 2026 XDC Network
// XDC QNet 5051 vote and timeout pools: the signatures of a pool are hybrid
// in a hybrid epoch and must be checked as such before a QC or TC is built.

package engine_v2

import (
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// livePool returns the 4 live hybrid votes of block 2,701's QC (gap 2,250,
// registry epoch 3) as a vote pool, with a chain that holds the Vote keys.
func livePool(t *testing.T) (x *XDPoS_v2, chain *pqChain, qc *types.QuorumCert, mns []common.Address, pool map[common.Hash]utils.PoolObj) {
	t.Helper()
	f := load5051Fixture(t)
	x = new5051Engine(t)
	chain = newPQChain(f.headers[2701], f.headers[2700])
	chain.byNum[2250] = storeRoleKeys(t, x, f, 2250, 3)
	qc = qcOf(t, f.headers[2701])
	mns = masternodes5051(f)
	pool = map[common.Hash]utils.PoolObj{}
	for _, sig := range qc.Signatures {
		v := &types.Vote{ProposedBlockInfo: qc.ProposedBlockInfo, Signature: sig, GapNumber: qc.GapNumber}
		pool[v.Hash()] = v
	}
	return
}

// TestHybridVotePoolSignatures5051 is the live failure of a node at the tip of
// 5051: the pooled votes are 3,374 B hybrid signatures whose ECDSA half signs
// keccak256(M'), so recovering them over the legacy vote digest (as
// verifyAllSignatures does) yields 4 stray addresses and no valid vote.
func TestHybridVotePoolSignatures5051(t *testing.T) {
	x, chain, qc, mns, _ := livePool(t)
	sigs := qc.Signatures
	digest := voteDigest(qc)
	msg := x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber)

	// The classical check, as before the fix.
	legacy, _, _, err := x.verifyAllSignatures(digest, sigs, mns)
	if len(legacy) != 0 || err == nil {
		t.Fatalf("legacy digest accepted %d hybrid votes (err %v), want 0", len(legacy), err)
	}

	valid, signers, dups, err := x.verifyPoolSignatures(chain, pqRoleVote, qc.GapNumber, digest, msg, sigs, mns, nil)
	n := len(sigs)
	if n < 3 {
		t.Fatalf("live QC of block 2701 has %d signatures, want at least 3 of 4", n)
	}
	if err != nil || len(valid) != n || len(signers) != n || len(dups) != 0 {
		t.Fatalf("live votes: %d valid %d signers %d dups, err %v; want %d %d 0 nil", len(valid), len(signers), len(dups), err, n, n)
	}
	for _, s := range signers {
		if !slices.Contains(mns, s) {
			t.Fatalf("signer %s is not a masternode", s)
		}
	}

	// A bad signature costs only itself: ECDSA half, ML-DSA half, 65 B ECDSA half alone.
	for _, bad := range []types.Signature{flip(sigs[0], 5), flip(sigs[0], 2000), sigs[0][:65]} {
		valid, _, _, err = x.verifyPoolSignatures(chain, pqRoleVote, qc.GapNumber, digest, msg, append([]types.Signature{bad}, sigs[1:]...), mns, nil)
		if err == nil || len(valid) != n-1 {
			t.Fatalf("one bad vote: %d valid, err %v; want %d and an error", len(valid), err, n-1)
		}
	}
	// A duplicate signer counts once and is reported.
	valid, _, _, _ = x.verifyPoolSignatures(chain, pqRoleVote, qc.GapNumber, digest, msg, append([]types.Signature{sigs[0]}, sigs...), mns, nil)
	if len(valid) != n {
		t.Fatalf("duplicate vote: %d valid, want %d", len(valid), n)
	}
	// A signer outside the epoch's masternodes is dropped.
	_, who, _, _ := x.verifyPoolSignatures(chain, pqRoleVote, qc.GapNumber, digest, msg, sigs[:1], mns, nil)
	others := slices.DeleteFunc(slices.Clone(mns), func(a common.Address) bool { return a == who[0] })
	if valid, _, _, err = x.verifyPoolSignatures(chain, pqRoleVote, qc.GapNumber, digest, msg, sigs, others, nil); err == nil || len(valid) != n-1 {
		t.Fatalf("non-member: %d valid, err %v; want %d and an error", len(valid), err, n-1)
	}
	// A timeout signature is not a vote.
	if valid, _, _, _ = x.verifyPoolSignatures(chain, pqRoleTimeout, qc.GapNumber, digest, msg, sigs, mns, nil); len(valid) != 0 {
		t.Fatalf("votes accepted as timeouts: %d", len(valid))
	}
	// Keys of the gap missing: fails closed.
	if valid, _, _, err = x.verifyPoolSignatures(newPQChain(), pqRoleVote, qc.GapNumber, digest, msg, sigs, mns, nil); err == nil || len(valid) != 0 {
		t.Fatalf("no keys: %d valid, err %v", len(valid), err)
	}
}

// TestHybridVotePoolThreshold5051 runs onVotePoolThresholdReached on the 4 live
// hybrid votes: it must build a QC from all of them (NumberOfValidVotes == all 3 live ones), not
// stop at 0 as on the node that logged "signer is not part of masternode list".
func TestHybridVotePoolThreshold5051(t *testing.T) {
	x, chain, qc, mns, pool := livePool(t)
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(0)}}
	var cur *types.Vote
	for _, o := range pool {
		cur = o.(*types.Vote)
		break
	}
	for _, o := range pool { // VerifyVoteMessage has set the signer of a vote from a peer
		v := o.(*types.Vote)
		ok, who, err := x.verifyRoleSignature(chain, pqRoleVote, v.GapNumber, voteDigest(qc),
			func() []byte { return x.voteMessage(v.ProposedBlockInfo, v.GapNumber) }, v.Signature, mns, nil)
		if err != nil || !ok {
			t.Fatalf("vote: %v %v", ok, err)
		}
		v.SetSigner(who)
	}
	// processQC may stop later on this fixture (no state, no round machinery); it
	// records the QC it was given first.
	perr := x.onVotePoolThresholdReached(chain, pool, cur, chain.byNum[2700])
	got := x.highestQuorumCert
	if got.ProposedBlockInfo.Hash != qc.ProposedBlockInfo.Hash || len(got.Signatures) != len(qc.Signatures) {
		t.Fatalf("QC from pool: %d signatures for %s (err %v), want %d for %s", len(got.Signatures), got.ProposedBlockInfo.Hash, perr, len(qc.Signatures), qc.ProposedBlockInfo.Hash)
	}
	// The QC it built is a valid hybrid QC.
	if err := x.verifyQC(chain, got, nil, true); err != nil {
		t.Fatalf("verifyQC of the built QC: %v", err)
	}
}

// TestHybridVotePoolVerifyVotes5051: a pooled vote that no one has checked yet
// (no signer set) is checked as a hybrid vote, not by ECDSA recovery.
func TestHybridVotePoolVerifyVotes5051(t *testing.T) {
	x, chain, _, mns, pool := livePool(t)
	x.verifyVotes(chain, pool, chain.byNum[2701])
	for _, o := range pool {
		if s := o.GetSigner(); !slices.Contains(mns, s) {
			t.Fatalf("signer %s after verifyVotes, want a masternode", s)
		}
	}
	// A forged ML-DSA half is not accepted.
	forged := map[common.Hash]utils.PoolObj{}
	for _, o := range pool {
		v := o.(*types.Vote)
		f := &types.Vote{ProposedBlockInfo: v.ProposedBlockInfo, Signature: flip(v.Signature, 2000), GapNumber: v.GapNumber}
		forged[f.Hash()] = f
	}
	x.verifyVotes(chain, forged, chain.byNum[2701])
	for _, o := range forged {
		if s := o.GetSigner(); s != (common.Address{}) {
			t.Fatalf("forged vote got signer %s", s)
		}
	}
}

// TestHybridTimeoutPoolSignatures5051: the same for the timeout pool and a TC,
// with signers of a gap in a hybrid epoch (10,350, registry epoch 12).
func TestHybridTimeoutPoolSignatures5051(t *testing.T) {
	x := new5051Engine(t)
	var (
		signers []pqTestSigner
		mns     []common.Address
		entries []pqSealKeyEntry
	)
	for i := 0; i < 5; i++ {
		s := newPQTestSigner(t)
		signers, mns = append(signers, s), append(mns, s.addr)
		entries = append(entries, pqSealKeyEntry{Addr: s.addr, Key: s.pub})
	}
	round, gap := types.Round(11949), uint64(10350)
	gapHeader := &types.Header{Number: new(big.Int).SetUint64(gap)}
	enc, _ := rlp.EncodeToBytes(entries)
	if err := x.db.Put(pqRoleKeysKey(pqRoleTimeout, gapHeader.Hash()), enc); err != nil {
		t.Fatal(err)
	}
	chain := newPQChain(gapHeader)
	digest := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: gap})
	msg := x.timeoutMessage(round, gap)
	var sigs []types.Signature
	for _, s := range signers {
		sigs = append(sigs, s.sign(t, msg))
	}

	legacy, _, _, err := x.verifyAllSignatures(digest, sigs, mns)
	if len(legacy) != 0 || err == nil {
		t.Fatalf("legacy digest accepted %d hybrid timeouts (err %v), want 0", len(legacy), err)
	}
	valid, got, dups, err := x.verifyPoolSignatures(chain, pqRoleTimeout, gap, digest, msg, sigs, mns, nil)
	if err != nil || len(valid) != 5 || len(got) != 5 || len(dups) != 0 {
		t.Fatalf("timeouts: %d valid %d signers %d dups, err %v; want 5 5 0 nil", len(valid), len(got), len(dups), err)
	}
	// A TC built from them is accepted by the TC check.
	if _, _, err := hybridCertSigners("timeout", valid, digest, msg, map[common.Address][]byte{
		signers[0].addr: signers[0].pub, signers[1].addr: signers[1].pub, signers[2].addr: signers[2].pub,
		signers[3].addr: signers[3].pub, signers[4].addr: signers[4].pub,
	}); err != nil {
		t.Fatalf("TC signatures: %v", err)
	}
	// One bad signature, a vote signature and a non-member cost only themselves.
	voteSig := signers[1].sign(t, x.voteMessage(&types.BlockInfo{Round: round, Number: big.NewInt(1)}, gap))
	bad := []types.Signature{flip(sigs[0], 3000), voteSig, sigs[2], sigs[3], sigs[4]}
	if valid, _, _, err = x.verifyPoolSignatures(chain, pqRoleTimeout, gap, digest, msg, bad, mns, nil); err == nil || len(valid) != 3 {
		t.Fatalf("bad timeouts: %d valid, err %v; want 3 and an error", len(valid), err)
	}
	if valid, _, _, err = x.verifyPoolSignatures(chain, pqRoleTimeout, gap, digest, msg, sigs, mns[1:], nil); err == nil || len(valid) != 4 {
		t.Fatalf("non-member: %d valid, err %v; want 4 and an error", len(valid), err)
	}
	// A classical gap goes through verifyAllSignatures unchanged.
	cdigest := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: 1350})
	csig, _ := signers[0].classicalSign(cdigest)
	if valid, _, _, err = x.verifyPoolSignatures(nil, pqRoleTimeout, 1350, cdigest, nil, []types.Signature{csig}, mns, nil); err != nil || len(valid) != 1 {
		t.Fatalf("classical gap: %d valid, err %v", len(valid), err)
	}
}

// classicalSign signs digest as a 65 B pre-PQ vote or timeout.
func (s pqTestSigner) classicalSign(digest common.Hash) (types.Signature, error) {
	return crypto.Sign(digest.Bytes(), s.ec)
}

// TestVerifyMsgSignatureRefusesHybridLength: the classical check does not read a
// 3,374 B hybrid signature as its first 65 bytes, so a long vote or timeout in a
// classical epoch cannot enter a pool and a certificate peers will refuse.
func TestVerifyMsgSignatureRefusesHybridLength(t *testing.T) {
	x := new5051Engine(t)
	s := newPQTestSigner(t)
	digest := types.TimeoutSigHash(&types.TimeoutForSign{Round: 7, GapNumber: 1350})
	classical, err := s.classicalSign(digest)
	if err != nil {
		t.Fatal(err)
	}
	if ok, who, err := x.verifyMsgSignature(digest, classical, []common.Address{s.addr}); err != nil || !ok || who != s.addr {
		t.Fatalf("65 B signature: %v %s %v", ok, who, err)
	}
	long := append(append(types.Signature{}, classical...), make([]byte, 3309)...)
	if ok, _, err := x.verifyMsgSignature(digest, long, []common.Address{s.addr}); ok || !errors.Is(err, utils.ErrInvalidSignature) {
		t.Fatalf("3,374 B signature with a valid ECDSA prefix: %v %v", ok, err)
	}
}
