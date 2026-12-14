// Copyright (c) 2026 XDC Network
// XDC QNet 5051 hybrid QC, vote and timeout certificate (#2271).

package engine_v2

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// hybridQCBlocks are live blocks whose QC is hybrid, with the epoch switch of
// the QC's block (spec section 7). 3,601 and 13,491 carry the QC of an epoch
// switch block; 13,490 is a switch off number % 900.
var hybridQCBlocks = map[uint64]uint64{2701: 2700, 2702: 2700, 3000: 2700, 3601: 3600, 13491: 13490, 15000: 14374, 15275: 15274}

func qcOf(t *testing.T, h *types.Header) *types.QuorumCert {
	t.Helper()
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(h.Extra, &extra); err != nil {
		t.Fatalf("block %d extra: %v", h.Number, err)
	}
	return extra.QuorumCert
}

func roleKeys(f fixture5051, role, index uint64) map[common.Address][]byte {
	keys := map[common.Address][]byte{}
	for _, mn := range masternodes5051(f) {
		if st, _, key := pqActiveKey(f.sload, mn, role, index); st == pqKeyActive {
			keys[mn] = key
		}
	}
	return keys
}

func voteDigest(qc *types.QuorumCert) common.Hash {
	return types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
}

func flip(sig types.Signature, byteIdx int) types.Signature {
	out := append(types.Signature{}, sig...)
	out[byteIdx] ^= 1
	return out
}

// TestHybridQC5051 checks the live hybrid QCs of blocks 2,701, 2,702, 3,000,
// 3,601, 13,491, 15,000 and 15,275 with the Vote keys of the QC block's
// epoch, the classical QC of 2,700, and the rejections.
func TestHybridQC5051(t *testing.T) {
	f := load5051Fixture(t)
	x := new5051Engine(t)
	mns := masternodes5051(f)

	// Block 2,700 carries the QC of 2,699, a classical epoch (switch 1,800): 3 x 65 B.
	qc := qcOf(t, f.headers[2700])
	if _, _, hybrid := x.pqSealEpoch(1800); hybrid {
		t.Fatal("epoch of switch 1800 is hybrid")
	}
	if len(qc.Signatures) != 3 || len(qc.Signatures[0]) != 65 {
		t.Fatalf("2700 QC: %d signatures", len(qc.Signatures))
	}
	if sigs, _, err := RecoverUniqueSigners(voteDigest(qc), qc.Signatures); err != nil || len(sigs) != 3 {
		t.Fatalf("2700 classical QC: %d signers, %v", len(sigs), err)
	}

	// Spec section 2.4: the vote payload of the QC in 2,701.
	qc = qcOf(t, f.headers[2701])
	payload, _ := rlp.EncodeToBytes(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	if common.Bytes2Hex(payload) != "ebe7a0bd77f13adaa43e67ac9048c6230418ab248f01749668d25aed4880ef46ad9de6820708820a8c8208ca" {
		t.Fatalf("2701 vote payload: %x", payload)
	}

	for n, sw := range hybridQCBlocks {
		h := f.headers[n]
		qc := qcOf(t, h)
		if qc.ProposedBlockInfo.Hash != h.ParentHash || qc.ProposedBlockInfo.Number.Uint64() != n-1 {
			t.Fatalf("%d: QC is for %d %x, want the parent", n, qc.ProposedBlockInfo.Number, qc.ProposedBlockInfo.Hash)
		}
		gap, index, hybrid := x.pqSealEpoch(sw)
		if !hybrid || qc.GapNumber != gap {
			t.Fatalf("%d: switch %d gap %d hybrid %v, QC gap %d", n, sw, gap, hybrid, qc.GapNumber)
		}
		if len(qc.Signatures) != 3 {
			t.Fatalf("%d: %d signatures, want 3", n, len(qc.Signatures))
		}
		keys := roleKeys(f, pqRoleVote, index)
		msg := x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber)
		sigs, signers, err := hybridCertSigners("vote", qc.Signatures, voteDigest(qc), msg, keys)
		if err != nil || len(sigs) != 3 {
			t.Fatalf("%d: %d signers, %v", n, len(sigs), err)
		}
		for _, s := range signers {
			if !slices.Contains(mns, s) {
				t.Fatalf("%d: signer %s not a masternode", n, s)
			}
		}
		// A bit flip in either half of any signature fails.
		for i := range qc.Signatures {
			for _, b := range []int{5, 40, 64, 65, 2000, 3373} {
				bad := append([]types.Signature{}, qc.Signatures...)
				bad[i] = flip(bad[i], b)
				if _, _, err := hybridCertSigners("vote", bad, voteDigest(qc), msg, keys); err == nil {
					t.Fatalf("%d: signature %d byte %d flipped, accepted", n, i, b)
				}
			}
		}
		// Another validator's key, the Seal or Timeout key, and the keys of epoch 2 fail.
		wrong := map[common.Address][]byte{}
		for a := range keys {
			for b, k := range keys {
				if b != a {
					wrong[a] = k
				}
			}
		}
		for name, k := range map[string]map[common.Address][]byte{"other validator": wrong, "seal": roleKeys(f, pqRoleSeal, index), "timeout": roleKeys(f, pqRoleTimeout, index), "epoch 2": roleKeys(f, pqRoleVote, 2)} {
			if _, _, err := hybridCertSigners("vote", qc.Signatures, voteDigest(qc), msg, k); err == nil {
				t.Fatalf("%d: %s keys accepted", n, name)
			}
		}
		// The signature does not verify as a timeout (domain separation).
		if _, _, err := hybridCertSigners("timeout", qc.Signatures, voteDigest(qc), x.timeoutMessage(qc.ProposedBlockInfo.Round, qc.GapNumber), keys); err == nil {
			t.Fatalf("%d: vote signatures accepted as a timeout", n)
		}
	}

	qc = qcOf(t, f.headers[2701])
	keys := roleKeys(f, pqRoleVote, 3)
	msg := x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber)
	s := qc.Signatures
	// A duplicate signer counts once: by bytes, and the high-S twin is refused.
	if sigs, _, err := hybridCertSigners("vote", []types.Signature{s[0], s[0], s[1]}, voteDigest(qc), msg, keys); err != nil || len(sigs) != 2 {
		t.Fatalf("duplicate: %d signers, %v", len(sigs), err)
	}
	twin := append(types.Signature{}, s[0]...)
	new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(twin[32:64])).FillBytes(twin[32:64])
	twin[64] ^= 1
	if _, _, err := hybridCertSigners("vote", []types.Signature{s[0], twin, s[1]}, voteDigest(qc), msg, keys); err == nil || !strings.Contains(err.Error(), "high S") {
		t.Fatalf("high-S twin: %v", err)
	}
	// A wrong length fails.
	for _, bad := range []types.Signature{s[0][:3373], append(append(types.Signature{}, s[0]...), 0)} {
		if _, _, err := hybridCertSigners("vote", []types.Signature{bad, s[1], s[2]}, voteDigest(qc), msg, keys); err == nil {
			t.Fatalf("%d B signature accepted", len(bad))
		}
	}
	// The live classical votes of block 2,700's QC are by masternodes that have
	// a Vote key in epoch 3: in a hybrid epoch they are refused.
	qc2700 := qcOf(t, f.headers[2700])
	if _, _, err := hybridCertSigners("vote", qc2700.Signatures, voteDigest(qc2700), x.voteMessage(qc2700.ProposedBlockInfo, qc2700.GapNumber), keys); err == nil || !strings.Contains(err.Error(), "classical 65 B vote") {
		t.Fatalf("classical votes of registered signers: %v", err)
	}
	// The ECDSA half alone, as 65 B, recovers someone else: not a masternode.
	if _, err := x.hybridQCSigners(nil, &types.QuorumCert{ProposedBlockInfo: qc.ProposedBlockInfo, Signatures: []types.Signature{s[0][:65], s[1], s[2]}, GapNumber: qc.GapNumber}, 2250, 3, mns, false); err == nil || !strings.Contains(err.Error(), "not a masternode") {
		t.Fatalf("65 B ECDSA half alone: %v", err)
	}
	// More than 108 hybrid signatures of bytes is refused before any verify.
	many := make([]types.Signature, 109)
	for i := range many {
		many[i] = s[0]
	}
	if _, _, err := hybridCertSigners("vote", many, voteDigest(qc), msg, nil); err == nil || !strings.Contains(err.Error(), "signature bytes") {
		t.Fatalf("byte cap: %v", err)
	}
}

// pqChain serves fixture headers by hash and number.
type pqChain struct {
	consensus.ChainReader
	byHash map[common.Hash]*types.Header
	byNum  map[uint64]*types.Header
}

func newPQChain(hs ...*types.Header) *pqChain {
	c := &pqChain{byHash: map[common.Hash]*types.Header{}, byNum: map[uint64]*types.Header{}}
	for _, h := range hs {
		c.byHash[h.Hash()] = h
		c.byNum[h.Number.Uint64()] = h
	}
	return c
}

func (c *pqChain) GetHeaderByHash(h common.Hash) *types.Header { return c.byHash[h] }
func (c *pqChain) GetHeaderByNumber(n uint64) *types.Header    { return c.byNum[n] }
func (c *pqChain) GetHeader(h common.Hash, n uint64) *types.Header {
	if hd := c.byHash[h]; hd != nil && hd.Number.Uint64() == n {
		return hd
	}
	return nil
}
func (c *pqChain) Config() *params.ChainConfig { return nil }

// storeRoleKeys stores the role keys of registry epoch index at gap as
// StorePQSealKeys does, and returns the gap header it made.
func storeRoleKeys(t *testing.T, x *XDPoS_v2, f fixture5051, gap, index uint64) *types.Header {
	t.Helper()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	for k, v := range f.registry {
		statedb.SetState(pqRoleRegistry, k, v)
	}
	h := &types.Header{Number: new(big.Int).SetUint64(gap)}
	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		enc, _ := rlp.EncodeToBytes(readPQRoleKeys(statedb, masternodes5051(f), role, index, pqAlgMLDSA65))
		if err := x.db.Put(pqRoleKeysKey(role, h.Hash()), enc); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// TestHybridQCVerifyQC5051 runs verifyQC on live headers: as a header check
// (parent given, ML-DSA halves left to VerifyPQSeal) and as a QC from a peer
// (no parent, Vote keys needed), across epoch switches 2,700, 3,600, 13,490
// and 15,274. 2 of 4 signers fails. The classical QC of 1,801 still passes.
func TestHybridQCVerifyQC5051(t *testing.T) {
	f := load5051Fixture(t)
	for _, c := range []struct{ n, gap, index uint64 }{{1801, 0, 0}, {2701, 2250, 3}, {2702, 2250, 3}, {3601, 3150, 4}, {13491, 12150, 14}, {15275, 13950, 16}} {
		x := new5051Engine(t)
		h := f.headers[c.n]
		parent := f.headers[c.n-1]
		hs := []*types.Header{h, parent}
		if c.n == 2702 {
			hs = append(hs, f.headers[2700])
		}
		chain := newPQChain(hs...)
		qc := qcOf(t, h)
		if err := x.verifyQC(chain, qc, nil, false); err != nil {
			t.Fatalf("%d: header QC: %v", c.n, err)
		}
		two := *qc
		two.Signatures = qc.Signatures[:2]
		if err := x.verifyQC(chain, &two, nil, false); !errors.Is(err, utils.ErrInvalidQCSignatures) {
			t.Fatalf("%d: 2 of 4 signers: %v", c.n, err)
		}
		if c.gap == 0 {
			continue
		}
		// A forged ML-DSA half passes the header check (VerifyPQSeal catches it) ...
		forged := *qc
		forged.Signatures = append([]types.Signature{flip(qc.Signatures[0], 2000)}, qc.Signatures[1:]...)
		if err := x.verifyQC(chain, &forged, nil, false); err != nil {
			t.Fatalf("%d: forged ML-DSA half at header check: %v", c.n, err)
		}
		// ... but not from a peer. Without the Vote keys a peer QC fails closed.
		if err := x.verifyQC(chain, qc, nil, true); err == nil || !strings.Contains(err.Error(), "gap block") {
			t.Fatalf("%d: peer QC without keys: %v", c.n, err)
		}
		gh := storeRoleKeys(t, x, f, c.gap, c.index)
		chain.byNum[c.gap] = gh
		if err := x.verifyQC(chain, qc, nil, true); err != nil {
			t.Fatalf("%d: peer QC: %v", c.n, err)
		}
		if err := x.verifyQC(chain, &forged, nil, true); !errors.Is(err, utils.ErrInvalidQCSignatures) {
			t.Fatalf("%d: peer QC with a forged ML-DSA half: %v", c.n, err)
		}
		// In import order: the header's QC with the stored Vote keys.
		if err := x.verifyPQQC(chain, h); err != nil {
			t.Fatalf("%d: verifyPQQC: %v", c.n, err)
		}
		bad := types.CopyHeader(h)
		var extra types.ExtraFields_v2
		if err := utils.DecodeBytesExtraFields(h.Extra, &extra); err != nil {
			t.Fatal(err)
		}
		extra.QuorumCert = &forged
		enc, _ := rlp.EncodeToBytes(&extra)
		bad.Extra = append([]byte{2}, enc...)
		if err := x.verifyPQQC(chain, bad); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
			t.Fatalf("%d: verifyPQQC with a forged ML-DSA half: %v", c.n, err)
		}
	}
}

// TestHybridQCVerifyPQSeal5051 runs the import-order check of block 2,701:
// seal and QC, with the keys stored at gap 2,250.
func TestHybridQCVerifyPQSeal5051(t *testing.T) {
	f := load5051Fixture(t)
	x := new5051Engine(t)
	chain := newPQChain(f.headers[2700], f.headers[2701])
	chain.byNum[2250] = storeRoleKeys(t, x, f, 2250, 3)
	if err := x.VerifyPQSeal(chain, f.headers[2701]); err != nil {
		t.Fatalf("2701: %v", err)
	}
	// Block 2,700's QC is for 2,699, before pqConsensusBlock: nothing more to read.
	if err := x.verifyPQQC(newPQChain(), f.headers[2700]); err != nil {
		t.Fatalf("2700: %v", err)
	}
}

// TestHybridVote5051 checks single votes: each live QC signature is a vote of
// the QC's block. Hybrid votes need the Vote keys of the gap's epoch.
func TestHybridVote5051(t *testing.T) {
	f := load5051Fixture(t)
	x := new5051Engine(t)
	mns := masternodes5051(f)
	chain := newPQChain()
	chain.byNum[2250] = storeRoleKeys(t, x, f, 2250, 3)

	qc := qcOf(t, f.headers[2701])
	msg := func() []byte { return x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber) }
	for _, sig := range qc.Signatures {
		ok, who, err := x.verifyRoleSignature(chain, pqRoleVote, qc.GapNumber, voteDigest(qc), msg, sig, mns, nil)
		if err != nil || !ok || !slices.Contains(mns, who) {
			t.Fatalf("vote: %v %s %v", ok, who, err)
		}
		for _, b := range []int{5, 2000} {
			if ok, _, err := x.verifyRoleSignature(chain, pqRoleVote, qc.GapNumber, voteDigest(qc), msg, flip(sig, b), mns, nil); err == nil && ok {
				t.Fatalf("vote with byte %d flipped accepted", b)
			}
		}
		if ok, _, err := x.verifyRoleSignature(chain, pqRoleVote, qc.GapNumber, voteDigest(qc), msg, sig[:65], mns, nil); err == nil && ok {
			t.Fatal("65 B ECDSA half alone accepted")
		}
		// Not a member of the given set: not verified.
		if ok, _, err := x.verifyRoleSignature(chain, pqRoleVote, qc.GapNumber, voteDigest(qc), msg, sig, []common.Address{{1}}, nil); err != nil || ok {
			t.Fatalf("vote outside the set: %v %v", ok, err)
		}
		// Gap 2,250 keys missing: fails closed.
		if _, _, err := x.verifyRoleSignature(newPQChain(), pqRoleVote, qc.GapNumber, voteDigest(qc), msg, sig, mns, nil); err == nil {
			t.Fatal("vote without stored keys accepted")
		}
	}
	// A live classical vote (gap 1,350) from a masternode with a Vote key in
	// epoch 3, presented as a vote of the hybrid epoch, is refused.
	qc = qcOf(t, f.headers[2700])
	if _, _, err := x.verifyRoleSignature(chain, pqRoleVote, 2250, voteDigest(qc), msg, qc.Signatures[0], mns, nil); err == nil || !strings.Contains(err.Error(), "classical 65 B vote") {
		t.Fatalf("classical vote in a hybrid epoch: %v", err)
	}
	// In its own classical epoch it is checked as today.
	ok, _, err := x.verifyRoleSignature(nil, pqRoleVote, qc.GapNumber, voteDigest(qc), nil, qc.Signatures[0], mns, nil)
	if err != nil || !ok {
		t.Fatalf("classical vote: %v %v", ok, err)
	}
}

// pqTestSigner is a test key pair. Spec section 10.1: no live timeout
// signature exists (TCs travel only over p2p), so timeouts are signed here
// with fresh keys, by the format spec.
type pqTestSigner struct {
	ec   *ecdsa.PrivateKey
	pq   *mldsa65.PrivateKey
	addr common.Address
	pub  []byte
}

func newPQTestSigner(t *testing.T) pqTestSigner {
	ec, _ := crypto.GenerateKey()
	pub, pq, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := pub.MarshalBinary()
	return pqTestSigner{ec, pq, crypto.PubkeyToAddress(ec.PublicKey), pb}
}

func (s pqTestSigner) sign(t *testing.T, msg []byte) types.Signature {
	e, err := crypto.Sign(crypto.Keccak256(msg), s.ec)
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.pq, msg, nil, false, p); err != nil {
		t.Fatal(err)
	}
	return append(e, p...)
}

// TestHybridTimeout5051 checks timeout messages and timeout certificates with
// the Timeout keys: 4 of 4 and 3 of 4 signers pass, a bit flip, a vote
// signature, a missing key and a duplicate signer fail.
func TestHybridTimeout5051(t *testing.T) {
	x := new5051Engine(t)
	var (
		signers []pqTestSigner
		mns     []common.Address
		keys    = map[common.Address][]byte{}
	)
	for i := 0; i < 4; i++ {
		s := newPQTestSigner(t)
		signers, mns = append(signers, s), append(mns, s.addr)
		keys[s.addr] = s.pub
	}
	// A TC takes its keys from the gap it signs, not from the round's epoch: at
	// the round that opens epoch 3 the timeouts sign gap 2,250 (hybrid) while
	// the round is still in epoch 2 (classical), as the reference implementation picks them.
	for _, c := range []struct {
		gap, index uint64
		hybrid     bool
	}{{1350, 2, false}, {2250, 3, true}, {10350, 12, true}} {
		if index, hybrid := x.pqGapEpoch(c.gap); hybrid != c.hybrid || (hybrid && index != c.index) {
			t.Fatalf("gap %d: index %d hybrid %v, want %d %v", c.gap, index, hybrid, c.index, c.hybrid)
		}
	}
	round, gap := types.Round(11949), uint64(10350) // a round that timed out on 5051
	payload, _ := rlp.EncodeToBytes(&types.TimeoutForSign{Round: round, GapNumber: gap})
	want, _ := rlp.EncodeToBytes([]uint64{uint64(round), gap})
	if string(payload) != string(want) {
		t.Fatalf("timeout payload %x, want rlp([round, gap]) %x", payload, want)
	}
	digest := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: gap})
	msg := x.timeoutMessage(round, gap)
	var sigs []types.Signature
	for _, s := range signers {
		sigs = append(sigs, s.sign(t, msg))
	}
	for _, n := range []int{4, 3} {
		got, who, err := hybridCertSigners("timeout", sigs[:n], digest, msg, keys)
		if err != nil || len(got) != n {
			t.Fatalf("%d of 4: %d signers, %v", n, len(got), err)
		}
		for _, w := range who {
			if !slices.Contains(mns, w) {
				t.Fatalf("signer %s", w)
			}
		}
	}
	if got, _, err := hybridCertSigners("timeout", []types.Signature{sigs[0], sigs[0], sigs[1]}, digest, msg, keys); err != nil || len(got) != 2 {
		t.Fatalf("duplicate: %d, %v", len(got), err)
	}
	for _, b := range []int{5, 65, 3000} {
		if _, _, err := hybridCertSigners("timeout", []types.Signature{flip(sigs[0], b), sigs[1], sigs[2]}, digest, msg, keys); err == nil {
			t.Fatalf("byte %d flipped accepted", b)
		}
	}
	voteSig := signers[0].sign(t, x.voteMessage(&types.BlockInfo{Round: round, Number: big.NewInt(1)}, gap))
	if _, _, err := hybridCertSigners("timeout", []types.Signature{voteSig}, digest, msg, keys); err == nil {
		t.Fatal("vote signature accepted as a timeout")
	}
	delete(keys, signers[3].addr)
	if _, _, err := hybridCertSigners("timeout", sigs, digest, msg, keys); err == nil || !strings.Contains(err.Error(), "no registered timeout key") {
		t.Fatalf("missing key: %v", err)
	}
	keys[signers[3].addr] = nil // revoked
	if _, _, err := hybridCertSigners("timeout", sigs, digest, msg, keys); err == nil {
		t.Fatal("revoked key accepted")
	}
}

// TestHybridCertMainnetUnchanged pins chains without pqConsensusBlock: no
// epoch is hybrid, and a vote or timeout is checked by verifyMsgSignature
// without reading the chain (a nil chain would panic).
func TestHybridCertMainnetUnchanged(t *testing.T) {
	f := load5051Fixture(t)
	qc2700 := qcOf(t, f.headers[2700])
	qc2701 := qcOf(t, f.headers[2701])
	mns := masternodes5051(f)
	for name, cfg := range map[string]*params.ChainConfig{"mainnet": params.XDCMainnetChainConfig, "testnet": params.TestnetChainConfig} {
		x := newIsolated(cfg, rawdb.NewMemoryDatabase(), nil, nil)
		info := &types.EpochSwitchInfo{EpochSwitchBlockInfo: &types.BlockInfo{Number: big.NewInt(100_000_000)}}
		if _, _, hybrid := x.pqCertEpoch(info); hybrid {
			t.Fatalf("%s: hybrid epoch", name)
		}
		if _, hybrid := x.pqGapEpoch(100_000_000 - 450); hybrid {
			t.Fatalf("%s: hybrid gap", name)
		}
		for _, c := range []struct {
			qc  *types.QuorumCert
			sig types.Signature
		}{{qc2700, qc2700.Signatures[0]}, {qc2701, qc2701.Signatures[0]}} {
			want, wantWho, wantErr := x.verifyMsgSignature(voteDigest(c.qc), c.sig, mns)
			for _, role := range []uint64{pqRoleVote, pqRoleTimeout} {
				ok, who, err := x.verifyRoleSignature(nil, role, 100_000_000, voteDigest(c.qc), nil, c.sig, mns, nil)
				if ok != want || who != wantWho || (err == nil) != (wantErr == nil) {
					t.Fatalf("%s: %d B: have %v %s %v, want %v %s %v", name, len(c.sig), ok, who, err, want, wantWho, wantErr)
				}
			}
		}
	}
}
