package engine_v2_tests

import (
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

func TestSyncInfoShouldSuccessfullyUpdateByQC(t *testing.T) {
	// Block 901 is the first v2 block with starting round of 0
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert: extraField.QuorumCert,
		HighestTimeoutCert: &types.TimeoutCert{
			Round:      types.Round(2),
			Signatures: []types.Signature{},
		},
	}

	err = engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	if err != nil {
		t.Fatal(err)
	}
	round, _, highestQuorumCert, _, _, highestCommitBlock := engineV2.GetPropertiesFaker()
	// QC is parent block's qc, which is pointing at round 4, hence 4 + 1 = 5
	assert.Equal(t, types.Round(5), round)
	assert.Equal(t, extraField.QuorumCert, highestQuorumCert)
	assert.Equal(t, types.Round(2), highestCommitBlock.Round)
	assert.Equal(t, big.NewInt(902), highestCommitBlock.Number)
}

func TestSyncInfoShouldSuccessfullyUpdateByTC(t *testing.T) {
	// Block 901 is the first v2 block with starting round of 0
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	highestTC := &types.TimeoutCert{
		Round:      types.Round(6),
		Signatures: []types.Signature{},
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: highestTC,
	}

	err = engineV2.SyncInfoHandler(blockchain, syncInfoMsg)
	if err != nil {
		t.Fatal(err)
	}
	round, _, highestQuorumCert, _, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(7), round)
	assert.Equal(t, extraField.QuorumCert, highestQuorumCert)
}

func TestSkipVerifySyncInfoIfBothQcTcNotQualified(t *testing.T) {
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Make the Highest QC in syncInfo point to an old block to simulate it's no longer qualified
	parentBlock := blockchain.GetBlockByNumber(903)
	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	highestTC := &types.TimeoutCert{
		Round:      types.Round(5),
		Signatures: []types.Signature{},
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: highestTC,
	}

	engineV2.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, syncInfoMsg.HighestTimeoutCert)

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.False(t, verified)
	assert.Nil(t, err)
}

// A node that has never formed a TC holds the bootstrap TC (round 0, no signatures) and
// puts it into every syncInfo it sends. The QC in such a message is the only way for a
// node that missed a QC to catch up, so the placeholder TC must not invalidate it.
func TestVerifySyncInfoWithNewerQCAndBootstrapTC(t *testing.T) {
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// The incoming syncInfo carries the newer QC, taken from the chain head.
	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// Our node sits on an older QC and has never seen a TC, exactly like a node whose
	// votes fell short of the threshold at network start.
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	bootstrapTC := &types.TimeoutCert{
		Round:      types.Round(0),
		Signatures: []types.Signature{},
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, bootstrapTC)

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: bootstrapTC,
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.Nil(t, err, "the bootstrap TC must not invalidate a syncInfo whose QC is newer and valid")
	assert.True(t, verified)
}

// The exemption is deliberately narrow: it covers only the empty placeholder, and any TC
// that actually carries signatures is still put through verifyTC in full. This pins that
// boundary, so the exemption cannot be widened by sending a TC with a bogus signature set.
//
// A refused TC does not discard a verified QC that is newer than ours: the QC counts and the
// TC is replaced by our own (xOneRS 4847adb9).
func TestVerifySyncInfoNewerQCSurvivesRefusedTC(t *testing.T) {
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var incoming types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &incoming); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	var older types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(blockchain.GetBlockByNumber(903).Extra(), &older); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// We already hold a newer TC than the one being sent to us.
	ourTC := &types.TimeoutCert{
		Round:      types.Round(5),
		Signatures: []types.Signature{},
	}
	engineV2.SetPropertiesFaker(older.QuorumCert, ourTC)

	// Their TC carries a signature, so it is not the placeholder and gets verified: round 1
	// with gap number 0, which has no snapshot here, so verification fails.
	staleTC := &types.TimeoutCert{
		Round:      types.Round(1),
		Signatures: []types.Signature{SignHashByPK(acc1Key, types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(1), GapNumber: 0}).Bytes())},
		GapNumber:  0,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  incoming.QuorumCert,
		HighestTimeoutCert: staleTC,
	}

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	// The TC is verified and refused, and the verified newer QC still counts (xOneRS 4847adb9):
	// the refused TC is replaced by this node's own.
	assert.Nil(t, err)
	assert.True(t, verified)
	assert.Equal(t, ourTC, syncInfoMsg.HighestTimeoutCert, "the refused TC must not be processed")

	// Not newer than our QC: the refused TC refuses the message.
	syncInfoMsg = &types.SyncInfo{HighestQuorumCert: older.QuorumCert, HighestTimeoutCert: &types.TimeoutCert{
		Round: types.Round(6), GapNumber: 0, Signatures: staleTC.Signatures,
	}}
	verified, err = engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.NotNil(t, err, "a TC carrying signatures must still be verified, not exempted")
	assert.False(t, verified)
}

func TestVerifySyncInfoIfTCRoundIsAtNextEpoch(t *testing.T) {
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Make the Highest QC in syncInfo point to an old block to simulate it's no longer qualified
	parentBlock := blockchain.GetBlockByNumber(903)
	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	highestTC := &types.TimeoutCert{
		Round:      types.Round(899),
		Signatures: []types.Signature{},
	}

	timeoutForSign := &types.TimeoutForSign{
		Round:     types.Round(900),
		GapNumber: 450,
	}

	// Sign from acc 1, 2, 3 and voter
	acc1SignedHash := SignHashByPK(acc1Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	voterSignedHash := SignHashByPK(voterKey, types.TimeoutSigHash(timeoutForSign).Bytes())

	var signatures []types.Signature
	signatures = append(signatures, acc1SignedHash, acc2SignedHash, acc3SignedHash, voterSignedHash)

	syncInfoTC := &types.TimeoutCert{
		Round:      timeoutForSign.Round,
		Signatures: signatures,
		GapNumber:  timeoutForSign.GapNumber,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: syncInfoTC,
	}

	engineV2.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, highestTC)

	verified, err := engineV2.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.True(t, verified)
	assert.Nil(t, err)
}

func TestVerifySyncInfoIfTcUseDifferentEpoch(t *testing.T) {
	skipLongInShortMode(t)
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1349, config, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	x := adaptor.EngineV2

	// Insert block 1350
	t.Logf("Inserting block with propose at 1350...")
	blockCoinbaseA := "0xaaa0000000000000000000000000000000001350"
	// NOTE: voterAddr never exist in the Masternode list, but all acc1,2,3 already does
	tx, err := voteTX(37117, 0, signer.String())
	if err != nil {
		t.Fatal(err)
	}
	//Get from block validator error message
	merkleRoot := "8a355a8636d1aae24d5a63df0318534e09110891d6ab7bf20587da64725083be"
	header := &types.Header{
		Root:       common.HexToHash(merkleRoot),
		Number:     big.NewInt(int64(1350)),
		ParentHash: currentBlock.Hash(),
		Coinbase:   common.HexToAddress(blockCoinbaseA),
	}

	header.Extra = generateV2Extra(450, currentBlock, signer, signFn, nil)

	parentBlock, err := createBlockFromHeader(blockchain, header, []*types.Transaction{tx}, signer, signFn, config)
	assert.Nil(t, err)
	err = blockchain.InsertBlock(parentBlock)
	assert.Nil(t, err)
	t.Logf("Inserting block from 1351 to 1799...")
	for i := 1351; i <= 1799; i++ {
		blockCoinbase := fmt.Sprintf("0xaaa000000000000000000000000000000000%4d", i)
		//Get from block validator error message
		header = &types.Header{
			Root:       common.HexToHash(merkleRoot),
			Number:     big.NewInt(int64(i)),
			ParentHash: parentBlock.Hash(),
			Coinbase:   common.HexToAddress(blockCoinbase),
		}

		header.Extra = generateV2Extra(int64(i)-900, parentBlock, signer, signFn, nil)

		block, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, config)
		if err != nil {
			t.Fatal(err)
		}
		err = blockchain.InsertBlock(block)
		assert.Nil(t, err)
		parentBlock = block
	}
	t.Logf("build epoch block with new set of masternodes")
	blockCoinbase := fmt.Sprintf("0xaaa0000000000000000000000000000000001800")
	//Get from block validator error message
	header = &types.Header{
		Root:       common.HexToHash(merkleRoot),
		Number:     big.NewInt(int64(1800)),
		ParentHash: parentBlock.Hash(),
		Coinbase:   common.HexToAddress(blockCoinbase),
	}

	header.Extra = generateV2Extra(900, parentBlock, signer, signFn, nil)
	validators := []byte{}

	snap, err := x.GetSnapshot(blockchain, parentBlock.Header())
	assert.Nil(t, err)

	for _, v := range snap.NextEpochCandidates {
		validators = append(validators, v[:]...)
	}
	// set up 1 more masternode to make it difference
	validators = append(validators, voterAddr[:]...)
	header.Validators = validators
	block, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, config)
	if err != nil {
		t.Fatal(err)
	}
	err = blockchain.InsertBlock(block)
	assert.Nil(t, err)
	parentBlock = block

	var extraField types.ExtraFields_v2
	err = utils.DecodeBytesExtraFields(parentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	timeoutForSign := &types.TimeoutForSign{
		Round:     types.Round(899),
		GapNumber: 450,
	}

	// Sign from acc 1, 2, 3 and voter
	acc1SignedHash := SignHashByPK(acc1Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc2SignedHash := SignHashByPK(acc2Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	acc3SignedHash := SignHashByPK(acc3Key, types.TimeoutSigHash(timeoutForSign).Bytes())
	voterSignedHash := SignHashByPK(voterKey, types.TimeoutSigHash(timeoutForSign).Bytes())

	var signatures []types.Signature
	signatures = append(signatures, acc1SignedHash, acc2SignedHash, acc3SignedHash, voterSignedHash)

	newTC := &types.TimeoutCert{
		Round:      timeoutForSign.Round,
		Signatures: signatures,
		GapNumber:  timeoutForSign.GapNumber,
	}

	syncInfoMsg := &types.SyncInfo{
		HighestQuorumCert:  extraField.QuorumCert,
		HighestTimeoutCert: newTC,
	}

	x.SetPropertiesFaker(syncInfoMsg.HighestQuorumCert, &types.TimeoutCert{
		Round:      types.Round(898),
		Signatures: []types.Signature{},
	})

	verified, err := x.VerifySyncInfoMessage(blockchain, syncInfoMsg)
	assert.True(t, verified)
	assert.Nil(t, err)
}

// A signed QC replaces the unsigned QC of the same block (a QC read from a v0.6 header
// whose sidecar was not read): a proposer never seals on a QC without signatures.
func TestProcessQCSignedReplacesUnsigned(t *testing.T) {
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extra); err != nil {
		t.Fatal(err)
	}
	signed := extra.QuorumCert
	if len(signed.Signatures) == 0 {
		t.Fatal("fixture QC has no signatures")
	}
	unsigned := &types.QuorumCert{ProposedBlockInfo: signed.ProposedBlockInfo, GapNumber: signed.GapNumber}
	engineV2.SetPropertiesFaker(unsigned, &types.TimeoutCert{Signatures: []types.Signature{}})
	if err := engineV2.SyncInfoHandler(blockchain, &types.SyncInfo{HighestQuorumCert: signed, HighestTimeoutCert: &types.TimeoutCert{Signatures: []types.Signature{}}}); err != nil {
		t.Fatal(err)
	}
	_, _, highest, _, _, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, len(signed.Signatures), len(highest.Signatures), "the signed QC did not replace the unsigned one")
}

// The TC sidecar of a TC: its signatures in ascending masternode-slot order of the head
// epoch, the bitmap of those slots and a commitment that checks.
func TestTCSidecarSlotOrder(t *testing.T) {
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	forSign := &types.TimeoutForSign{Round: types.Round(900), GapNumber: 450}
	h := types.TimeoutSigHash(forSign).Bytes()
	tc := &types.TimeoutCert{Round: forSign.Round, GapNumber: forSign.GapNumber, Signatures: []types.Signature{
		SignHashByPK(voterKey, h), SignHashByPK(acc3Key, h), SignHashByPK(acc1Key, h), SignHashByPK(acc2Key, h), SignHashByPK(acc1Key, h),
	}}
	p, err := engineV2.TCSidecar(blockchain, tc)
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, p.Check())
	masternodes := engineV2.GetMasternodes(blockchain, currentBlock.Header())
	last := -1
	for i, s := range p.Sigs {
		pub, err := crypto.Ecrecover(h, s)
		if err != nil {
			t.Fatal(err)
		}
		var who common.Address
		copy(who[:], crypto.Keccak256(pub[1:])[12:])
		slot := slices.Index(masternodes, who)
		if slot <= last || p.Bitmap[slot/8]>>(slot%8)&1 != 1 {
			t.Fatalf("signature %d of slot %d is out of slot order or not in the bitmap", i, slot)
		}
		last = slot
	}
	assert.Equal(t, 4, len(p.Sigs), "a repeated signer is kept once")
}

// Live 5150: a SyncInfo whose QC certifies a block whose header arrives after the SyncInfo is
// verified with the head epoch's masternodes and advances the round at once, not rejected.
func TestSyncInfoQCOfUnknownBlockAdvancesRound(t *testing.T) {
	blockchain, _, head, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(head.Extra(), &extra); err != nil {
		t.Fatal(err)
	}
	// the QC of block 906, which this node does not hold yet
	info := &types.BlockInfo{Hash: common.HexToHash("0x906906"), Round: extra.Round + 1, Number: big.NewInt(906)}
	gap := extra.QuorumCert.GapNumber
	h := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: info, GapNumber: gap}).Bytes()
	qc := &types.QuorumCert{ProposedBlockInfo: info, GapNumber: gap, Signatures: []types.Signature{
		SignHashByPK(acc1Key, h), SignHashByPK(acc2Key, h), SignHashByPK(acc3Key, h), SignHashByPK(voterKey, h),
	}}
	engineV2.SetPropertiesFaker(extra.QuorumCert, &types.TimeoutCert{Signatures: []types.Signature{}})
	si := &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{Signatures: []types.Signature{}}}
	verified, err := engineV2.VerifySyncInfoMessage(blockchain, si)
	assert.Nil(t, err)
	assert.True(t, verified)
	assert.Nil(t, engineV2.SyncInfoHandler(blockchain, si))
	assert.Equal(t, info.Round+1, engineV2.GetCurrentRoundFaker(), "the newer QC did not advance the round")
	// catching up to the QC's block: no proposal, no error (the node keeps syncing)
	mine, err := blockchain.Engine().(*XDPoS.XDPoS).YourTurn(blockchain, head.Header(), common.HexToAddress("xdc03d9e17Ae3fF2c6712E44e25B09Ac5ee91f6c9ff"))
	assert.Nil(t, err)
	assert.False(t, mine, "proposed while the QC block is not held")

	// an unknown block's QC below the threshold, or of another gap, is still refused
	for _, bad := range []*types.QuorumCert{
		{ProposedBlockInfo: info, GapNumber: gap, Signatures: qc.Signatures[:1]},
		{ProposedBlockInfo: info, GapNumber: gap + 900, Signatures: qc.Signatures},
	} {
		bad.ProposedBlockInfo = &types.BlockInfo{Hash: info.Hash, Round: info.Round + 5, Number: info.Number}
		if ok, err := engineV2.VerifySyncInfoMessage(blockchain, &types.SyncInfo{HighestQuorumCert: bad, HighestTimeoutCert: si.HighestTimeoutCert}); err == nil || ok {
			t.Fatal("a bad QC of an unknown block was accepted")
		}
	}
}
